/**
 * The detector (ARCHITECTURE §2.3, §5–§7): routes each event to the Sigma rules for its
 * logsources, emits a candidate per match (except for building blocks), feeds matches to
 * the correlations that reference the rule, and feeds correlation firings to the
 * correlations that chain on them. Everything is driven by event time; the same events in
 * the same order always produce the same candidates in the same order. The engine never
 * reads a clock: the pipeline passes each event's detection time (ARCHITECTURE §6.2), which
 * is the event's own time unless that lies in the future.
 */
import type { Level, NormalizedEvent, RuleMeta } from '@centinela/shared';
import type { AlertCandidate, Detector, LeftOut } from '../pipeline/types.js';
import { createArrivalReader, type ArrivalReader } from './arrivals.js';
import { correlationCandidate, eventRef, sigmaCandidate } from './candidates.js';
import { windowsOf } from './correlation/index.js';
import {
  keyOf,
  readMatch,
  timesOf,
  type CorrelationFiring,
  type CorrelationMatch,
  type CorrelationWindows,
  type EventRef,
} from './correlation/state.js';
import { EventView, MEMO_UNKNOWN } from './event-view.js';
import { Exceptions, type ExceptionInForce } from './exceptions.js';
import {
  correlationFingerprint,
  engineSnapshotSchema,
  isStateOf,
  type EngineSnapshot,
} from './snapshot.js';
import { buildRulePlan, selectRules, type RulePlan } from './prefilter.js';
import type { RuleSet } from './rules/ruleset.js';
import type { CompiledCorrelation, CompiledSigmaRule } from './types.js';

/** Expired correlation groups are swept each time event time advances this much. */
export const SWEEP_INTERVAL_MS = 60_000;

export interface DetectionEngine extends Detector {
  readonly ruleSet: RuleSet;
  /**
   * The rules from the next event on, in the place of those there were (S30). What was decided
   * here about each one stays, and so do the windows of the correlations that ask for the same.
   */
  setRules(ruleSet: RuleSet): void;
  /** Every rule with its current `enabled` flag and level, in path order. */
  rules(): RuleMeta[];
  /** Enable or disable a rule by id; false when the id is unknown. */
  setRuleEnabled(id: string, enabled: boolean): boolean;
  /** The level its alerts take from now on, null for its own; false when the id is unknown. */
  setRuleLevel(id: string, level: Level | null): boolean;
  /**
   * The exceptions there are from now on, in the place of those there were (S26). What they
   * leave out is counted if it happened from `countedFrom` on, which is always by default.
   */
  setExceptions(exceptions: readonly ExceptionInForce[], countedFrom?: number): void;
  /** What the exceptions left out since the last time this was asked. */
  takeLeftOut(): LeftOut[];
  arrivals: ArrivalReader;
  /** Newest event time seen (epoch ms), or null before the first event. */
  readonly watermark: number | null;
  /** The correlation windows and the watermark as plain data (ARCHITECTURE §6.3). */
  snapshot(): EngineSnapshot;
  /**
   * Replace the correlation state with a snapshot. State saved for a rule that no longer
   * exists, or whose correlation block changed, is dropped. Throws on a malformed snapshot
   * and then leaves the engine as it was.
   */
  restore(snapshot: unknown): { restored: number; dropped: number };
}

export interface EngineOptions {
  /** Skip rules whose required literals did not match (default true; see `prefilter.ts`). */
  prefilter?: boolean;
}

export function createEngine(initial: RuleSet, options: EngineOptions = {}): DetectionEngine {
  const prefilter = options.prefilter ?? true;
  let ruleSet = initial;
  /** Plans per routed rule list (the router returns the same array for the same shape). */
  const plans = new WeakMap<readonly CompiledSigmaRule[], RulePlan>();
  const rulesFor = (view: EventView, routed: readonly CompiledSigmaRule[]) => {
    if (!prefilter) return routed;
    let plan = plans.get(routed);
    if (!plan) {
      plan = buildRulePlan(routed, ruleSet.literals);
      plans.set(routed, plan);
    }
    return selectRules(plan, view, ruleSet.literals);
  };
  let states: ReadonlyMap<CompiledCorrelation, CorrelationWindows>;
  /** Those that time decides, in dependency order. */
  let timed: readonly CorrelationWindows[];
  const disabled = new Set<string>();
  const levels = new Map<string, Level>();
  const exceptions = new Exceptions();
  let watermark: number | null = null;
  let lastSweep = Number.NEGATIVE_INFINITY;

  const isEnabled = (meta: RuleMeta) => disabled.size === 0 || !disabled.has(meta.id.toLowerCase());
  /** The candidate with the level that was chosen here for its rule, if there is one. */
  const atLevel = (candidate: AlertCandidate): AlertCandidate => {
    const level = levels.size === 0 ? undefined : levels.get(candidate.rule.id.toLowerCase());
    return level === undefined ? candidate : { ...candidate, rule: { ...candidate.rule, level } };
  };
  /** Whether it is enabled, with every rule it refers to, directly or not. */
  const isWhole = (id: string): boolean => {
    const record = ruleSet.rule(id);
    if (!record || !isEnabled(record.meta)) return false;
    return record.compiled?.kind !== 'correlation' || record.compiled.refs.every(isWhole);
  };
  /**
   * The correlations that take no matches: those that are disabled, and those that time decides
   * while one of their rules is, because what it does not say would look like a silence.
   */
  let resting: ReadonlySet<CompiledCorrelation> = new Set();
  /** The rules that only feed correlations. */
  let silent: ReadonlySet<CompiledSigmaRule> = new Set();
  /**
   * A correlation that is off still keeps its rules silent: they are written for it. One that is
   * written here can be for any rule (S30), which is as it was while that one is off.
   */
  const isSilent = ({ consumers }: CompiledSigmaRule): boolean => {
    const those = consumers.filter(({ meta }) => meta.origin !== 'own' || isEnabled(meta));
    return those.length > 0 && those.every(({ generate }) => !generate);
  };
  /** See again which ones rest, and forget what they had. */
  function rest(): void {
    resting = new Set(
      ruleSet.correlations.filter(({ meta, decidedBy }) =>
        decidedBy === 'match' ? !isEnabled(meta) : !isWhole(meta.id),
      ),
    );
    for (const correlation of resting) states.get(correlation)?.clear();
    silent = new Set(ruleSet.sigma.filter(isSilent));
  }
  // One memo for every event, cleared before each: its size grows with the whole rule set,
  // and allocating it per event cost more than evaluating the rules of a web request.
  let memo: Int8Array | null;
  let arrivals: ArrivalReader;

  function use(next: RuleSet): void {
    ruleSet = next;
    states = new Map(next.correlations.map((rule) => [rule, windowsOf(rule)]));
    timed = [...states.values()].filter(({ rule }) => rule.decidedBy !== 'match');
    memo = next.memoSlots > 0 ? new Int8Array(next.memoSlots) : null;
    arrivals = createArrivalReader(next.sigma.map(({ logsource }) => logsource));
  }

  /** The windows of the correlations that there are now, as they were saved, and how many. */
  function place(saved: EngineSnapshot['correlations']): number {
    const byId = new Map([...states.values()].map((state) => [state.rule.meta.id, state]));
    const found = saved.flatMap(({ id, fingerprint, groups, past }) => {
      const state = byId.get(id);
      return state && isStateOf(state.rule, fingerprint) ? [state.read(groups, past)] : [];
    });
    // All of them could be read, so from here nothing fails.
    for (const state of states.values()) state.clear();
    for (const put of found) put();
    rest();
    return found.length;
  }

  const save = (): EngineSnapshot['correlations'] =>
    [...states.values()]
      .filter((state) => state.groupCount > 0)
      .map((state) => {
        const past = state.exportPast?.() ?? [];
        return {
          id: state.rule.meta.id,
          fingerprint: correlationFingerprint(state.rule),
          groups: state.export(),
          ...(past.length > 0 && { past }),
        };
      });

  function advance(time: number, out: AlertCandidate[]): void {
    if (watermark === null || time > watermark) {
      // Before anything that happened at this time: what ended until now ended without it.
      settle(time, out);
      watermark = time;
    }
    if (watermark - lastSweep >= SWEEP_INTERVAL_MS) {
      lastSweep = watermark;
      for (const state of states.values()) state.evict(watermark);
    }
  }

  /** Decide the windows that end up to `time`, each in its turn and at its own time. */
  function settle(time: number, out: AlertCandidate[]): void {
    for (;;) {
      let first: CorrelationWindows | undefined;
      for (const state of timed) {
        if (state.nextEnd <= time && (!first || state.nextEnd < first.nextEnd)) first = state;
      }
      if (!first) return;
      const at = first.nextEnd;
      const firing = first.end();
      if (firing) fire(firing, at, out);
    }
  }

  /**
   * An alert, unless an exception leaves it out, and a match for the correlations that wait for
   * this one either way.
   */
  function fire(firing: CorrelationFiring, clock: number, out: AlertCandidate[]): void {
    const { meta, consumers } = firing.rule;
    // What its events have in common is all that there is to look at.
    const common = () =>
      new EventView({ message: '', fields: Object.fromEntries(firing.groupValues) });
    if (!exceptions.leavesOut(meta.id, firing.time, common)) {
      out.push(atLevel(correlationCandidate(firing)));
    }
    if (consumers.length === 0) return;
    const match: CorrelationMatch = {
      ruleId: meta.id,
      time: firing.time,
      value: (field) => firing.groupValues.get(field),
      events: firing.events,
    };
    deliver(consumers, match, clock, out);
  }

  function deliver(
    consumers: readonly CompiledCorrelation[],
    match: CorrelationMatch,
    clock: number,
    out: AlertCandidate[],
  ): void {
    for (const correlation of consumers) {
      if (resting.has(correlation)) continue;
      for (const firing of states.get(correlation)?.add(match, clock) ?? []) {
        fire(firing, clock, out);
      }
    }
  }

  /**
   * Whether a correlation already has this event, from another of its rules that put it in the
   * same group and read the same number in it. The specification counts events, and an event is
   * one however many of the listed rules match it: two matches of one failed sign-in are not two
   * failures, and its bytes are not added twice. The temporal types ask which rules matched, so
   * they take every match.
   */
  function hasEvent(
    correlation: CompiledCorrelation,
    match: CorrelationMatch,
    earlier: readonly CompiledSigmaRule[],
  ): boolean {
    if (correlation.type === 'temporal' || correlation.type === 'temporal_ordered') return false;
    const said = readMatch(correlation, match);
    if (said === null) return false;
    const group = keyOf(said.group);
    const fields = JSON.stringify(correlation.fieldsOf.get(match.ruleId)?.values);
    return earlier.some(({ meta, consumers }) => {
      if (!consumers.includes(correlation)) return false;
      // The same event, as the other rule has it read.
      const before = readMatch(correlation, { ...match, ruleId: meta.id });
      return (
        before !== null &&
        keyOf(before.group) === group &&
        JSON.stringify(correlation.fieldsOf.get(meta.id)?.values) === fields
      );
    });
  }

  use(initial);
  rest();

  return {
    get ruleSet() {
      return ruleSet;
    },
    setRules(next) {
      const saved = save();
      use(next);
      place(saved);
    },
    arrivals: (logsources) => arrivals(logsources),
    get watermark() {
      return watermark;
    },

    process(event: NormalizedEvent, detectionTime?: number): AlertCandidate[] {
      const own = Date.parse(event.ts);
      const time = detectionTime ?? own;
      if (Number.isNaN(time)) return [];
      const out: AlertCandidate[] = [];
      advance(time, out);
      memo?.fill(MEMO_UNKNOWN);
      const view = new EventView(event, memo ?? 0);
      // Most events match nothing, and what an alert says of one is not looked for in them.
      let made: EventRef | undefined;
      const ref = (): EventRef =>
        (made ??= eventRef(event, time, time === own ? event.ts : new Date(time).toISOString()));
      /** The rules that matched this event so far and that correlations wait for. */
      let fed: CompiledSigmaRule[] | undefined;
      for (const rule of rulesFor(view, ruleSet.router.route(event.logsources))) {
        if (!isEnabled(rule.meta) || !rule.detection.matches(view)) continue;
        if (!silent.has(rule) && !exceptions.leavesOut(rule.meta.id, time, () => view)) {
          out.push(atLevel(sigmaCandidate(rule, event, view, ref())));
        }
        if (rule.consumers.length > 0) {
          const match: CorrelationMatch = {
            ruleId: rule.meta.id,
            time,
            value: (field) => view.text(field),
            times: timesOf(event),
            events: [ref()],
          };
          const earlier = fed;
          const waiting =
            earlier === undefined
              ? rule.consumers
              : rule.consumers.filter((correlation) => !hasEvent(correlation, match, earlier));
          deliver(waiting, match, watermark ?? time, out);
          (fed ??= []).push(rule);
        }
      }
      return out;
    },

    flush(at: Date): AlertCandidate[] {
      const time = at.getTime();
      const out: AlertCandidate[] = [];
      if (!Number.isNaN(time)) {
        advance(time, out);
        lastSweep = watermark ?? time;
        for (const state of states.values()) state.evict(lastSweep);
      }
      return out;
    },

    snapshot: () => ({
      watermark,
      lastSweep: Number.isFinite(lastSweep) ? lastSweep : null,
      correlations: save(),
    }),

    restore(snapshot: unknown) {
      const saved = engineSnapshotSchema.parse(snapshot);
      const restored = place(saved.correlations);
      watermark = saved.watermark;
      lastSweep = saved.lastSweep ?? Number.NEGATIVE_INFINITY;
      return { restored, dropped: saved.correlations.length - restored };
    },

    rules() {
      return ruleSet.rules.map(({ meta, compiled }) => {
        const level = levels.get(meta.id.toLowerCase());
        const buildingBlock = compiled?.kind === 'sigma' && silent.has(compiled);
        const own = { ...meta, enabled: isEnabled(meta), buildingBlock };
        return level === undefined ? own : { ...own, level, authorLevel: meta.level };
      });
    },

    setRuleEnabled(id, enabled) {
      const record = ruleSet.rule(id);
      if (!record) return false;
      const key = record.meta.id.toLowerCase();
      if (enabled) disabled.delete(key);
      else disabled.add(key);
      rest();
      return true;
    },

    setRuleLevel(id, level) {
      const record = ruleSet.rule(id);
      if (!record) return false;
      const key = record.meta.id.toLowerCase();
      if (level === null || level === record.meta.level) levels.delete(key);
      else levels.set(key, level);
      return true;
    },

    setExceptions: (list, countedFrom) => exceptions.set(list, countedFrom),
    takeLeftOut: () => exceptions.take(),
  };
}
