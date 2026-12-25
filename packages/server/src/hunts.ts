/**
 * Runs hunts (S21, ARCHITECTURE §5.7): a rule over the stored events, one hunt at a time,
 * while the server takes in and evaluates new ones. How far it is and what it has found are
 * written down as it goes, so whoever closes the page of the rule finds them when they return.
 */
import {
  ALERT_SUPPRESSION_WINDOW_MS,
  MAX_HUNT_FOUND,
  type NormalizedEvent,
  type RuleMeta,
} from '@centinela/shared';
import type { Pool } from 'pg';
import { recordAudit } from './auth/audit.js';
import { readWanted } from './db/hunt-events.js';
import {
  endHunts,
  writeHunt,
  writeNewHunt,
  type HuntProgress,
  type StoredMatch,
} from './db/hunts.js';
import { withTransaction } from './db/sql.js';
import { stepOfTime, type Steps } from './db/time-series.js';
import { planHunt, type HuntPlan } from './detection/hunt.js';
import type { ExceptionInForce, RuleSet } from './detection/index.js';
import type { Logger } from './logger.js';
import type { AlertCandidate } from './pipeline/types.js';

/** Between one note of how far a hunt is and the next. */
const NOTE_INTERVAL_MS = 500;

/** Matches are counted by hours up to a period this long, and by days past it. */
const BY_HOURS_MS = 3 * 24 * 60 * 60 * 1000;

export interface HuntRequest {
  ruleId: string;
  from: Date;
  to: Date;
  /** Minutes the clock of whoever asks is ahead of UTC. */
  utcOffset: number;
  /** Who asks for it, and from which address. */
  actor: string;
  ip: string | null;
}

export interface Hunts {
  /** `unknown` when the engine has no such rule or cannot run it; `busy` when one is running. */
  start(request: HuntRequest): Promise<'started' | 'unknown' | 'busy'>;
  /**
   * Settles once what the hunt found is written down, and with it who stopped it, if somebody
   * did; false when it was not running.
   */
  stop(ruleId: string, by?: StoppedBy): Promise<boolean>;
  /** Ends, once, the hunts that a server left running when it closed. `start` does it too. */
  recover(): Promise<void>;
  /** Stops the one that is running. */
  close(): Promise<void>;
}

/** Who stops a hunt, for the audit log. */
export type StoppedBy = Pick<HuntRequest, 'actor' | 'ip'>;

export interface HuntsOptions {
  pool: Pool;
  ruleSet: () => RuleSet;
  /** What the live engine would leave out of the alerts of a rule (S26). */
  exceptionsOf?: (ruleId: string) => readonly ExceptionInForce[];
  log: Pick<Logger, 'info' | 'error'>;
}

/** What a hunt has found, with the means to add to it. */
class Findings {
  private doneMs: number;
  events = 0;
  private matches = 0;
  private alerts = 0;
  /** Matches that an exception left out. */
  leftOut = 0;
  /** When the last alert of each deduplication key was last seen. */
  private readonly lastSeen = new Map<string, number>();
  private readonly counted = new Map<number, number>();
  private first: string | null = null;
  /** The newest ones, oldest first. */
  private readonly found: StoredMatch[] = [];

  constructor(
    private readonly period: { readonly from: Date; readonly to: Date },
    private readonly steps: Steps,
  ) {
    this.doneMs = period.from.getTime();
  }

  /** A match of the rule, unless it was over before the period. */
  add(match: AlertCandidate): void {
    const { lastSeen: t, silentSince, eventIds } = match;
    const ms = Date.parse(t);
    const eventId = eventIds.at(-1);
    if (ms < this.period.from.getTime() || eventId === undefined) return;
    this.matches += 1;
    this.countAlert(match);
    const step = stepOfTime(ms, this.steps);
    this.counted.set(step, (this.counted.get(step) ?? 0) + 1);
    // One that a window decided when it ended can be older than others already found.
    let at = this.found.length;
    while (at > 0 && Date.parse(this.found[at - 1]?.t ?? t) > ms) at -= 1;
    const events = eventIds.length;
    this.found.splice(at, 0, { t, eventId, ...(silentSince && { silentSince }), events });
    if (this.found.length > MAX_HUNT_FOUND) this.found.shift();
    if (this.first === null || ms < Date.parse(this.first)) this.first = t;
  }

  /** A match is part of the last alert like it or, when that one is over, a new one (§7). */
  private countAlert({ dedupKey, firstSeen, lastSeen }: AlertCandidate): void {
    const last = this.lastSeen.get(dedupKey) ?? -Infinity;
    if (Date.parse(firstSeen) - last > ALERT_SUPPRESSION_WINDOW_MS) this.alerts += 1;
    this.lastSeen.set(dedupKey, Math.max(last, Date.parse(lastSeen)));
  }

  /** Everything before this time is looked at. */
  reach(ms: number): void {
    this.doneMs = Math.min(Math.max(ms, this.doneMs), this.period.to.getTime());
  }

  /** No match can begin before this time any more, so the alerts that ended before are over. */
  forget(ms: number): void {
    for (const [key, last] of this.lastSeen) {
      if (ms - last > ALERT_SUPPRESSION_WINDOW_MS) this.lastSeen.delete(key);
    }
  }

  now(): HuntProgress {
    return {
      doneTo: new Date(this.doneMs),
      events: this.events,
      matches: this.matches,
      alerts: this.alerts,
      leftOut: this.leftOut,
      firstMatch: this.first,
      lastMatch: this.found.at(-1)?.t ?? null,
      counted: this.counted,
      found: this.found.toReversed(),
    };
  }
}

export function createHunts({ pool, ruleSet, exceptionsOf, log }: HuntsOptions): Hunts {
  let running:
    | { ruleId: string; stopping: AbortController; stoppedBy?: StoppedBy; ended: Promise<void> }
    | undefined;
  /** One is being written down; nobody else can begin meanwhile. */
  let starting = false;
  let recovered: Promise<void> | undefined;

  const recover = () =>
    (recovered ??= endHunts(pool).then(
      (hunts) => {
        if (hunts > 0) log.info({ hunts }, 'hunts that a server left halfway were ended');
      },
      (err: unknown) => {
        recovered = undefined;
        throw err;
      },
    ));

  const stepsOf = ({ from, to, utcOffset }: HuntRequest): Steps => ({
    bucket: to.getTime() - from.getTime() > BY_HOURS_MS ? '1d' : '1h',
    utcOffset,
  });

  async function run(
    request: HuntRequest,
    title: string,
    plan: HuntPlan,
    signal: AbortSignal,
  ): Promise<void> {
    const { ruleId, from, to } = request;
    const started = performance.now();
    const findings = new Findings(request, stepsOf(request));
    let noted = started;

    const note = async (): Promise<void> => {
      if (performance.now() - noted < NOTE_INTERVAL_MS) return;
      noted = performance.now();
      await writeHunt(pool, ruleId, findings.now(), 'running');
    };
    const add = (matches: readonly AlertCandidate[]): void => {
      for (const match of matches) if (match.rule.id === ruleId) findings.add(match);
      for (const { times } of plan.engine.takeLeftOut()) findings.leftOut += times;
    };
    // Only for the rule itself: what the ones it refers to raise is not looked at here.
    plan.engine.setExceptions(
      (exceptionsOf?.(ruleId) ?? []).map((exception) => ({ ...exception, ruleId })),
      from.getTime(),
    );
    const onEvents = async (events: readonly NormalizedEvent[]): Promise<void> => {
      findings.events += events.length;
      for (const event of events) {
        add(plan.engine.process(event));
        findings.reach(Date.parse(event.ts));
      }
      await note();
    };
    const onDay = async (endMs: number): Promise<void> => {
      // What time decides, up to here: there are no more events that could change it.
      add(plan.engine.flush(new Date(endMs)));
      findings.reach(endMs);
      findings.forget(endMs - plan.warmUpMs);
      await note();
    };

    let state: 'done' | 'stopped' | 'failed' = 'done';
    try {
      const period = { fromMs: from.getTime() - plan.warmUpMs, toMs: to.getTime() };
      await readWanted(pool, plan.wanted, period, signal, onEvents, onDay);
    } catch (err) {
      state = signal.aborted ? 'stopped' : 'failed';
      if (state === 'failed') log.error({ err, rule: ruleId }, 'a hunt failed');
    }
    const progress = findings.now();
    const by = running?.stoppedBy;
    await withTransaction(pool, async (client) => {
      await writeHunt(client, ruleId, progress, state);
      // One that ended before it could be stopped was not.
      if (state !== 'stopped' || by === undefined) return;
      await recordAudit(client, { ...by, action: 'hunt.stop', target: ruleId, details: { title } });
    });
    const { events, matches } = progress;
    const ms = Math.round(performance.now() - started);
    log.info({ rule: ruleId, state, events, matches, ms }, 'a hunt ended');
  }

  /** Writes a hunt down as running, with who asked for it. */
  const write = (request: HuntRequest, rule: RuleMeta) =>
    withTransaction(pool, async (client) => {
      const { from, to, actor, ip } = request;
      const steps = stepsOf(request);
      await writeNewHunt(client, { ruleId: rule.id, from, to, steps, startedBy: actor });
      const details = { title: rule.title, from: from.toISOString(), to: to.toISOString() };
      await recordAudit(client, { actor, action: 'hunt.start', target: rule.id, ip, details });
    });

  return {
    async start(asked) {
      const rule = ruleSet().rule(asked.ruleId)?.meta;
      if (!rule?.supported) return 'unknown';
      if (running !== undefined || starting) return 'busy';
      const plan = planHunt(ruleSet(), rule.id);
      if (plan === undefined) return 'unknown';
      const request = { ...asked, ruleId: rule.id };
      starting = true;
      try {
        await recover();
        await write(request, rule);
      } finally {
        starting = false;
      }
      const stopping = new AbortController();
      const ended = run(request, rule.title, plan, stopping.signal)
        .catch((err: unknown) => {
          log.error({ err, rule: rule.id }, 'what a hunt found could not be written down');
        })
        .finally(() => {
          running = undefined;
        });
      running = { ruleId: rule.id, stopping, ended };
      return 'started';
    },

    async stop(ruleId, by) {
      if (running?.ruleId.toLowerCase() !== ruleId.toLowerCase()) return false;
      const { stopping, ended } = running;
      if (by !== undefined) running.stoppedBy ??= by;
      stopping.abort();
      await ended;
      return true;
    },

    recover,

    async close() {
      running?.stopping.abort();
      await running?.ended;
    },
  };
}
