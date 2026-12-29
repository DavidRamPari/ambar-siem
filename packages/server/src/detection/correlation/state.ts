/**
 * Event-time sliding windows for one correlation rule (ARCHITECTURE §6), decided by the match
 * that completes them. `closing.ts` has the ones that are decided when time passes.
 *
 * Matches are grouped by the `group-by` values; a match missing a group-by field does not
 * take part. Each group keeps its matches sorted by event time within
 * `[newest − timespan, newest]`. Matches more than 60 s older than the group's newest
 * match have no place there, and `beside.ts` has one for them. The condition is evaluated
 * after every new match; when it holds the correlation fires once and the group's window is
 * emptied, so the next alert needs a fresh window. The group stays, to know what is of now.
 *
 * A group is evicted one timespan after it last took a match, measured on the detector's
 * clock (the watermark). For events evaluated in order that clock is the match's own time.
 * For a late event it is ahead of it, and measuring from the match's time would evict the
 * group at once: a machine whose clock is behind, or one sending what it held back during
 * an outage, would lose its windows between one request and the next.
 */
import { MAX_ALERT_EVENTS, type NormalizedEvent } from '@centinela/shared';
import { oldestKey } from '../../oldest-key.js';
import { groupsSchema, type GroupSnapshot } from '../snapshot.js';
import type { CompiledCorrelation } from '../types.js';
import { MAX_KEPT, meets } from './settings.js';

/** An event that contributed to a match. */
export interface EventRef {
  id: string;
  ts: string;
  /** Event time, epoch milliseconds. */
  time: number;
  host: string;
  ip?: string;
  /** The addresses of others that it goes to (S54). */
  outside?: string[];
  user?: string;
}

/** A Sigma rule match or a firing of an inner correlation, offered to a correlation. */
export interface CorrelationMatch {
  /** Id of the rule that matched. */
  ruleId: string;
  /** Event time of the match (for a chained firing, its last contributing event). */
  time: number;
  /** Field values for `group-by` and `condition.field`. */
  value(field: string): string | undefined;
  /** How many times it happened, when one line stands for several (`timesOf`); once by default. */
  times?: number;
  /** Contributing events, oldest first. */
  events: readonly EventRef[];
}

/**
 * How many times an event says that it happened. rsyslog writes `message repeated 5 times` in the
 * place of five lines that are the same, as Ubuntu has it, and five wrong passwords are five (S75).
 * One line counts for as many as a group keeps, whatever it says.
 */
export function timesOf({ fields }: Pick<NormalizedEvent, 'fields'>): number {
  const times = fields['syslog.repeat_count'];
  return typeof times === 'number' && times > 1 ? Math.min(Math.trunc(times), MAX_KEPT) : 1;
}

export interface CorrelationFiring {
  rule: CompiledCorrelation;
  /** `field=value` pairs joined by `,` in declared order; null without `group-by`. */
  groupKey: string | null;
  groupValues: ReadonlyMap<string, string>;
  /** Contributing events, oldest first, at most 100 (the most recent ones). */
  events: EventRef[];
  /** Time of the last one, or later when what fired is that nothing came until then. */
  time: number;
}

/** The windows of one correlation, whatever decides them. */
export interface CorrelationWindows {
  readonly rule: CompiledCorrelation;
  /** Number of live groups. */
  readonly groupCount: number;
  /**
   * Offer a match. `clock` is the detector's clock (the newest detection time it has seen);
   * it is the match's own time unless the match arrived late.
   */
  add(match: CorrelationMatch, clock?: number): readonly CorrelationFiring[];
  /** On the detector's clock, when time alone decides a group next; Infinity if it never does. */
  readonly nextEnd: number;
  /** Decide the group whose time comes first; null when its condition does not hold. */
  end(): CorrelationFiring | null;
  /** Drop what cannot be decided any more at `watermark`. */
  evict(watermark: number): void;
  clear(): void;
  /** The live groups as plain data, in creation order (see `detection/snapshot.ts`). */
  export(): unknown[];
  /** The same of the windows of what is behind (`beside.ts`), for those that have them. */
  exportPast?(): unknown[];
  /**
   * Read saved groups, and return what puts them in the place of the ones there are. Throws
   * when they are not what `export` and `exportPast` give.
   */
  read(groups: unknown, past?: unknown): () => void;
}

/** The windows of a correlation that a match decides. Each group has the one of its newest match. */
export interface SlidingWindows extends Omit<CorrelationWindows, 'add'> {
  /** Null when the match is so much older than the newest of its group that it has no place. */
  add(match: CorrelationMatch, clock?: number): readonly CorrelationFiring[] | null;
  /** The group of that match begins again with the next one. */
  forget(match: CorrelationMatch): void;
}

/** Nothing fired, which is what nearly every match does. */
export const NONE: readonly CorrelationFiring[] = [];

/** How much older than the newest match of its group one can be, and still count with it. */
export const LATE_TOLERANCE_MS = 60_000;
/** Bound on the groups one correlation keeps (oldest-created dropped first). */
export const MAX_GROUPS_PER_CORRELATION = 100_000;

interface Entry {
  ruleId: string;
  time: number;
  value: string | undefined;
  times: number;
  events: readonly EventRef[];
}

interface Group {
  values: string[];
  /** Time of the newest match. */
  newest: number;
  /** The detector's clock when the group last took a match; never before `newest`. */
  seen: number;
  /** None since it fired, until it takes the next one. */
  entries: Entry[];
}

function valuesOf(match: CorrelationMatch, fields: readonly string[]): string[] | null {
  const values: string[] = [];
  for (const field of fields) {
    const value = match.value(field);
    if (value === undefined) return null;
    values.push(value);
  }
  return values;
}

/**
 * What tells one group from another. Capitals do not, as they do not in a detection: for Windows
 * `Admin` and `admin` are one account, and whoever guesses its password decides how to write it.
 */
export const keyOf = (values: readonly string[]): string => JSON.stringify(values).toLowerCase();

/**
 * What a match says for a correlation: the values of its group and what is counted, one text
 * when several fields make it. Null when it lacks any of them and does not take part. What is
 * counted comes in lower case, for the reason that `keyOf` gives.
 */
export function readMatch(
  rule: CompiledCorrelation,
  match: CorrelationMatch,
): { group: string[]; value: string | undefined } | null {
  const fields = rule.fieldsOf.get(match.ruleId);
  if (fields === undefined) return null;
  const group = valuesOf(match, fields.groupBy);
  if (group === null) return null;
  if (fields.values.length === 0) return { group, value: undefined };
  const values = valuesOf(match, fields.values);
  if (values === null) return null;
  const [only = ''] = values;
  return { group, value: (values.length === 1 ? only : JSON.stringify(values)).toLowerCase() };
}

export function firingOf(
  rule: CompiledCorrelation,
  values: readonly string[],
  events: EventRef[],
  time: number,
): CorrelationFiring {
  const pairs = rule.groupBy.map((field, i): [string, string] => [field, values[i] ?? '']);
  return {
    rule,
    groupKey:
      pairs.length === 0 ? null : pairs.map(([field, value]) => `${field}=${value}`).join(','),
    groupValues: new Map(pairs),
    events,
    time,
  };
}

/**
 * Keep a map of groups in its bounds before one more is added: the oldest goes, and its key
 * is what this returns.
 */
export function makeRoom(groups: Map<string, unknown>): string | undefined {
  if (groups.size < MAX_GROUPS_PER_CORRELATION) return undefined;
  const oldest = oldestKey(groups);
  if (oldest !== undefined) groups.delete(oldest);
  return oldest;
}

/** Each event once, oldest first, and the newest when they are more than an alert can hold. */
export function newestEvents(events: readonly EventRef[]): EventRef[] {
  if (events.length === 1) return [...events];
  const byId = new Map(events.map((event) => [event.id, event]));
  return [...byId.values()].sort((a, b) => a.time - b.time).slice(-MAX_ALERT_EVENTS);
}

/** Insert keeping entries sorted by time; equal times keep arrival order. */
function insertSorted(entries: Entry[], entry: Entry): void {
  let at = entries.length;
  while (at > 0 && (entries[at - 1]?.time ?? 0) > entry.time) at -= 1;
  entries.splice(at, 0, entry);
}

/**
 * The event that a match happened with: its only one, or the last one of a correlation. What
 * matches with one event is together in a group, since the engine gives it all before the next.
 */
const eventOf = ({ events }: Pick<Entry, 'events'>): string | undefined => events.at(-1)?.id;

/**
 * Index of the first entry of the earliest complete ordered sequence, or -1. Taking the
 * earliest match of each step leaves the most room for the following steps. A step happens after
 * the one before, so it is another event: with two rules that match the same one, whether they
 * are in order would depend on which of them the engine tries first (S57).
 */
function orderedSequenceStart(entries: readonly Entry[], refs: readonly string[]): number {
  let step = 0;
  let start = -1;
  let before: string | undefined;
  for (const [i, entry] of entries.entries()) {
    if (entry.ruleId !== refs[step]) continue;
    const event = eventOf(entry);
    if (step > 0 && event !== undefined && event === before) continue;
    if (step === 0) start = i;
    before = event;
    step += 1;
    if (step === refs.length) return start;
  }
  return -1;
}

/**
 * The longest run of the listed rules, in their order and with some of them missing or not:
 * how many they are and where it starts, as late as it can. Each step is another event here too.
 */
function longestSequence(
  entries: readonly Entry[],
  refs: readonly string[],
): { length: number; start: number } {
  /** For each rule of the list, the best run that ends in it. */
  const best = refs.map(() => ({ length: 0, start: -1 }));
  /** The same without the event that is being looked at, whose matches go on no run of its own. */
  let until = [...best];
  let event: string | undefined;
  const better = (a: { length: number; start: number }, b: { length: number; start: number }) =>
    b.length > a.length || (b.length === a.length && b.start > a.start) ? b : a;
  entries.forEach((entry, at) => {
    if (at === 0 || eventOf(entry) !== event) until = [...best];
    event = eventOf(entry);
    for (let step = refs.length - 1; step >= 0; step -= 1) {
      if (refs[step] !== entry.ruleId) continue;
      const before = until.slice(0, step).reduce(better, { length: 0, start: at });
      const run = { length: before.length + 1, start: before.length === 0 ? at : before.start };
      best[step] = better(best[step] ?? run, run);
    }
  });
  return best.reduce(better, { length: 0, start: -1 });
}

export class CorrelationState implements SlidingWindows {
  readonly rule: CompiledCorrelation;
  readonly nextEnd = Number.POSITIVE_INFINITY;
  private readonly groups = new Map<string, Group>();
  /** The event that is being given, and the groups that raised their alert with it. */
  private event: string | undefined;
  private readonly raised = new Set<string>();

  constructor(rule: CompiledCorrelation) {
    this.rule = rule;
  }

  get groupCount(): number {
    return this.groups.size;
  }

  end(): null {
    return null;
  }

  clear(): void {
    this.groups.clear();
  }

  forget(match: CorrelationMatch): void {
    const said = readMatch(this.rule, match);
    if (said !== null) this.groups.delete(keyOf(said.group));
  }

  export(): GroupSnapshot[] {
    return [...this.groups.values()].map((group) => ({
      values: [...group.values],
      newest: group.newest,
      seen: group.seen,
      entries: group.entries.map((entry) => ({
        ruleId: entry.ruleId,
        time: entry.time,
        ...(entry.value !== undefined && { value: entry.value }),
        ...(entry.times > 1 && { times: entry.times }),
        events: entry.events.map((event) => ({ ...event })),
      })),
    }));
  }

  /**
   * The bounds on groups and on matches per group hold whatever was saved (the newest are
   * kept), and groups that do not have one value per `group-by` field are skipped.
   */
  read(saved: unknown): () => void {
    const kept = groupsSchema.parse(saved).slice(-MAX_GROUPS_PER_CORRELATION);
    return () => {
      this.groups.clear();
      for (const { values, newest, seen, entries: all } of kept) {
        if (values.length !== this.rule.groupBy.length) continue;
        const entries: Entry[] = all
          .slice(-MAX_KEPT)
          .map(({ ruleId, time, value, times = 1, events }) => ({
            ruleId,
            time,
            value: value?.toLowerCase(),
            times,
            events,
          }))
          .sort((a, b) => a.time - b.time);
        const group = { values, newest, seen: Math.max(seen, newest), entries };
        this.groups.set(keyOf(values), group);
      }
    };
  }

  add(match: CorrelationMatch, clock: number = match.time): readonly CorrelationFiring[] | null {
    const { rule } = this;
    const said = readMatch(rule, match);
    if (said === null) return NONE;
    const { group: values, value } = said;

    const key = keyOf(values);
    const event = eventOf(match);
    if (event !== this.event) {
      this.event = event;
      this.raised.clear();
    }
    // It is in that alert: what else it matches is not the beginning of the next one.
    if (event !== undefined && this.raised.has(key)) return NONE;
    let group = this.groups.get(key);
    if (group === undefined) {
      makeRoom(this.groups);
      group = {
        values,
        newest: Number.NEGATIVE_INFINITY,
        seen: Number.NEGATIVE_INFINITY,
        entries: [],
      };
      this.groups.set(key, group);
    }
    if (match.time < group.newest - LATE_TOLERANCE_MS) return null;

    const { ruleId, time: happened, times = 1, events: refs } = match;
    const entry: Entry = { ruleId, time: happened, value, times, events: refs };
    if (rule.type === 'value_count') {
      // Keep only the newest match per distinct value: the count is the number of entries.
      const same = group.entries.findIndex((e) => e.value === value);
      if (same !== -1) {
        if ((group.entries[same]?.time ?? 0) > match.time) return NONE;
        group.entries.splice(same, 1);
      }
    }
    group.newest = group.entries.length === 0 ? match.time : Math.max(group.newest, match.time);
    group.seen = Math.max(group.seen, clock, match.time);
    insertSorted(group.entries, entry);

    const windowStart = group.newest - rule.timespanMs;
    let expired = 0;
    while (expired < group.entries.length && (group.entries[expired]?.time ?? 0) < windowStart) {
      expired += 1;
    }
    if (expired > 0) group.entries.splice(0, expired);
    if (group.entries.length > MAX_KEPT) {
      group.entries.splice(0, group.entries.length - MAX_KEPT);
    }

    const contributing = this.evaluate(group.entries);
    if (contributing === null) return NONE;
    this.groups.delete(key);
    this.groups.set(key, { ...group, entries: [] });
    this.raised.add(key);
    const time = contributing.reduce((latest, e) => Math.max(latest, e.time), -Infinity);
    const events = newestEvents(contributing.flatMap((e) => e.events));
    return [firingOf(rule, values, events, time)];
  }

  /** The entries that make the condition hold, or null when it does not. */
  private evaluate(entries: Entry[]): Entry[] | null {
    const { type, refs, limits } = this.rule;
    const waitsForAll = Object.keys(limits).length === 0;
    if (type === 'temporal') {
      const seen = new Set(entries.map((e) => e.ruleId));
      const holds = waitsForAll ? refs.every((ref) => seen.has(ref)) : meets(limits, seen.size);
      return holds ? entries : null;
    }
    if (type === 'temporal_ordered' && waitsForAll) {
      const start = orderedSequenceStart(entries, refs);
      return start === -1 ? null : entries.slice(start);
    }
    if (type === 'temporal_ordered') {
      const { length, start } = longestSequence(entries, refs);
      return meets(limits, length) ? entries.slice(start) : null;
    }
    const count =
      type === 'event_count' ? entries.reduce((all, { times }) => all + times, 0) : entries.length;
    return meets(limits, count) ? entries : null;
  }

  /** Drop the groups that took their last match more than one timespan before `watermark`. */
  evict(watermark: number): void {
    for (const [key, group] of this.groups) {
      if (watermark > group.seen + this.rule.timespanMs) this.groups.delete(key);
    }
  }
}
