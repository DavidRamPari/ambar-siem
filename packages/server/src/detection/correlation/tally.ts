/**
 * Sliding windows that add up (S24, ARCHITECTURE §6): `value_sum`, and `event_count` for more
 * matches than `CorrelationState` keeps one by one. The match that reaches the number decides.
 *
 * A client that downloads for an hour makes thousands of matches, and each one has to leave
 * the sum when the window passes it. Up to `MAX_STEPS` they are kept as they came and the
 * window is exact. When there are more, those of the same five hundredth of the timespan are
 * joined, and leave together when the newest of them does.
 */
import { MAX_ALERT_EVENTS } from '@centinela/shared';
import { z } from 'zod';
import { eventRefSchema, timeSchema } from '../snapshot.js';
import type { CompiledCorrelation } from '../types.js';
import { numberOf } from './numbers.js';
import { meets } from './settings.js';
import {
  firingOf,
  keyOf,
  LATE_TOLERANCE_MS,
  makeRoom,
  MAX_GROUPS_PER_CORRELATION,
  newestEvents,
  NONE,
  readMatch,
  type CorrelationFiring,
  type CorrelationMatch,
  type SlidingWindows,
} from './state.js';

/** How many matches of a group are kept one by one. */
export const MAX_STEPS = 1000;
/** In how many parts the timespan is divided to join the ones of each. */
export const PARTS = 500;

const groupsSchema = z.array(
  z.object({
    values: z.array(z.string()),
    /** Time of the newest match. */
    newest: timeSchema,
    /** The detector's clock when the group last took one. */
    seen: timeSchema,
    /**
     * Oldest first: when the newest of its matches was, how many they are and their sum. None
     * since it fired, until it takes the next one.
     */
    steps: z.array(z.object({ time: timeSchema, matches: z.number(), sum: z.number() })),
    /** The newest matches, for the events of the alert. */
    last: z.array(z.object({ time: timeSchema, events: z.array(eventRefSchema) })),
  }),
);
type Group = z.infer<typeof groupsSchema>[number];
type Step = Group['steps'][number];

/** Join the steps of the same part of the timespan. */
function join(steps: readonly Step[], partMs: number): Step[] {
  const joined: Step[] = [];
  for (const step of steps) {
    const last = joined.at(-1);
    if (last && Math.floor(last.time / partMs) === Math.floor(step.time / partMs)) {
      last.time = step.time;
      last.matches += step.matches;
      last.sum += step.sum;
    } else joined.push({ ...step });
  }
  return joined;
}

export class TallyState implements SlidingWindows {
  readonly rule: CompiledCorrelation;
  readonly nextEnd = Number.POSITIVE_INFINITY;
  private readonly groups = new Map<string, Group>();

  constructor(rule: CompiledCorrelation) {
    this.rule = rule;
  }

  get groupCount(): number {
    return this.groups.size;
  }

  end(): null {
    return null;
  }

  add(match: CorrelationMatch, clock: number = match.time): readonly CorrelationFiring[] | null {
    const { rule } = this;
    const { time, times = 1, events } = match;
    const said = readMatch(rule, match);
    if (said === null) return NONE;
    const sums = rule.type === 'value_sum';
    const number = sums ? numberOf(said.value) : 0;
    if (number === null) return NONE;

    const key = keyOf(said.group);
    let group = this.groups.get(key);
    if (group === undefined) {
      makeRoom(this.groups);
      group = { values: said.group, newest: time, seen: clock, steps: [], last: [] };
      this.groups.set(key, group);
    }
    if (time < group.newest - LATE_TOLERANCE_MS) return null;
    group.newest = group.steps.length === 0 ? time : Math.max(group.newest, time);
    group.seen = Math.max(group.seen, clock, time);
    const start = group.newest - rule.timespanMs;
    if (time < start) return NONE;

    const { steps, last } = group;
    let at = steps.length;
    while (at > 0 && (steps[at - 1]?.time ?? 0) > time) at -= 1;
    steps.splice(at, 0, { time, matches: times, sum: number * times });
    steps.splice(
      0,
      steps.findIndex((step) => step.time >= start),
    );
    if (steps.length > MAX_STEPS) group.steps = join(steps, rule.timespanMs / PARTS);
    last.push({ time, events: [...events] });
    if (last.length > 2 * MAX_ALERT_EVENTS) {
      group.last = last.sort((a, b) => a.time - b.time).slice(-MAX_ALERT_EVENTS);
    }

    const total = group.steps.reduce((all, step) => all + (sums ? step.sum : step.matches), 0);
    if (!meets(rule.limits, total)) return NONE;
    this.groups.delete(key);
    this.groups.set(key, { ...group, steps: [], last: [] });
    const inside = group.last.filter((one) => one.time >= start).flatMap((one) => one.events);
    return [firingOf(rule, group.values, newestEvents(inside), group.newest)];
  }

  evict(watermark: number): void {
    for (const [key, group] of this.groups) {
      if (watermark > group.seen + this.rule.timespanMs) this.groups.delete(key);
    }
  }

  clear(): void {
    this.groups.clear();
  }

  forget(match: CorrelationMatch): void {
    const said = readMatch(this.rule, match);
    if (said !== null) this.groups.delete(keyOf(said.group));
  }

  export(): Group[] {
    return [...this.groups.values()].map((group) => structuredClone(group));
  }

  read(saved: unknown): () => void {
    const kept = groupsSchema.parse(saved).slice(-MAX_GROUPS_PER_CORRELATION);
    return () => {
      this.clear();
      for (const group of kept) {
        if (group.values.length !== this.rule.groupBy.length) continue;
        this.groups.set(keyOf(group.values), group);
      }
    };
  }
}
