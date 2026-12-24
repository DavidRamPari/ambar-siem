/**
 * Correlations that time decides (S24, ARCHITECTURE §6): the ones that ask for less than a
 * number, for exactly one or for an average, which no match can settle because the next one
 * could change it.
 *
 * - `WindowState`: a window begins with the first match of a group and lasts one timespan.
 *   What there was in it decides, once, and the next match begins another one.
 * - `SilenceState`: only a whole timespan without a match of the group meets the condition.
 *
 * A group is known from its first match, so what never happened is not missed. Time is the
 * detector's, which the events of every source move: nothing here reads a clock. And each
 * decision waits another minute, or another timespan when that is less, so that a match that
 * arrives late is there with the others.
 */
import { z } from 'zod';
import { eventRefSchema, timeSchema } from '../snapshot.js';
import type { CompiledCorrelation } from '../types.js';
import { Agenda } from './agenda.js';
import { numberOf } from './numbers.js';
import { meets } from './settings.js';
import {
  firingOf,
  LATE_TOLERANCE_MS,
  makeRoom,
  MAX_GROUPS_PER_CORRELATION,
  newestEvents,
  NONE,
  readMatch,
  type CorrelationFiring,
  type CorrelationMatch,
  type CorrelationWindows,
} from './state.js';
import { Window, windowSchema } from './window.js';

/** How much later than it ends a timespan is decided. */
export const waitOf = ({ timespanMs }: Pick<CompiledCorrelation, 'timespanMs'>): number =>
  Math.min(LATE_TOLERANCE_MS, timespanMs);

// ---- decided when a window ends ----------------------------------------------------------

interface WindowGroup {
  values: string[];
  /** The one that is decided next. */
  current: Window | null;
  /** The matches after it, while it waits for late ones. */
  next: Window | null;
  /** The last one that was decided, while nothing came after it and that would decide too. */
  last: Window | null;
}

const windowGroupsSchema = z.array(
  z.object({
    values: z.array(z.string()),
    current: windowSchema.nullable(),
    next: windowSchema.nullable(),
    last: windowSchema.nullable(),
  }),
);

/** Whether a match says a number, for the correlations that need one. */
const saysEnough = ({ type }: CompiledCorrelation, value: string | undefined): boolean =>
  !type.startsWith('value_') || type === 'value_count' || numberOf(value) !== null;

export class WindowState implements CorrelationWindows {
  readonly rule: CompiledCorrelation;
  private readonly groups = new Map<string, WindowGroup>();
  private readonly agenda = new Agenda((key) => this.endOf(this.groups.get(key)));
  /** Whether a timespan with nothing in it meets the condition. */
  private readonly nothingMeets: boolean;

  constructor(rule: CompiledCorrelation) {
    this.rule = rule;
    const counts = ['event_count', 'value_count', 'temporal'].includes(rule.type);
    this.nothingMeets = counts && meets(rule.limits, 0);
  }

  get groupCount(): number {
    return this.groups.size;
  }

  get nextEnd(): number {
    return this.agenda.next;
  }

  /** How many ends it keeps a note of: not many more than twice its groups. */
  get notes(): number {
    return this.agenda.size;
  }

  /** When a group is decided: on the detector's clock, or in the time of its own matches. */
  private endOf(group: WindowGroup | undefined, of: 'clock' | 'start' = 'clock'): number {
    const window = group?.current ?? group?.last;
    if (group === undefined || !window) return Number.POSITIVE_INFINITY;
    const timespans = group.current === null ? 2 : 1;
    return window[of] + timespans * this.rule.timespanMs + waitOf(this.rule);
  }

  add(match: CorrelationMatch, clock: number = match.time): readonly CorrelationFiring[] {
    const { rule } = this;
    const { time } = match;
    const said = readMatch(rule, match);
    if (said === null || !saysEnough(rule, said.value)) return NONE;
    const key = JSON.stringify(said.group);
    const fired: CorrelationFiring[] = [];
    let group = this.groups.get(key);
    // The source of the group can be far behind the detector's clock, or catching up with it.
    while (group !== undefined && time >= this.endOf(group, 'start')) {
      const firing = this.decide(key, group);
      if (firing) fired.push(firing);
      group = this.groups.get(key);
    }
    if (group === undefined) {
      this.makeRoom();
      group = { values: said.group, current: null, next: null, last: null };
      this.groups.set(key, group);
    }
    const newest = (group.next ?? group.current ?? group.last)?.newest ?? -Infinity;
    if (time < newest - waitOf(rule)) return fired;
    // The window it belongs to was decided without it.
    if (group.last && time <= group.last.start + rule.timespanMs) return fired;

    let place: 'current' | 'next' = 'current';
    if (group.current && time > group.current.start + rule.timespanMs) place = 'next';
    const window = (group[place] ??= new Window(Math.max(clock, time)));
    window.add(rule, match, said.value);
    group.last = null;
    this.agenda.note(key);
    return fired;
  }

  /** Decide the window that ended, or that nothing came in the timespan after the last one. */
  private decide(key: string, group: WindowGroup): CorrelationFiring | null {
    const { rule } = this;
    const { values, current, last } = group;
    let firing: CorrelationFiring | null = null;
    if (current) {
      const met = meets(rule.limits, current.number(rule));
      if (met) firing = firingOf(rule, values, current.events, current.newest);
      group.current = group.next;
      group.next = null;
      // One alert is enough for a group that said too little and then nothing.
      if (group.current === null && this.nothingMeets && !met) group.last = current;
    } else if (last) {
      firing = firingOf(rule, values, last.events, last.start + 2 * rule.timespanMs);
      group.last = null;
    }
    if (group.current === null && group.last === null) this.groups.delete(key);
    this.agenda.note(key);
    return firing;
  }

  end(): CorrelationFiring | null {
    const key = this.agenda.take();
    const group = key === undefined ? undefined : this.groups.get(key);
    return key === undefined || group === undefined ? null : this.decide(key, group);
  }

  /** The oldest group goes when they are too many, and the note of its end with it. */
  private makeRoom(): void {
    const gone = makeRoom(this.groups);
    if (gone !== undefined) this.agenda.forget(gone);
  }

  evict(): void {
    // Every group comes to its end.
  }

  clear(): void {
    this.groups.clear();
    this.agenda.clear();
  }

  export(): z.infer<typeof windowGroupsSchema> {
    return [...this.groups.values()].map(({ values, current, next, last }) => ({
      values: [...values],
      current: current?.export() ?? null,
      next: next?.export() ?? null,
      last: last?.export() ?? null,
    }));
  }

  read(saved: unknown): () => void {
    const kept = windowGroupsSchema.parse(saved).slice(-MAX_GROUPS_PER_CORRELATION);
    return () => {
      this.clear();
      for (const { values, current, next, last } of kept) {
        if (values.length !== this.rule.groupBy.length || (!current && !last)) continue;
        const key = JSON.stringify(values);
        this.groups.set(key, {
          values,
          current: current && Window.from(current),
          next: next && Window.from(next),
          last: last && Window.from(last),
        });
        this.agenda.note(key);
      }
    };
  }
}

// ---- decided by a silence ----------------------------------------------------------------

const quietGroupsSchema = z.array(
  z.object({
    values: z.array(z.string()),
    /** Time of its newest match. */
    newest: timeSchema,
    /** The detector's clock when it last took one. */
    seen: timeSchema,
    /** Those of its newest match. */
    events: z.array(eventRefSchema),
  }),
);
type QuietGroup = z.infer<typeof quietGroupsSchema>[number];

export class SilenceState implements CorrelationWindows {
  readonly rule: CompiledCorrelation;
  private readonly groups = new Map<string, QuietGroup>();
  private readonly agenda = new Agenda((key) => this.endOf(this.groups.get(key)));

  constructor(rule: CompiledCorrelation) {
    this.rule = rule;
  }

  get groupCount(): number {
    return this.groups.size;
  }

  get nextEnd(): number {
    return this.agenda.next;
  }

  /** How many ends it keeps a note of: not many more than twice its groups. */
  get notes(): number {
    return this.agenda.size;
  }

  private endOf(group: QuietGroup | undefined, of: 'seen' | 'newest' = 'seen'): number {
    if (group === undefined) return Number.POSITIVE_INFINITY;
    return group[of] + this.rule.timespanMs + waitOf(this.rule);
  }

  add(match: CorrelationMatch, clock: number = match.time): readonly CorrelationFiring[] {
    const { time } = match;
    const said = readMatch(this.rule, match);
    if (said === null) return NONE;
    const key = JSON.stringify(said.group);
    const known = this.groups.get(key);
    const fired = known && time >= this.endOf(known, 'newest') ? this.decide(key, known) : null;
    const group = fired === null ? known : undefined;
    const seen = Math.max(clock, time, group?.seen ?? -Infinity);
    if (group !== undefined && time < group.newest) group.seen = seen;
    else {
      if (group === undefined) this.makeRoom();
      const events = newestEvents(match.events);
      this.groups.set(key, { values: said.group, newest: time, seen, events });
    }
    this.agenda.note(key);
    return fired === null ? NONE : [fired];
  }

  /** The group was silent for a whole timespan. It is known again when it comes back. */
  private decide(key: string, { values, newest, events }: QuietGroup): CorrelationFiring {
    this.groups.delete(key);
    return firingOf(this.rule, values, events, newest + this.rule.timespanMs);
  }

  end(): CorrelationFiring | null {
    const key = this.agenda.take();
    const group = key === undefined ? undefined : this.groups.get(key);
    return key === undefined || group === undefined ? null : this.decide(key, group);
  }

  /** The oldest group goes when they are too many, and the note of its end with it. */
  private makeRoom(): void {
    const gone = makeRoom(this.groups);
    if (gone !== undefined) this.agenda.forget(gone);
  }

  evict(): void {
    // Every group comes to its end.
  }

  clear(): void {
    this.groups.clear();
    this.agenda.clear();
  }

  export(): QuietGroup[] {
    return [...this.groups.values()].map((group) => structuredClone(group));
  }

  read(saved: unknown): () => void {
    const kept = quietGroupsSchema.parse(saved).slice(-MAX_GROUPS_PER_CORRELATION);
    return () => {
      this.clear();
      for (const group of kept) {
        if (group.values.length !== this.rule.groupBy.length) continue;
        const key = JSON.stringify(group.values);
        this.groups.set(key, group);
        this.agenda.note(key);
      }
    };
  }
}
