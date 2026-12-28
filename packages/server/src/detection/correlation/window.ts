/** A window of a group (`closing.ts`) and what a correlation can ask of its matches. */
import { MAX_ALERT_EVENTS } from '@centinela/shared';
import { z } from 'zod';
import { eventRefSchema, timeSchema } from '../snapshot.js';
import type { CompiledCorrelation } from '../types.js';
import { numberOf, Numbers } from './numbers.js';
import { MAX_KEPT } from './settings.js';
import { newestEvents, type CorrelationMatch, type EventRef } from './state.js';

export const windowSchema = z.object({
  start: timeSchema,
  clock: timeSchema,
  newest: timeSchema,
  matches: z.number().int().min(1),
  sum: z.number(),
  distinct: z.array(z.string()).max(MAX_KEPT + 1),
  numbers: z.array(z.array(z.number())).min(1).nullable(),
  events: z.array(eventRefSchema),
});
export type SavedWindow = z.infer<typeof windowSchema>;

export class Window {
  /** Time of its oldest match. */
  start = Number.POSITIVE_INFINITY;
  newest = Number.NEGATIVE_INFINITY;
  private matches = 0;
  private sum = 0;
  private readonly distinct = new Set<string>();
  private numbers: Numbers | null = null;
  private refs: EventRef[] = [];

  /** `clock` is the detector's when its first match arrived. */
  constructor(readonly clock: number) {}

  add({ type }: CompiledCorrelation, match: CorrelationMatch, value: string | undefined): void {
    const { times = 1 } = match;
    this.start = Math.min(this.start, match.time);
    this.newest = Math.max(this.newest, match.time);
    this.matches += times;
    if (type === 'temporal' || type === 'value_count') {
      // One more than a rule can ask for is enough to know that there are more.
      const named = type === 'temporal' ? match.ruleId : (value ?? '');
      if (this.distinct.size <= MAX_KEPT) this.distinct.add(named);
    } else {
      const number = numberOf(value) ?? 0;
      this.sum += number * times;
      if (type === 'value_median' || type === 'value_percentile') {
        for (let i = 0; i < times; i += 1) (this.numbers ??= new Numbers()).add(number);
      }
    }
    this.refs.push(...match.events);
    if (this.refs.length > 2 * MAX_ALERT_EVENTS) this.refs = newestEvents(this.refs);
  }

  /** The number that the condition is about. */
  number({ type, percentile }: CompiledCorrelation): number {
    switch (type) {
      case 'event_count':
        return this.matches;
      case 'value_sum':
        return this.sum;
      case 'value_avg':
        return this.sum / this.matches;
      case 'value_median':
      case 'value_percentile':
        return this.numbers?.percentile(percentile ?? 50) ?? Number.NaN;
      default:
        return this.distinct.size;
    }
  }

  /** The events of the newest matches, oldest first. */
  get events(): EventRef[] {
    return newestEvents(this.refs);
  }

  export(): SavedWindow {
    return {
      start: this.start,
      clock: this.clock,
      newest: this.newest,
      matches: this.matches,
      sum: this.sum,
      distinct: [...this.distinct],
      numbers: this.numbers?.export() ?? null,
      events: this.events.map((event) => ({ ...event })),
    };
  }

  static from(saved: SavedWindow): Window {
    const window = new Window(saved.clock);
    window.start = saved.start;
    window.newest = saved.newest;
    window.matches = saved.matches;
    window.sum = saved.sum;
    for (const value of saved.distinct) window.distinct.add(value.toLowerCase());
    window.numbers = saved.numbers && new Numbers(saved.numbers);
    window.refs = [...saved.events];
    return window;
  }
}
