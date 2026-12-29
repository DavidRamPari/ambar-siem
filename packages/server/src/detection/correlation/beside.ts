/**
 * What comes long after something newer of its own group (S80, ARCHITECTURE §6): the log of last
 * month that somebody uploads when the one of this week is there already, or what a host kept
 * while it had no network. The window of a group is that of its newest match, so there was no
 * place for it: five days of guessed passwords, uploaded after the week that followed them, raised
 * nothing.
 *
 * So a group can have another window beside the one of now, for what is behind it. What comes in
 * it is in order among itself, as the lines of a file are. When something is behind that one too,
 * as the file of the month before, the window begins again there.
 */
import type { CompiledCorrelation } from '../types.js';
import {
  NONE,
  type CorrelationFiring,
  type CorrelationMatch,
  type CorrelationWindows,
  type SlidingWindows,
} from './state.js';

export class BesideNow implements CorrelationWindows {
  readonly nextEnd = Number.POSITIVE_INFINITY;
  private readonly now: SlidingWindows;
  private readonly past: SlidingWindows;

  constructor(windows: () => SlidingWindows) {
    this.now = windows();
    this.past = windows();
  }

  get rule(): CompiledCorrelation {
    return this.now.rule;
  }

  get groupCount(): number {
    return this.now.groupCount + this.past.groupCount;
  }

  add(match: CorrelationMatch, clock?: number): readonly CorrelationFiring[] {
    const fired = this.now.add(match, clock) ?? this.past.add(match, clock);
    if (fired !== null) return fired;
    this.past.forget(match);
    return this.past.add(match, clock) ?? NONE;
  }

  end(): null {
    return null;
  }

  evict(watermark: number): void {
    this.now.evict(watermark);
    this.past.evict(watermark);
  }

  clear(): void {
    this.now.clear();
    this.past.clear();
  }

  export(): unknown[] {
    return this.now.export();
  }

  exportPast(): unknown[] {
    return this.past.export();
  }

  read(groups: unknown, past: unknown = []): () => void {
    const both = [this.now.read(groups), this.past.read(past)];
    return () => {
      for (const put of both) put();
    };
  }
}
