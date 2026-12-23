/** The numbers that events say, and what a correlation asks of many of them. */

/**
 * There is one way to read each text with it, so one that is not a number is read once: with
 * the digits after the dot outside its group, a run of digits was tried cut at every place.
 */
const NUMBER = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i;
/** Up to here whole numbers are exact, and so many of them can be added without an overflow. */
const MOST = Number.MAX_SAFE_INTEGER;

/**
 * The number that a field says, or null when it says something else. One that is too big counts
 * as the biggest: whoever writes the logs cannot leave a sum short with it.
 */
export function numberOf(text: string | undefined): number | null {
  const trimmed = text?.trim() ?? '';
  return NUMBER.test(trimmed) ? Math.min(Math.max(Number(trimmed), -MOST), MOST) : null;
}

/** How many numbers are kept as they are. */
export const KEPT_NUMBERS = 1000;

/**
 * Numbers to ask for a percentile of. Up to `KEPT_NUMBERS` they are all kept and the answer is
 * exact. When there are more, those kept are put in order and one of every two stays, for the
 * two of them; and again among the ones that stand for two, and so on. So a million takes the
 * room of ten thousand, and the answer is one of those around the place it asks for: within one
 * percent of them, up to a million. The same numbers in the same order give the same answer.
 */
export class Numbers {
  /** In `levels[n]`, each number stands for 2ⁿ. */
  constructor(private readonly levels: number[][] = [[]]) {}

  add(number: number): void {
    this.levels[0]?.push(number);
    for (let n = 0; n < this.levels.length; n += 1) {
      const level = this.levels[n];
      if (level === undefined || level.length <= KEPT_NUMBERS) return;
      level.sort((a, b) => a - b);
      // An odd one out waits for the next time, so the total stays the same.
      const rest = level.length % 2 === 1 ? level.splice(-1) : [];
      (this.levels[n + 1] ??= []).push(...level.filter((_, i) => i % 2 === 0));
      this.levels[n] = rest;
    }
  }

  /**
   * The percentile `p`, 0 to 100, as PostgreSQL's `percentile_cont` and spreadsheets have it:
   * between two numbers, the part of the way that it falls. 50 is the median. NaN without any.
   */
  percentile(p: number): number {
    const sorted = this.levels
      .flatMap((level, n) => level.map((number) => ({ number, times: 2 ** n })))
      .sort((a, b) => a.number - b.number);
    const total = sorted.reduce((sum, { times }) => sum + times, 0);
    const at = (index: number): number => {
      let before = 0;
      for (const { number, times } of sorted) {
        before += times;
        if (index < before) return number;
      }
      return Number.NaN;
    };
    const place = (p / 100) * (total - 1);
    const below = at(Math.floor(place));
    const part = place - Math.floor(place);
    return part === 0 ? below : below + (at(Math.ceil(place)) - below) * part;
  }

  /** As plain data, which the constructor takes back. */
  export(): number[][] {
    return this.levels.map((level) => [...level]);
  }
}
