/** When the days of a week begin, where the reader is (S35). */
import { addDays } from '@centinela/shared';
import { localTime } from '../notify/time.js';

const MINUTE_MS = 60_000;
/** No place is further than this from UTC. */
const FURTHEST_MINUTES = 15 * 60;

/**
 * The first moment of a day in a time zone. Not every day begins at midnight: where the clocks
 * change at that time, there are days that begin at one.
 */
export function startOfDay(day: string, timeZone: string): Date {
  const utc = Date.parse(`${day}T00:00:00Z`);
  // The last minute that is known to be of the day before, and the first that is not.
  let before = -FURTHEST_MINUTES;
  let from = FURTHEST_MINUTES;
  while (from - before > 1) {
    const middle = Math.floor((before + from) / 2);
    if (localTime(new Date(utc + middle * MINUTE_MS), timeZone).day < day) before = middle;
    else from = middle;
  }
  return new Date(utc + from * MINUTE_MS);
}

export interface WeekDay {
  /** `2026-12-14`. */
  day: string;
  from: Date;
}

/** The seven days of the week of a Monday, when it ends, and when the one before began. */
export function daysOfWeek(
  monday: string,
  timeZone: string,
): { before: Date; days: WeekDay[]; to: Date } {
  const start = (days: number) => startOfDay(addDays(monday, days), timeZone);
  return {
    before: start(-7),
    days: [0, 1, 2, 3, 4, 5, 6].map((i) => ({ day: addDays(monday, i), from: start(i) })),
    to: start(7),
  };
}
