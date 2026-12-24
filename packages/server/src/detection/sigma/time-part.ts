/**
 * The parts of a date that a rule can compare (`minute`, `hour`, `day`, `week`, `month`, `year`).
 * They are the numbers that the event has written, in the time zone that it was written in: the
 * specification converts neither zones nor formats.
 */
export const TIME_UNITS = ['minute', 'hour', 'day', 'week', 'month', 'year'] as const;
export type TimeUnit = (typeof TIME_UNITS)[number];

export const isTimeUnit = (name: string): name is TimeUnit =>
  (TIME_UNITS as readonly string[]).includes(name);

/** The least and the most that each can be. A year can have 53 weeks (ISO 8601). */
export const TIME_LIMITS: Readonly<Record<TimeUnit, readonly [number, number]>> = {
  minute: [0, 59],
  hour: [0, 23],
  day: [1, 31],
  week: [1, 53],
  month: [1, 12],
  year: [1, 9999],
};

/** `2026-12-23`, `2026-12-23 22:15:19.720`, `2026-12-23T22:15:19Z`, with an offset or not. */
const DATE =
  /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::\d{2}(?:[.,]\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;
/** Longer than any date. */
const MAX_LENGTH = 40;
const DAY_MS = 86_400_000;

/** The week of ISO 8601: the first one is the one that has the first Thursday of the year. */
function weekOf(year: number, month: number, day: number): number {
  const date = Date.UTC(year, month - 1, day);
  const fromMonday = (new Date(date).getUTCDay() + 6) % 7;
  const thursday = date + (3 - fromMonday) * DAY_MS;
  const first = Date.UTC(new Date(thursday).getUTCFullYear(), 0, 1);
  return Math.floor((thursday - first) / (7 * DAY_MS)) + 1;
}

/** Undefined when the text is not a date, or does not have that part. */
export function timePart(text: string | undefined, unit: TimeUnit): number | undefined {
  if (text === undefined || text.length > MAX_LENGTH) return undefined;
  const parts = DATE.exec(text.trim());
  if (parts === null) return undefined;
  const [, year = '', month = '', day = '', hour, minute] = parts;
  switch (unit) {
    case 'minute':
      return minute === undefined ? undefined : Number(minute);
    case 'hour':
      return hour === undefined ? undefined : Number(hour);
    case 'day':
      return Number(day);
    case 'week':
      return weekOf(Number(year), Number(month), Number(day));
    case 'month':
      return Number(month);
    case 'year':
      return Number(year);
  }
}
