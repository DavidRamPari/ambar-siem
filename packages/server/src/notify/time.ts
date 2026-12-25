/** Whether it is a time to tell somebody, where they are (S34). */
import { LEVELS, mondayOf, type DestinationRules, type Level } from '@centinela/shared';

/** What a clock on the wall says. */
export interface LocalTime {
  /** `2026-12-24`. */
  day: string;
  /** 1 is Monday and 7 is Sunday. */
  weekday: number;
  /** `08:30`. */
  time: string;
}

const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

export function localTime(now: Date, timeZone: string): LocalTime {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone,
    weekday: 'short',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  }).formatToParts(now);
  const part = (type: Intl.DateTimeFormatPartTypes) =>
    parts.find((found) => found.type === type)?.value ?? '';
  return {
    day: `${part('year')}-${part('month')}-${part('day')}`,
    weekday: WEEKDAYS.indexOf(part('weekday')) + 1,
    time: `${part('hour')}:${part('minute')}`,
  };
}

/** Whether `now` is in the working hours; always, when every hour is the same. */
export function inWorkingHours({ hours, timeZone }: DestinationRules, now: Date): boolean {
  if (hours === null) return true;
  const { weekday, time } = localTime(now, timeZone);
  return hours.days.includes(weekday) && time >= hours.from && time < hours.to;
}

/** When a new alert is told: at once, when the working hours begin, or never. */
export function whenTold(
  { level: least, hours }: DestinationRules,
  level: Level,
  working: boolean,
): 'now' | 'later' | 'never' {
  const reaches = (from: Level | null) =>
    from !== null && LEVELS.indexOf(level) >= LEVELS.indexOf(from);
  if (working) return reaches(least) ? 'now' : 'never';
  if (reaches(hours?.outside ?? null)) return 'now';
  return reaches(least) ? 'later' : 'never';
}

const minutesOf = (time: string) => Number(time.slice(0, 2)) * 60 + Number(time.slice(3, 5));

/** A server that was off at the time of the summary makes it when it is back, until here. */
const LATE_MINUTES = 6 * 60;

/** The last summary whose time has come, by its day: today, or the Monday of this week. */
export function lastSummary(
  { summaryAt, summaryOf, timeZone }: DestinationRules,
  now: Date,
): string | null {
  if (summaryAt === null) return null;
  const { day, time } = localTime(now, timeZone);
  const own = summaryOf === 'week' ? mondayOf(day) : day;
  return day > own || time >= summaryAt ? own : null;
}

/** The day of the summary that is to be made now, or null; `lastDay` is the one of the last. */
export function summaryDue(
  rules: DestinationRules,
  lastDay: string | null,
  now: Date,
): string | null {
  const due = lastSummary(rules, now);
  if (due === null || rules.summaryAt === null || (lastDay !== null && lastDay >= due)) return null;
  // The one of a week is worth reading on another day of the next one.
  if (rules.summaryOf === 'week') return due;
  const late = minutesOf(localTime(now, rules.timeZone).time) - minutesOf(rules.summaryAt);
  return late <= LATE_MINUTES ? due : null;
}
