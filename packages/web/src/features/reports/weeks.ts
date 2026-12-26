/** Which week a summary is of (S35): days of the calendar of whoever looks, without hours. */
import { addDays, mondayOf } from '@centinela/shared';

/** What the calendar on the wall says: `2026-12-24`. */
function today(now: Date): string {
  const two = (part: number) => String(part).padStart(2, '0');
  return `${now.getFullYear()}-${two(now.getMonth() + 1)}-${two(now.getDate())}`;
}

/** The Monday of the week in which we are. */
export const thisWeek = (now: Date): string => mondayOf(today(now));

/** The last one that is over, which is the one to tell somebody about. */
export const lastWeek = (now: Date): string => addDays(thisWeek(now), -7);

/** "December 14 – 20, 2026", in the language of `locale`. */
export function weekRange(week: string, locale: string): string {
  const format = new Intl.DateTimeFormat(locale, { dateStyle: 'long', timeZone: 'UTC' });
  const at = (day: string) => Date.parse(`${day}T00:00:00Z`);
  return format.formatRange(at(week), at(addDays(week, 6)));
}

/** "14 – 20 dic", for the head of a column. */
export function weekShort(week: string, locale: string): string {
  const format = new Intl.DateTimeFormat(locale, {
    day: 'numeric',
    month: 'short',
    timeZone: 'UTC',
  });
  const at = (day: string) => Date.parse(`${day}T00:00:00Z`);
  return format.formatRange(at(week), at(addDays(week, 6)));
}
