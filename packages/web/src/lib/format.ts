/**
 * Locale-aware formatting for the selected UI language: Latin American Spanish (`es-419`)
 * or US English. Dates are shown in the browser's time zone; `<time dateTime>` keeps UTC.
 * Times use the 24-hour clock in both languages (S50b-01): it is how the logs next to them
 * write theirs, and every time of a column takes the same room.
 */
import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';

export function localeFor(language: string | undefined): string {
  return language?.startsWith('es') ? 'es-419' : 'en-US';
}

export interface Formatters {
  /** The day alone, e.g. "Oct 27, 2026". */
  date(iso: string): string;
  /** A calendar day written `YYYY-MM-DD`, which is the same day in every time zone. */
  day(isoDate: string): string;
  locale: string;
  dateTime(iso: string): string;
  time(iso: string): string;
  /** Month, day and time, with the year when it is not of these months. */
  shortDateTime(iso: string): string;
  /** The same with seconds, for log events. */
  eventTime(iso: string): string;
  number(value: number): string;
  /** Time of day with seconds, e.g. "03:18:00". */
  timeWithSeconds(iso: string): string;
  /** "12 minutes ago", relative to `now`. */
  relative(iso: string, now?: number): string;
  /** A span of time, e.g. "2m 24s", or "2 min 24 s" in Spanish. */
  span(ms: number): string;
  bytes(value: number): string;
  durationMs(value: number): string;
  /** "a, b and c", in parts: the elements and what goes between them. */
  list(values: readonly string[]): Array<{ type: 'element' | 'literal'; value: string }>;
}

/** Ten months. From then on a day and its month can be of this year or of another. */
const NEEDS_ITS_YEAR_MS = 300 * 86_400_000;

/** Whether a date says too little without its year. A log that is uploaded can be years old. */
export const needsItsYear = (iso: string): boolean =>
  Math.abs(Date.now() - Date.parse(iso)) >= NEEDS_ITS_YEAR_MS;

export function createFormatters(locale: string): Formatters {
  const hourCycle = 'h23';
  const dateTime = new Intl.DateTimeFormat(locale, {
    dateStyle: 'medium',
    timeStyle: 'medium',
    hourCycle,
  });
  const date = new Intl.DateTimeFormat(locale, { dateStyle: 'medium' });
  const day = new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeZone: 'UTC' });
  const withYear = (options: Intl.DateTimeFormatOptions) => {
    const near = new Intl.DateTimeFormat(locale, options);
    const far = new Intl.DateTimeFormat(locale, { ...options, year: 'numeric' });
    return (iso: string): string => (needsItsYear(iso) ? far : near).format(new Date(iso));
  };
  const shortDateTime = withYear({
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle,
  });
  const time = new Intl.DateTimeFormat(locale, { hour: '2-digit', minute: '2-digit', hourCycle });
  const eventTime = withYear({
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle,
  });
  const timeWithSeconds = new Intl.DateTimeFormat(locale, {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle,
  });
  const relative = new Intl.RelativeTimeFormat(locale, { numeric: 'auto', style: 'long' });
  // The narrow units ("49s"), with the space Spanish puts between a number and its unit. Those of
  // Latin America write three days as "3 dd.", which nobody does, and those of Spain "3d".
  const spanish = locale.startsWith('es');
  const unitGap = spanish ? ' ' : '';
  const unit = (value: number, name: 'hour' | 'minute' | 'second' | 'day') =>
    new Intl.NumberFormat(spanish ? 'es' : locale, {
      style: 'unit',
      unit: name,
      unitDisplay: 'narrow',
    })
      .formatToParts(value)
      .filter((part) => part.type !== 'literal')
      .map((part) => part.value)
      .join(unitGap);
  const number = new Intl.NumberFormat(locale);
  const seconds = new Intl.NumberFormat(locale, { maximumFractionDigits: 2 });
  const units = ['B', 'kB', 'MB', 'GB', 'TB'] as const;
  const decimal = new Intl.NumberFormat(locale, { maximumFractionDigits: 1 });
  const list = new Intl.ListFormat(locale, { type: 'conjunction' });

  return {
    locale,
    date: (iso) => date.format(new Date(iso)),
    day: (isoDate) => {
      const time = Date.parse(`${isoDate}T00:00:00Z`);
      // A rule's date is its author's text: one that is not a date is shown as written.
      return Number.isNaN(time) ? isoDate : day.format(time);
    },
    dateTime: (iso) => dateTime.format(new Date(iso)),
    time: (iso) => time.format(new Date(iso)),
    shortDateTime,
    eventTime,
    number: (value) => number.format(value),
    timeWithSeconds: (iso) => timeWithSeconds.format(new Date(iso)),
    relative: (iso, now = Date.now()) => {
      const seconds = Math.round((Date.parse(iso) - now) / 1000);
      if (Math.abs(seconds) < 60) return relative.format(seconds, 'second');
      // Each is rounded before it is compared: 59 minutes and a half are an hour, not 60 minutes.
      const minutes = Math.round(seconds / 60);
      if (Math.abs(minutes) < 60) return relative.format(minutes, 'minute');
      const hours = Math.round(seconds / 3600);
      if (Math.abs(hours) < 24) return relative.format(hours, 'hour');
      return relative.format(Math.round(seconds / 86_400), 'day');
    },
    span: (ms) => {
      const total = Math.max(0, Math.round(ms / 1000));
      const days = Math.floor(total / 86_400);
      const hours = Math.floor((total % 86_400) / 3600);
      const minutes = Math.floor((total % 3600) / 60);
      const seconds = total % 60;
      const parts: string[] = [];
      if (days) parts.push(unit(days, 'day'));
      if (hours) parts.push(unit(hours, 'hour'));
      if (minutes && !days) parts.push(unit(minutes, 'minute'));
      if (!days && !hours && (seconds || parts.length === 0)) parts.push(unit(seconds, 'second'));
      return parts.join(' ');
    },
    bytes: (value) => {
      let unit = 0;
      let scaled = value;
      while (scaled >= 1000 && unit < units.length - 1) {
        scaled /= 1000;
        unit += 1;
      }
      return `${decimal.format(scaled)} ${units[unit] ?? 'B'}`;
    },
    durationMs: (value) =>
      value < 1000 ? `${number.format(Math.round(value))} ms` : `${seconds.format(value / 1000)} s`,
    list: (values) => list.formatToParts(values),
  };
}

export function useFormat(): Formatters {
  const { i18n } = useTranslation();
  const locale = localeFor(i18n.resolvedLanguage ?? i18n.language);
  return useMemo(() => createFormatters(locale), [locale]);
}
