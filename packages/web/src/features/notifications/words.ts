/** What a destination is told and when (S34), said in one line each. */
import type { DestinationRules } from '@centinela/shared';
import type { TFunction } from 'i18next';
import { useTranslation } from 'react-i18next';
import { useFormat, type Formatters } from '../../lib/format';

/** "Mon", "lun": 1 is Monday. The first of January of 2024 was one. */
export const weekday = (day: number, locale: string, weekdayStyle: 'short' | 'long' = 'short') =>
  new Intl.DateTimeFormat(locale, { weekday: weekdayStyle, timeZone: 'UTC' }).format(
    Date.UTC(2024, 0, day),
  );

const capital = (text: string, locale: string) =>
  text.charAt(0).toLocaleUpperCase(locale) + text.slice(1);

const joined = (format: Formatters, values: readonly string[]) =>
  format
    .list(values)
    .map(({ value }) => value)
    .join('');

function toldOf(
  t: TFunction,
  { locale }: Formatters,
  { level, cases, summaryAt, summaryOf }: DestinationRules,
): string {
  const parts = [
    ...(level === null ? [] : [t(`notifications.told.alerts.${level}`)]),
    ...(cases ? [t('notifications.told.cases')] : []),
    ...(summaryAt === null
      ? []
      : [
          t(summaryOf === 'week' ? 'notifications.told.week' : 'notifications.told.summary', {
            time: summaryAt,
          }),
        ]),
  ];
  return capital(parts.join(', '), locale);
}

/** "Mon to Fri" for days that follow each other, "Mon, Wed" for those that do not. */
function daysOf(t: TFunction, format: Formatters, days: readonly number[]): string {
  const [first = 1] = days;
  const last = days.at(-1) ?? first;
  if (days.length === 7) return t('notifications.when.everyDay');
  const name = (day: number) => weekday(day, format.locale);
  return days.length > 2 && last - first === days.length - 1
    ? t('notifications.when.range', { from: name(first), to: name(last) })
    : joined(format, days.map(name));
}

function whenOf(t: TFunction, format: Formatters, rules: DestinationRules): string {
  const { hours, level, cases } = rules;
  // The hours are for what happens; the summary has its own.
  if (level === null && !cases) {
    const often = rules.summaryOf === 'week' ? 'onceAWeek' : 'everyDay';
    return capital(t(`notifications.when.${often}`), format.locale);
  }
  if (hours === null) return t('notifications.when.always');
  const { from, to, outside } = hours;
  const days = capital(daysOf(t, format, hours.days), format.locale);
  const during = t('notifications.when.hours', { days, from, to });
  return outside === null || level === null
    ? during
    : `${during} ${t(`notifications.when.outside.${outside}`)}`;
}

export function useRulesInWords(): (rules: DestinationRules) => { told: string; when: string } {
  const { t } = useTranslation();
  const format = useFormat();
  return (rules) => ({ told: toldOf(t, format, rules), when: whenOf(t, format, rules) });
}
