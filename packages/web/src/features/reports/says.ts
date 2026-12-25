/** A week in a few sentences (S35): what somebody would say of it if they were asked. */
import { LEVELS, type LevelCounts, type WeekReport } from '@centinela/shared';
import type { TFunction } from 'i18next';
import type { Formatters } from '../../lib/format';

export const totalOf = (counts: LevelCounts): number =>
  LEVELS.reduce((total, level) => total + counts[level], 0);

/** Those that somebody has to look at the same day. */
export const severeOf = ({ high, critical }: LevelCounts): number => high + critical;

export const isOver = ({ at, to }: Pick<WeekReport, 'at' | 'to'>): boolean =>
  Date.parse(at) >= Date.parse(to);

/** Its alerts, its cases and what is left: a paragraph for each, of whole sentences. */
export function saysOf(report: WeekReport, t: TFunction, format: Formatters): string[] {
  const { cases, pending } = report;
  const counted = (count: number) => ({ count, value: format.number(count) });
  const opened = ({ opened: count, toOpen }: WeekReport['cases']) =>
    toOpen === null
      ? t('reports.week.says.opened', counted(count))
      : t('reports.week.says.openedAfter', {
          ...counted(count),
          span: format.span(toOpen * 1000),
        });
  const paragraphs = [
    saysOfAlerts(report, t, format),
    [
      ...(cases.opened > 0 ? [opened(cases)] : []),
      ...(cases.closed > 0 ? [t('reports.week.says.closed', counted(cases.closed))] : []),
    ],
    pending !== null && nothingLeft(pending) ? [t('reports.week.says.nothingLeft')] : [],
  ];
  return paragraphs.flatMap((sentences) => (sentences.length === 0 ? [] : [sentences.join(' ')]));
}

function saysOfAlerts(report: WeekReport, t: TFunction, format: Formatters): string[] {
  const { byLevel, before: then, outcome } = report.alerts;
  const counted = (count: number) => ({ count, value: format.number(count) });
  const [all, before] = [totalOf(byLevel), totalOf(then)];
  const over = isOver(report);
  if (all === 0) return [t(over ? 'reports.week.says.none' : 'reports.week.says.noneYet')];
  return [
    howMany(),
    severity(),
    ...(outcome.truePositive > 0
      ? [t('reports.week.says.real', counted(outcome.truePositive))]
      : []),
  ];

  function howMany(): string {
    if (before === 0) return t(`reports.week.says.${over ? 'first' : 'yetFirst'}`, counted(all));
    // Half a week against a whole one would always look better than it is.
    if (!over) {
      return t('reports.week.says.yet', { ...counted(all), before: format.number(before) });
    }
    if (all === before) return t('reports.week.says.same', counted(all));
    const change = format.number(Math.abs(all - before));
    return t(`reports.week.says.${all > before ? 'more' : 'fewer'}`, { ...counted(all), change });
  }

  function severity(): string {
    const [severe, open] = [severeOf(byLevel), outcome.openSevere];
    if (severe === 0) return t('reports.week.says.notSevere');
    if (open === 0) return t('reports.week.says.severeDone', counted(severe));
    if (open === severe) return t('reports.week.says.severeOpen', counted(severe));
    return t('reports.week.says.severeSome', { ...counted(open), severe: format.number(severe) });
  }
}

export const nothingLeft = ({
  unseen,
  openCases,
  silentHosts,
}: NonNullable<WeekReport['pending']>): boolean =>
  totalOf(unseen) === 0 && openCases === 0 && silentHosts.total === 0;
