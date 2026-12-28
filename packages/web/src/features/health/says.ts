/** What the numbers of `GET /api/status` mean, in words (S46). */
import type { Status, StatusProblem } from '@centinela/shared';
import type { TFunction } from 'i18next';
import type { Formatters } from '../../lib/format';

/** While one of these lasts something is lost, or the alerts are late. */
const LOSING: ReadonlySet<StatusProblem['code']> = new Set([
  'records_changed',
  // Nobody has looked at it, and it can be somebody who wanted that (S74).
  'set_aside',
  'alerts_held',
  // Whoever has to be told is not, or a host goes quiet and nobody says it (S58).
  'work_stopped',
  'disk_full',
  'disk_low',
  'token_spent',
  'ingest_busy',
  // What a firewall sends over UDP is gone (S65).
  'collector_away',
  'lines_unread',
  // An alert comes and nobody is told (S54).
  'notices_stuck',
]);

export const losesSomething = ({ code }: StatusProblem): boolean => LOSING.has(code);

/** A problem in a few words, for the foot of the menu. */
export function shortOf(problem: StatusProblem, t: TFunction): string {
  switch (problem.code) {
    case 'hosts_silent':
      return t('health.short.hosts_silent', { count: problem.hosts });
    case 'connectors_failing':
      return t('health.short.connectors_failing', { count: problem.names.length });
    default:
      return t(`health.short.${problem.code}`);
  }
}

/** The first problem, and how many more there are. */
export function inShort(problems: readonly StatusProblem[], t: TFunction): string {
  const [first, ...others] = problems;
  if (first === undefined) return t('health.fine');
  const problem = shortOf(first, t);
  return others.length === 0 ? problem : t('health.andMore', { problem, count: others.length });
}

/** Past this part of the time, little more fits. */
const MUCH = 0.8;

/** How much of the time it works: what there is left is what more could arrive. */
export function busySays(busy: number, t: TFunction, format: Formatters): string {
  if (busy < 0.01) return t('health.figures.busyLittle');
  const percent = format.number(Math.round(busy * 100));
  return t(busy < MUCH ? 'health.figures.busy' : 'health.figures.busyMuch', { percent });
}

const LONG_DAYS = 365;

/** What there is to know of the room that is left. */
export function diskSays(
  { total, daysLeft }: NonNullable<Status['disk']>,
  database: Status['database'],
  t: TFunction,
  format: Formatters,
): string {
  const of = { total: format.bytes(total) };
  if (daysLeft === null) {
    return database.perDay === null
      ? t('health.figures.diskOf', of)
      : t('health.figures.diskFine', of);
  }
  return daysLeft > LONG_DAYS
    ? t('health.figures.diskLong', of)
    : t('health.figures.diskDays', { ...of, count: daysLeft });
}

/** How the database grows, and what is kept in it. */
export function databaseSays(
  { perDay, keepDays, keepBytes }: Status['database'],
  t: TFunction,
  format: Formatters,
): string[] {
  const grows =
    perDay === null
      ? t('health.figures.growsUnknown')
      : perDay > 0
        ? t('health.figures.grows', { size: format.bytes(perDay) })
        : t('health.figures.shrinks');
  const size = keepBytes === null ? '' : format.bytes(keepBytes);
  const keeps =
    keepDays === null
      ? keepBytes === null
        ? t('health.figures.keepAll')
        : t('health.figures.keepBytes', { size })
      : keepBytes === null
        ? t('health.figures.keepDays', { count: keepDays })
        : t('health.figures.keepBoth', { count: keepDays, size });
  return [grows, keeps];
}
