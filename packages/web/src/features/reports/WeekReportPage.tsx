/**
 * The summary of a week (S35): one page for whoever decides and does not look at the dashboard.
 * It begins with what they would ask, in sentences, and has the numbers behind them.
 */
import {
  LEVELS,
  addDays,
  firstSentence,
  type Case,
  type LevelCounts,
  type WeekReport,
  type WeekRule,
} from '@centinela/shared';
import { clsx } from 'clsx';
import { ChevronLeft, ChevronRight, type LucideIcon } from 'lucide-react';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useSearchParams } from 'react-router';
import { LevelPips, SeverityBadge } from '../../components/ui/Badges';
import { ButtonLink } from '../../components/ui/Button';
import { PageHeader } from '../../components/ui/PageHeader';
import { LoadingRegion, SkeletonLines } from '../../components/ui/Skeleton';
import { ErrorState } from '../../components/ui/States';
import { useDocumentTitle } from '../../lib/document-title';
import { useFormat } from '../../lib/format';
import { ownTimeZone } from '../../lib/time-zone';
import { casePath, personName } from '../cases/links';
import { useWeekReport } from './hooks';
import { weekIn, weekPath } from './links';
import { isOver, nothingLeft, saysOf, severeOf, totalOf } from './says';
import { OwnWords, PrintButton, RulesBy, Sheet, SheetHeading, SheetSection } from './Sheet';
import { lastWeek, thisWeek, weekRange, weekShort } from './weeks';

const FROM_WORST = LEVELS.toReversed();

export default function WeekReportPage() {
  const { t } = useTranslation();
  const format = useFormat();
  const [params] = useSearchParams();
  const now = new Date();
  const { week, waiting } = useWeekToShow(weekIn(params), now);
  const report = useWeekReport(week, ownTimeZone());
  const range = weekRange(week, format.locale);
  useDocumentTitle(t('reports.week.documentTitle', { range }));
  return (
    <>
      <div className="print:hidden">
        <PageHeader
          title={t('reports.title')}
          description={t('reports.week.description')}
          actions={
            <>
              <nav aria-label={t('reports.title')} className="flex gap-2">
                <WeekLink to={addDays(week, -7)} icon={ChevronLeft}>
                  {t('reports.week.previous')}
                </WeekLink>
                <WeekLink to={week < thisWeek(now) ? addDays(week, 7) : null} icon={ChevronRight}>
                  {t('reports.week.next')}
                </WeekLink>
              </nav>
              {week === thisWeek(now) ? null : (
                <ButtonLink to={weekPath(thisWeek(now))}>{t('reports.week.current')}</ButtonLink>
              )}
              {report.data ? <PrintButton /> : null}
            </>
          }
        />
      </div>
      {report.data && !waiting ? (
        <WeekSheet key={week} report={report.data} range={range} />
      ) : report.isError ? (
        <ErrorState error={report.error} onRetry={() => report.refetch()} />
      ) : (
        <LoadingRegion
          label={t('reports.loading')}
          className="mx-auto max-w-[860px] rounded-panel border border-line bg-raised px-5 py-6 sm:px-12 sm:py-10"
        >
          <SkeletonLines lines={14} />
        </LoadingRegion>
      )}
    </>
  );
}

/**
 * The week that somebody asked for. Without it, the last one that is over, which is the one to
 * tell somebody about, unless nothing happened in it and something did in this one (S54).
 */
function useWeekToShow(asked: string | undefined, now: Date): { week: string; waiting: boolean } {
  const [last, current] = [lastWeek(now), thisWeek(now)];
  const before = useWeekReport(last, ownTimeZone(), asked === undefined);
  const quiet = asked === undefined && nothingIn(before.data);
  const since = useWeekReport(current, ownTimeZone(), quiet);
  return {
    week: asked ?? (quiet && since.data && !nothingIn(since.data) ? current : last),
    waiting: quiet && since.isPending,
  };
}
const nothingIn = (report: WeekReport | undefined): boolean =>
  report !== undefined && totalOf(report.alerts.byLevel) === 0;

/** To another week; `to` is null when there is none after this one. */
function WeekLink({
  to,
  icon: Icon,
  children,
}: {
  to: string | null;
  icon: LucideIcon;
  children: string;
}) {
  const look =
    'grid size-10 place-items-center rounded-control border transition-colors duration-100';
  const mark = <Icon aria-hidden="true" strokeWidth={1.8} className="size-4.5" />;
  if (to === null) {
    return (
      <span className={clsx(look, 'border-transparent bg-disabled text-disabled-fg')}>
        {mark}
        <span className="sr-only">{children}</span>
      </span>
    );
  }
  return (
    <Link
      to={weekPath(to)}
      title={children}
      className={clsx(
        look,
        'border-line-strong text-fg hover:border-line-hover hover:bg-hover active:bg-pressed',
      )}
    >
      {mark}
      <span className="sr-only">{children}</span>
    </Link>
  );
}

function WeekSheet({ report, range }: { report: WeekReport; range: string }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { rules, moreRules, pending } = report;
  return (
    <Sheet
      kind={t('reports.week.kind')}
      level={2}
      title={range}
      at={report.at}
      timeZone={report.timeZone}
      byAi={rules.some(({ explained }) => explained?.byAi)}
    >
      <SheetSection title={t('reports.week.short')}>
        <OwnWords hint={t('reports.week.ownHint')} />
        <div className="flex max-w-[70ch] flex-col gap-1.5 text-lead text-fg">
          {isOver(report) ? null : <p>{t('reports.week.running')}</p>}
          {saysOf(report, t, format).map((sentence) => (
            <p key={sentence}>{sentence}</p>
          ))}
        </div>
      </SheetSection>
      {pending === null ? null : (
        <SheetSection
          title={t('reports.week.pending')}
          aside={t('reports.week.asOf', { date: format.dateTime(report.at) })}
        >
          <Pending pending={pending} />
        </SheetSection>
      )}
      <SheetSection title={t('reports.week.alerts')} together>
        <Alerts alerts={report.alerts} week={report.week} />
      </SheetSection>
      <SheetSection title={t('reports.week.cases')}>
        <Cases cases={report.cases} />
      </SheetSection>
      {rules.length === 0 ? null : (
        <SheetSection title={t('reports.week.found')}>
          <ol className="flex flex-col">
            {rules.map((rule) => (
              <Rule key={rule.ruleId} rule={rule} />
            ))}
          </ol>
          {moreRules > 0 ? (
            <p className="mt-4 text-muted">{t('reports.week.moreRules', { count: moreRules })}</p>
          ) : null}
        </SheetSection>
      )}
      {report.exceptions.items.length === 0 ? null : (
        <SheetSection title={t('reports.week.exceptions.title')}>
          <NewExceptions exceptions={report.exceptions} />
        </SheetSection>
      )}
      <SheetSection title={t('reports.week.watched')}>
        <Watched report={report} />
      </SheetSection>
      <RulesBy rules={rules} />
    </Sheet>
  );
}

function Alerts({
  alerts: { byLevel, before, byDay, outcome },
  week,
}: Pick<WeekReport, 'alerts' | 'week'>) {
  const { t } = useTranslation();
  const format = useFormat();
  const cell = 'py-1.5 text-right font-mono';
  const row = (name: ReactNode, now: number, then: number, className?: string) => (
    <>
      <th scope="row" className={clsx('py-1.5 text-left font-semibold text-fg', className)}>
        {name}
      </th>
      <td className={clsx(cell, 'font-bold text-fg', className)}>{format.number(now)}</td>
      <td className={clsx(cell, 'text-muted', className)}>{format.number(then)}</td>
    </>
  );
  return (
    <div className="grid gap-x-12 gap-y-8 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] print:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
      <Days byDay={byDay} />
      <div className="break-inside-avoid">
        <table className="w-full">
          <thead>
            <tr className="border-b border-line text-small text-muted">
              <th scope="col" className="pb-1.5 text-left font-normal">
                {t('reports.week.level')}
              </th>
              <th scope="col" className="pb-1.5 text-right font-normal">
                {weekShort(week, format.locale)}
              </th>
              <th scope="col" className="pb-1.5 text-right font-normal">
                {weekShort(addDays(week, -7), format.locale)}
              </th>
            </tr>
          </thead>
          <tbody>
            {FROM_WORST.map((level) => (
              <tr key={level}>
                {row(
                  <span className="inline-flex items-baseline gap-2">
                    <LevelPips level={level} />
                    {t(`levels.${level}`)}
                  </span>,
                  byLevel[level],
                  before[level],
                )}
              </tr>
            ))}
            <tr className="border-t border-line">
              {row(t('reports.week.total'), totalOf(byLevel), totalOf(before))}
            </tr>
          </tbody>
        </table>
      </div>
      {totalOf(byLevel) === 0 ? null : (
        <div className="break-inside-avoid sm:col-span-2 print:col-span-2">
          <SheetHeading below={2} className="mb-2 font-bold text-fg">
            {t('reports.week.today')}
          </SheetHeading>
          <dl className="grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-4 print:grid-cols-4">
            {(
              [
                ['open', outcome.open, t('reports.week.open')],
                ['true_positive', outcome.truePositive, t('reports.outcomes.true_positive')],
                ['false_positive', outcome.falsePositive, t('reports.outcomes.false_positive')],
                ['benign', outcome.benign, t('reports.outcomes.benign')],
              ] as const
            ).map(([key, count, name]) => (
              <div key={key} className="border-t border-line pt-2">
                <dt className="text-small text-muted first-letter:uppercase">{name}</dt>
                <dd className="font-mono text-lead font-bold text-fg">{format.number(count)}</dd>
              </div>
            ))}
          </dl>
        </div>
      )}
    </div>
  );
}

/** How tall the highest day is, in rem. */
const TALLEST = 7;

/** The alerts of each day as a bar, with those of level high or critical at its foot. */
function Days({ byDay }: { byDay: WeekReport['alerts']['byDay'] }) {
  const { t } = useTranslation();
  const format = useFormat();
  const most = Math.max(1, ...byDay.map(({ byLevel }) => totalOf(byLevel)));
  const height = (count: number) => ({ height: `${(count / most) * TALLEST}rem` });
  const named = (day: string, options: Intl.DateTimeFormatOptions) =>
    new Intl.DateTimeFormat(format.locale, { ...options, timeZone: 'UTC' }).format(
      Date.parse(`${day}T00:00:00Z`),
    );
  return (
    <figure className="flex min-w-0 break-inside-avoid flex-col">
      <ol
        aria-label={t('reports.week.byDay')}
        className="mt-auto grid grid-cols-7 items-end gap-1.5"
      >
        {byDay.map(({ day, byLevel }) => {
          const [all, severe] = [totalOf(byLevel), severeOf(byLevel)];
          const said = t('reports.week.day', {
            count: all,
            value: format.number(all),
            day: named(day, { weekday: 'long', day: 'numeric' }),
          });
          return (
            <li key={day} className="flex min-w-0 flex-col">
              <span className="sr-only">
                {said}
                {severe > 0
                  ? `, ${t('reports.week.daySevere', { count: severe, value: format.number(severe) })}`
                  : ''}
              </span>
              <span aria-hidden="true" className="flex flex-col items-stretch text-center">
                <span className="font-mono text-small text-fg">{format.number(all)}</span>
                <span className="mt-1 flex flex-col border-b border-line-strong">
                  <span className="bg-line-strong" style={height(all - severe)} />
                  <span className="bg-sev-critical" style={height(severe)} />
                </span>
                <span className="mt-1.5 text-caption text-muted">
                  {named(day, { weekday: 'short' })}
                </span>
                <span className="text-caption text-muted">{named(day, { day: 'numeric' })}</span>
              </span>
            </li>
          );
        })}
      </ol>
      <figcaption
        aria-hidden="true"
        className="mt-3 flex flex-wrap gap-x-5 text-caption text-muted"
      >
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 bg-sev-critical" />
          {t('reports.week.severe')}
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 bg-line-strong" />
          {t('reports.week.rest')}
        </span>
      </figcaption>
    </figure>
  );
}

function Cases({ cases: { items, total } }: Pick<WeekReport, 'cases'>) {
  const { t } = useTranslation();
  if (items.length === 0) return <p className="text-muted">{t('reports.week.noCases')}</p>;
  return (
    <>
      <ul className="flex flex-col">
        {items.map((found) => (
          <CaseLine key={found.id} found={found} />
        ))}
      </ul>
      {total > items.length ? (
        <p className="mt-4 text-muted">
          {t('reports.week.moreCases', { count: total - items.length })}
        </p>
      ) : null}
    </>
  );
}

function CaseLine({ found }: { found: Case }) {
  const { t } = useTranslation();
  const { id, number, title, level, resolution, summary, owner } = found;
  return (
    <li className="break-inside-avoid border-t border-line py-3 first:border-t-0 first:pt-0 last:pb-0 print:py-2">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <p className="min-w-0 break-words text-fg">
          <span className="font-mono text-muted">{number}</span>{' '}
          <Link
            to={casePath(id)}
            className="font-semibold underline decoration-transparent underline-offset-3 hover:decoration-line-strong"
          >
            {title}
          </Link>
        </p>
        {level === null ? null : <SeverityBadge level={level} />}
      </div>
      <p className="mt-0.5 text-small text-muted">
        {resolution === null
          ? t('reports.case.notEnded')
          : t('reports.case.endedAs', { outcome: t(`reports.outcomes.${resolution}`) })}
        {', '}
        {owner === null
          ? t('cases.owners.nobody').toLowerCase()
          : t('reports.week.ownedBy', { name: personName(owner) })}
      </p>
      {summary === null ? null : (
        <p className="mt-1.5 max-w-[70ch] [overflow-wrap:anywhere] break-words whitespace-pre-wrap text-fg">
          {summary}
        </p>
      )}
    </li>
  );
}

function Rule({ rule }: { rule: WeekRule }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { title, level, alerts, hosts, falsePositives, explained } = rule;
  const counted = (count: number) => ({ count, value: format.number(count) });
  return (
    <li className="break-inside-avoid border-t border-line py-4 first:border-t-0 first:pt-0 last:pb-0 print:py-2.5">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <SheetHeading below={2} className="min-w-0 font-bold break-words text-fg">
          {title}
        </SheetHeading>
        <SeverityBadge level={level} />
      </div>
      {explained === null ? null : (
        <p className="mt-1 max-w-[70ch] break-words text-fg">{firstSentence(explained.text)}</p>
      )}
      <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-0.5 text-small text-muted">
        <p>
          {t('cases.alerts', counted(alerts))}
          {hosts === 0 ? '' : ` ${t('reports.week.hosts', counted(hosts))}`}
        </p>
        {falsePositives === 0 ? null : (
          <p>{t('reports.week.falseAlarms', counted(falsePositives))}</p>
        )}
      </div>
    </li>
  );
}

function Pending({ pending }: { pending: NonNullable<WeekReport['pending']> }) {
  const { t } = useTranslation();
  const format = useFormat();
  if (nothingLeft(pending)) return <p className="text-fg">{t('reports.week.nothing')}</p>;
  const { unseen, openCases, casesWithoutOwner, silentHosts } = pending;
  const counted = (count: number) => ({ count, value: format.number(count) });
  const alerts = totalOf(unseen);
  const more = silentHosts.total - silentHosts.items.length;
  return (
    <ul className="flex flex-col gap-2.5 text-fg">
      {alerts === 0 ? null : (
        <li>
          <strong className="font-semibold">{t('reports.week.unseen', counted(alerts))}</strong>
          <LevelsIn counts={unseen} />
        </li>
      )}
      {openCases === 0 ? null : (
        <li>
          <strong className="font-semibold">
            {t('reports.week.openCases', counted(openCases))}
          </strong>
          {casesWithoutOwner === 0 ? null : (
            <p className="text-muted">
              {t('reports.week.withoutOwner', counted(casesWithoutOwner))}
            </p>
          )}
        </li>
      )}
      {silentHosts.total === 0 ? null : (
        <li>
          <strong className="font-semibold">
            {t('reports.week.silent', counted(silentHosts.total))}
          </strong>
          <p className="break-words text-muted">
            {silentHosts.items
              .map(({ name, lastSeenAt }) =>
                lastSeenAt === null
                  ? name
                  : t('reports.week.silentSince', { name, date: format.date(lastSeenAt) }),
              )
              .join(', ')}
            {more > 0 ? ` ${t('cases.more', { count: more })}` : ''}
          </p>
        </li>
      )}
    </ul>
  );
}

/** "2 critical, 1 low": those that there are, the worst first. */
function LevelsIn({ counts }: { counts: LevelCounts }) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <p className="text-muted">
      {FROM_WORST.filter((level) => counts[level] > 0)
        .map((level) =>
          t(`reports.week.ofLevel.${level}`, {
            count: counts[level],
            value: format.number(counts[level]),
          }),
        )
        .join(', ')}
    </p>
  );
}

/** Each one hides something on purpose, so somebody else than who added it has to see it. */
function NewExceptions({ exceptions: { items, added } }: Pick<WeekReport, 'exceptions'>) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <>
      <p className="mb-3 max-w-[70ch] text-muted">{t('reports.week.exceptions.hint')}</p>
      <ul className="flex flex-col gap-3">
        {items.map(({ id, rule, reason, createdBy, until }) => (
          <li key={id} className="break-inside-avoid">
            <p className="font-semibold break-words text-fg">
              {rule ?? t('reports.week.exceptions.everyRule')}
            </p>
            <p className="max-w-[70ch] [overflow-wrap:anywhere] break-words text-fg">{reason}</p>
            <p className="text-small text-muted">
              {t('reports.week.exceptions.by', { by: createdBy, date: format.date(until) })}
            </p>
          </li>
        ))}
      </ul>
      {added > items.length ? (
        <p className="mt-3 text-muted">
          {t('reports.week.exceptions.more', { count: added - items.length })}
        </p>
      ) : null}
    </>
  );
}

function Watched({ report: { watched, exceptions } }: { report: WeekReport }) {
  const { t } = useTranslation();
  const format = useFormat();
  const counted = (count: number) => ({ count, value: format.number(count) });
  return (
    <div className="flex max-w-[70ch] flex-col gap-1.5 text-fg">
      <p>
        {watched.hosts === 0
          ? t('reports.week.noHosts')
          : t('reports.week.watchedHosts', counted(watched.hosts))}{' '}
        {watched.events === null
          ? t('reports.week.eventsGone')
          : t('reports.week.events', counted(watched.events))}
      </p>
      {exceptions.inForce === 0 ? null : (
        <p>{t('reports.week.inForce', counted(exceptions.inForce))}</p>
      )}
    </div>
  );
}
