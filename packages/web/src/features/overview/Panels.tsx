/**
 * The Overview's panels under the "Needs your attention" frame (DESIGN.md §5, direction D):
 * activity by hour, alerts by level and the sources that send. The most seen addresses,
 * users and rules of 0.1 follow in a second row, so nothing the page showed is lost.
 */
import { LEVELS, isMonitorId, type Bucket, type Level } from '@centinela/shared';
import { clsx } from 'clsx';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { useCoverage } from '../../api/hooks';
import { useFormat } from '../../lib/format';
import { trend } from '../../lib/time-range';
import { LevelPips } from '../../components/ui/Badges';
import { Panel } from '../../components/ui/Panel';
import { SkeletonText } from '../../components/ui/Skeleton';
import { useHosts } from '../hosts/hooks';
import { useTitles } from '../rules/titles';
import { BarList } from './BarList';
import { chartYWidth } from './axis';
import { TimeSeriesChart } from './TimeSeriesChart';

const SEVERITY_BAR: Readonly<Record<Level, string>> = {
  informational: 'bg-sev-informational',
  low: 'bg-sev-low',
  medium: 'bg-sev-medium',
  high: 'bg-sev-high',
  critical: 'bg-sev-critical',
};

export const PANELS_GRID = 'grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-[5fr_4fr_4fr]';

const linkClass =
  'text-link underline decoration-transparent underline-offset-3 hover:decoration-link';

/**
 * Events and alerts per bucket, one above the other on the same hours, so a burst of alerts
 * lines up with the activity it came from, with the change on the period before.
 */
export function ActivityPanel({
  events,
  alerts,
  bucket,
  totals,
  previous,
  periodLabel,
}: {
  events: ReadonlyArray<{ t: string; count: number }>;
  alerts: ReadonlyArray<{ t: string; count: number }>;
  bucket: Bucket;
  totals: { events: number; alerts: number };
  previous: { events: number; alerts: number } | undefined;
  periodLabel: string;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const number = (value: number) => format.number(value);
  const yWidth = Math.max(chartYWidth(events, number), chartYWidth(alerts, number));
  return (
    <Panel title={t('overview.activity')} aside={t(`overview.bucket.${bucket}`)}>
      {/* The two charts share what height the row has: Sources is taller with five hosts. */}
      <div className="flex flex-1 flex-col gap-3">
        <SeriesBlock
          label={t('overview.eventsTotal')}
          total={totals.events}
          previous={previous?.events}
          periodLabel={periodLabel}
        >
          <TimeSeriesChart
            label={t('overview.eventsOverTime')}
            data={events}
            bucket={bucket}
            kind="area"
            series="events"
            heightClass="min-h-24 flex-1"
            yWidth={yWidth}
            hideTimes
          />
        </SeriesBlock>
        <SeriesBlock
          label={t('overview.alertsTotal')}
          total={totals.alerts}
          previous={previous?.alerts}
          periodLabel={periodLabel}
        >
          <TimeSeriesChart
            label={t('overview.alertsOverTime')}
            data={alerts}
            bucket={bucket}
            kind="bar"
            series="alerts"
            heightClass="min-h-28 flex-1"
            yWidth={yWidth}
          />
        </SeriesBlock>
      </div>
    </Panel>
  );
}

function SeriesBlock({
  label,
  total,
  previous,
  periodLabel,
  children,
}: {
  label: string;
  total: number;
  previous: number | undefined;
  periodLabel: string;
  children: ReactNode;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const change = previous === undefined ? undefined : trend(total, previous);
  let note = '';
  if (change) {
    note =
      change.kind === 'none'
        ? t('overview.trend.none', { period: periodLabel })
        : change.kind === 'same'
          ? t('overview.trend.same', { period: periodLabel })
          : t(`overview.trend.${change.kind}`, {
              percent: format.number(change.percent),
              period: periodLabel,
            });
  }
  return (
    <div className="flex min-w-0 flex-1 flex-col">
      <p className="flex flex-wrap items-baseline gap-x-2 text-small">
        <span className="font-bold text-muted">{label}</span>
        <span className="font-bold text-fg">{format.number(total)}</span>
        {note ? <span className="text-muted">{note}</span> : null}
      </p>
      {children}
    </div>
  );
}

/** Alerts by level as bars, then how many are new, acknowledged and closed. */
export function LevelsPanel({
  byLevel,
  byStatus,
  total,
  rangeLabel,
  levelHref,
  statusHref,
}: {
  byLevel: Readonly<Record<Level, number>>;
  byStatus: Readonly<Record<'new' | 'acknowledged' | 'closed', number>>;
  total: number;
  rangeLabel: string;
  levelHref: (level: Level) => string;
  statusHref: (status: 'new' | 'acknowledged' | 'closed') => string;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const max = Math.max(1, ...LEVELS.map((level) => byLevel[level]));
  return (
    <Panel
      title={t('overview.byLevel')}
      aside={t('overview.levelsTotal', { count: total, range: rangeLabel })}
    >
      {/* One grid for the five rows: the first column fits the longest name in each language. */}
      <ul className="grid grid-cols-[max-content_minmax(0,1fr)_max-content] gap-x-3 gap-y-1.5">
        {[...LEVELS].reverse().map((level) => (
          <li key={level} className="col-span-full grid grid-cols-subgrid items-center">
            <Link
              to={levelHref(level)}
              className={clsx(
                'inline-flex items-center gap-2 rounded-badge font-bold hover:underline hover:underline-offset-3',
                level === 'critical' ? 'text-sev-critical' : 'text-fg',
              )}
              data-level={level}
            >
              <LevelPips level={level} />
              {t(`levels.${level}`)}
            </Link>
            <span aria-hidden="true" className="h-2 rounded-sm bg-sev-off">
              <span
                className={clsx('block h-2 rounded-sm', SEVERITY_BAR[level])}
                style={{ width: `${(byLevel[level] / max) * 100}%` }}
              />
            </span>
            <span className="text-right font-mono font-bold text-fg">
              {format.number(byLevel[level])}
            </span>
          </li>
        ))}
      </ul>
      {/* At the foot of the panel, and never closer than this to the last level. */}
      <div className="mt-auto pt-4">
        <dl className="grid grid-cols-3 gap-3 border-t border-line pt-3">
          {(['new', 'acknowledged', 'closed'] as const).map((status) => (
            <div key={status} className="flex flex-col-reverse justify-end gap-0.5">
              <dt className="text-small text-muted">{t(`overview.statusTotals.${status}`)}</dt>
              <dd>
                <Link
                  to={statusHref(status)}
                  className="font-mono text-lead font-bold text-fg hover:underline hover:underline-offset-3"
                >
                  {format.number(byStatus[status])}
                </Link>
              </dd>
            </div>
          ))}
        </dl>
      </div>
    </Panel>
  );
}

const SOURCES_SHOWN = 5;

/**
 * How many rules have nothing to look at, and where it says what to connect (S54): with what
 * arrives nobody sees what is missing. It is one line more, and waits for nobody.
 */
function RulesWithoutLogs() {
  const { t } = useTranslation();
  const format = useFormat();
  const waiting = useCoverage().data?.rules.waiting ?? 0;
  if (waiting === 0) return null;
  return (
    <p className="mt-auto pt-4 text-small text-muted">
      <span className="block border-t border-line pt-3">
        {t('overview.waitingRules', { count: waiting, value: format.number(waiting) })}{' '}
        <Link to="/attack?view=coverage" className={linkClass}>
          {t('overview.whatToConnect')}
        </Link>
      </span>
    </p>
  );
}

/** The hosts that send, the quiet ones first, with how much they sent and when. */
export function SourcesPanel() {
  const { t } = useTranslation();
  const format = useFormat();
  const hosts = useHosts();
  const items = (hosts.data?.items ?? []).filter(({ status }) => status !== 'retired');
  const order = { silent: 0, ok: 1, waiting: 2, retired: 3 } as const;
  const shown = [...items]
    .sort(
      (a, b) =>
        order[a.status] - order[b.status] ||
        b.eventsLast24h - a.eventsLast24h ||
        a.name.localeCompare(b.name),
    )
    .slice(0, SOURCES_SHOWN);
  return (
    <Panel
      title={t('overview.sourcesPanel')}
      aside={
        items.length > 0 ? (
          <Link to="/hosts" className={linkClass}>
            {t('overview.seeHosts', { count: items.length })}
          </Link>
        ) : null
      }
    >
      {hosts.isPending ? (
        <ul aria-hidden="true" className="flex flex-col gap-3">
          {[0, 1, 2].map((index) => (
            <li key={index}>
              <SkeletonText className="w-2/3" />
            </li>
          ))}
        </ul>
      ) : shown.length === 0 ? (
        <p className="text-muted">
          {t('overview.noHosts')}{' '}
          <Link to="/hosts" className={linkClass}>
            {t('overview.addHost')}
          </Link>
        </p>
      ) : (
        <ul className="flex flex-col">
          {shown.map((host) => (
            <li
              key={host.name}
              className="grid grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-3 border-b border-line py-2 last:border-b-0"
            >
              <span
                aria-hidden="true"
                className={clsx(
                  'size-2 rounded-full',
                  host.status === 'ok' && 'bg-ok',
                  host.status === 'silent' && 'bg-danger',
                  host.status === 'waiting' && 'border border-line-strong',
                )}
              />
              <span className="min-w-0">
                <span className="block truncate font-mono text-fg" title={host.name}>
                  {host.name}
                </span>
                <span className="block truncate text-small text-muted">
                  {host.sources.length === 0
                    ? t('overview.noSources')
                    : host.sources.map((source) => t(`sources.${source}`)).join(', ')}
                </span>
              </span>
              <span className="text-right text-small whitespace-nowrap">
                {host.status === 'silent' ? (
                  <span className="font-bold text-danger">
                    {host.lastSeenAt
                      ? t('overview.silentSince', { time: format.relative(host.lastSeenAt) })
                      : t('hosts.status.silent')}
                  </span>
                ) : host.status === 'waiting' ? (
                  <span className="text-muted">{t('hosts.status.waiting')}</span>
                ) : (
                  <>
                    <span className="block text-fg">
                      {t('hosts.eventsInDay', { value: format.number(host.eventsLast24h) })}
                    </span>
                    <span className="block text-muted">
                      {host.lastSeenAt ? format.relative(host.lastSeenAt) : null}
                    </span>
                  </>
                )}
              </span>
            </li>
          ))}
        </ul>
      )}
      <RulesWithoutLogs />
    </Panel>
  );
}

/** Rows of each ranked list: the ones that stand out. The rest is one click away (S50b-03). */
const TOP_SHOWN = 5;

/** The most seen source addresses and users, and the rules with most alerts. */
export function TopPanels({
  topSourceIps,
  topUsers,
  topRules,
  withRange,
}: {
  topSourceIps: ReadonlyArray<{ ip: string; count: number }>;
  topUsers: ReadonlyArray<{ user: string; count: number }>;
  topRules: ReadonlyArray<{ ruleId: string; title: string; count: number }>;
  withRange: (path: string, extra: Record<string, string>) => string;
}) {
  const { t } = useTranslation();
  const titles = useTitles();
  return (
    <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
      <Panel title={t('overview.topIps')}>
        <BarList
          empty={t('overview.none')}
          items={topSourceIps
            .slice(0, TOP_SHOWN)
            .map((row) => ({ key: row.ip, label: row.ip, count: row.count }))}
          renderLabel={(item) => (
            <Link to={withRange('/events', { ip: item.key })} className={linkClass}>
              {item.key}
            </Link>
          )}
        />
      </Panel>
      <Panel title={t('overview.topUsers')}>
        <BarList
          empty={t('overview.none')}
          items={topUsers
            .slice(0, TOP_SHOWN)
            .map((row) => ({ key: row.user, label: row.user, count: row.count }))}
          renderLabel={(item) => (
            <Link to={withRange('/events', { user: item.key })} className={linkClass}>
              {item.key}
            </Link>
          )}
        />
      </Panel>
      <Panel title={t('overview.topRules')}>
        <BarList
          empty={t('overview.none')}
          items={topRules.slice(0, TOP_SHOWN).map((row) => ({
            key: row.ruleId,
            label: titles.ofRule({ id: row.ruleId, title: row.title }),
            count: row.count,
          }))}
          renderLabel={(item) => (
            <Link
              // A monitor's alerts (S14) have no rule page: list them instead.
              to={
                isMonitorId(item.key)
                  ? withRange('/alerts', { ruleId: item.key })
                  : `/rules/${item.key}`
              }
              className={linkClass}
            >
              {item.label}
            </Link>
          )}
        />
      </Panel>
    </div>
  );
}
