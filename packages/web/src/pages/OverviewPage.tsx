import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { useSearchParams } from 'react-router';
import { useAlertsPage, useOverviewStats } from '../api/hooks';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { LoadingRegion } from '../components/ui/Skeleton';
import { ErrorState, RefreshFailed, Updating } from '../components/ui/States';
import { TimeRangeSelect } from '../components/ui/TimeRangeSelect';
import { AttentionScoreboard, AttentionSkeleton } from '../features/overview/Attention';
import { FirstSteps, StepsLeft } from '../features/overview/FirstSteps';
import {
  ActivityPanel,
  LevelsPanel,
  PANELS_GRID,
  SourcesPanel,
  TopPanels,
} from '../features/overview/Panels';
import { HealthNotice } from '../features/health/HealthNotice';
import { useStatus } from '../features/health/hooks';
import { BarListSkeleton, ChartSkeleton } from '../features/overview/skeletons';
import { LivePill } from '../features/live/LiveIndicator';
import { useParamUpdater } from '../lib/search-params';
import {
  fillBuckets,
  previousPeriod,
  rangeQuery,
  readTimeRange,
  seriesQuery,
  writeTimeRange,
  type RangePreset,
  type TimeRange,
} from '../lib/time-range';
import { useDocumentTitle } from '../lib/document-title';

/** Page size for the new alerts behind the scoreboard; more shows as "200+". */
const NEW_ALERTS_LIMIT = 200;

/** Key of the range in phrases such as "in the last 24 hours". */
function rangeKey(range: TimeRange): RangePreset | 'custom' {
  return range.kind === 'preset' ? range.preset : 'custom';
}

/**
 * Overview: what needs my attention now? The scoreboard of new alerts and the ones to start
 * with come first; then three panels (direction D): activity by hour, alerts by level and
 * the sources that send; then the most seen addresses, users and rules.
 */
export default function OverviewPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('pages.overview.title'));
  const [params] = useSearchParams();
  const update = useParamUpdater();
  const search = params.toString();
  const range = useMemo(() => readTimeRange(new URLSearchParams(search)), [search]);
  const query = useMemo(() => seriesQuery(range), [range]);
  const previousQuery = useMemo(
    () => ({ ...previousPeriod(query), bucket: query.bucket, utcOffset: query.utcOffset }),
    [query],
  );
  const stats = useOverviewStats(query);
  const previous = useOverviewStats(previousQuery);
  const status = useStatus().data;
  const fresh = useAlertsPage({ ...rangeQuery(range), status: ['new'], limit: NEW_ALERTS_LIMIT });

  const rangeParams = writeTimeRange(new URLSearchParams(), range);
  const withRange = (path: string, extra: Record<string, string>) => {
    const next = new URLSearchParams(rangeParams);
    for (const [key, value] of Object.entries(extra)) next.set(key, value);
    return `${path}?${next.toString()}`;
  };
  const inRange = t(`timeRange.in.${rangeKey(range)}`);
  const previousLabel = t(`timeRange.previous.${rangeKey(range)}`);

  // There is no activity to compare, and no period to choose, until something arrives.
  const nothingYet = status !== undefined && status.ingest.lastAt === null;
  const header = (
    <PageHeader
      title={t('pages.overview.title')}
      description={nothingYet ? undefined : t('pages.overview.description')}
      actions={
        <>
          <LivePill />
          {nothingYet ? null : (
            <TimeRangeSelect
              compact
              value={range}
              onChange={(next) => update((current) => writeTimeRange(current, next))}
            />
          )}
        </>
      }
    />
  );

  if (nothingYet) {
    return (
      <section>
        {header}
        <HealthNotice />
        <FirstSteps status={status} />
      </section>
    );
  }

  // The first load draws the page's shape; later loads (a new range, a refresh) keep the
  // last answer on screen (S7b-17).
  if (stats.data === undefined || fresh.data === undefined) {
    const failed = stats.isError ? stats : fresh.isError ? fresh : undefined;
    return (
      <section>
        {header}
        {failed ? (
          <ErrorState error={failed.error} onRetry={() => failed.refetch()} />
        ) : (
          <OverviewSkeleton rangeLabel={inRange} />
        )}
      </section>
    );
  }
  const refreshFailed = [stats, fresh].find((query) => query.isError);

  const data = stats.data;
  const to = query.to ?? new Date().toISOString();
  const eventsSeries = fillBuckets(data.eventsOverTime, query.from, to, query);
  const alertsSeries = fillBuckets(data.alertsOverTime, query.from, to, query);
  const previousTotals =
    previous.isPlaceholderData || previous.data === undefined
      ? undefined
      : { events: previous.data.events, alerts: previous.data.alerts.total };

  return (
    <section>
      {header}
      <HealthNotice />
      {status === undefined ? null : <StepsLeft status={status} />}
      {refreshFailed ? (
        <RefreshFailed error={refreshFailed.error} onRetry={() => refreshFailed.refetch()} />
      ) : null}
      <Updating
        active={stats.isPlaceholderData || fresh.isPlaceholderData}
        className="flex flex-col gap-4"
      >
        <AttentionScoreboard
          newAlerts={fresh.data.items}
          more={fresh.data.nextCursor !== null}
          acknowledged={data.alerts.byStatus.acknowledged}
          reviewHref={withRange('/alerts', { status: 'new', sort: 'severity' })}
          rangeLabel={inRange}
        />

        <div className={PANELS_GRID}>
          <ActivityPanel
            events={eventsSeries}
            alerts={alertsSeries}
            bucket={query.bucket}
            totals={{ events: data.events, alerts: data.alerts.total }}
            previous={previousTotals}
            periodLabel={previousLabel}
          />
          <LevelsPanel
            byLevel={data.alerts.byLevel}
            byStatus={data.alerts.byStatus}
            total={data.alerts.total}
            rangeLabel={inRange}
            levelHref={(level) => withRange('/alerts', { level })}
            statusHref={(status) => withRange('/alerts', { status })}
          />
          <SourcesPanel />
        </div>

        <TopPanels
          topSourceIps={data.topSourceIps}
          topUsers={data.topUsers}
          topRules={data.topRules}
          withRange={withRange}
        />
      </Updating>
    </section>
  );
}

/**
 * The Overview before its first answer: the same frame and panels, with placeholders where
 * the numbers, charts and lists go, so nothing moves when they arrive (S7b-17).
 */
function OverviewSkeleton({ rangeLabel }: { rangeLabel: string }) {
  const { t } = useTranslation();
  return (
    <LoadingRegion label={t('overview.loading')} className="flex flex-col gap-4">
      <AttentionSkeleton rangeLabel={rangeLabel} />
      <div className={PANELS_GRID}>
        <Panel title={t('overview.activity')}>
          <div className="flex flex-col gap-3">
            <ChartSkeleton kind="area" />
          </div>
        </Panel>
        <Panel title={t('overview.byLevel')}>
          <BarListSkeleton rows={5} />
        </Panel>
        <Panel title={t('overview.sourcesPanel')}>
          <BarListSkeleton rows={4} />
        </Panel>
      </div>
    </LoadingRegion>
  );
}
