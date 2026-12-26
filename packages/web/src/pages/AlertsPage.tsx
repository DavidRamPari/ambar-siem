import { ALERT_ORDERS, type Alert } from '@centinela/shared';
import { clsx } from 'clsx';
import { ArrowDownWideNarrow, CheckCheck, FolderPlus } from 'lucide-react';
import { useCallback, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useNavigate, useSearchParams } from 'react-router';
import { flattenPages, useAlertHistogram, useAlertsList, useBulkUpdateAlerts } from '../api/hooks';
import { LevelPips, SeverityBadge, StatusBadge, TechniqueChip } from '../components/ui/Badges';
import { Button } from '../components/ui/Button';
import { Checkbox, SelectField } from '../components/ui/Fields';
import { Truncate } from '../components/ui/Truncate';
import { DataTable, TableSkeleton, type Column } from '../components/ui/DataTable';
import { LoadMore } from '../components/ui/LoadMore';
import { None } from '../components/ui/None';
import { PageHeader } from '../components/ui/PageHeader';
import { Skeleton, SkeletonText } from '../components/ui/Skeleton';
import { lineWidth } from '../components/ui/skeleton-widths';
import { EmptyState, ErrorState, RefreshFailed, Updating } from '../components/ui/States';
import { useToasts } from '../components/ui/toast-context';
import { AlertFilterBar } from '../features/alerts/AlertFilterBar';
import { AlertSidePanel } from '../features/alerts/AlertSidePanel';
import {
  ALERT_TEXT_FILTERS,
  alertConditions,
  alertQueryParams,
  readAlertFilters,
} from '../features/alerts/alert-filters';
import { EntitySummary } from '../features/alerts/EntityList';
import { eventsNaming } from '../features/entities/links';
import { useInShort } from '../features/alerts/use-in-short';
import { useFreshAlerts } from '../features/live/live-context';
import { LivePill } from '../features/live/LiveIndicator';
import { TimeSeriesChart } from '../features/overview/TimeSeriesChart';
import { TimeRangeSelect } from '../components/ui/TimeRangeSelect';
import { useCan } from '../features/auth/hooks';
import { ToCaseDrawer } from '../features/cases/ToCaseDrawer';
import { useMediaQuery, WIDE_QUERY } from '../lib/media';
import { useParamUpdater } from '../lib/search-params';
import { fillBuckets, seriesQuery, writeTimeRange } from '../lib/time-range';
import { describeError } from '../lib/error-text';
import { useFormat } from '../lib/format';
import { useSingleFlight } from '../lib/single-flight';
import { useDocumentTitle } from '../lib/document-title';
import { useTitles } from '../features/rules/titles';

/** The URL parameter that holds the alert shown in the side panel. */
const PANEL_PARAM = 'alert';
const LINK = 'text-link underline decoration-transparent underline-offset-3 hover:decoration-link';

/**
 * Alerts (direction D): the filters in one toolbar, alerts by hour and the table; choosing
 * a row shows its summary in a side panel (S50-01), and ticking rows brings up the batch
 * bar. On a phone the rows are cards that open the alert's page.
 */
export default function AlertsPage() {
  const { t } = useTranslation();
  const titles = useTitles();
  useDocumentTitle(t('pages.alerts.title'));
  const format = useFormat();
  const navigate = useNavigate();
  const { push } = useToasts();
  const [params] = useSearchParams();
  const update = useParamUpdater();
  const wide = useMediaQuery(WIDE_QUERY);
  const panelId = params.get(PANEL_PARAM);
  // The filters are the URL without the panel's alert: opening it keeps the list and selection.
  const search = useMemo(() => {
    const copy = new URLSearchParams(params);
    copy.delete(PANEL_PARAM);
    return copy.toString();
  }, [params]);
  const filters = useMemo(() => readAlertFilters(new URLSearchParams(search)), [search]);
  const query = useMemo(() => alertQueryParams(filters), [filters]);
  const list = useAlertsList(query);
  const bulk = useBulkUpdateAlerts();
  const flight = useSingleFlight();
  const fresh = useFreshAlerts();
  const can = useCan('analyst');
  const alerts = flattenPages(list.data);
  const inShort = useInShort(alerts);
  // Under the title goes what the rule alerts of, once when alerts of one rule are together.
  const says = new Map(
    alerts.flatMap(({ id, ruleId }, index) => {
      const text = alerts[index - 1]?.ruleId === ruleId ? undefined : inShort.get(ruleId);
      return text === undefined ? [] : [[id, text]];
    }),
  );
  // Those that were ticked when somebody began to put them in a case.
  const [forCase, setForCase] = useState<Alert[] | null>(null);
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [selectionKey, setSelectionKey] = useState(search);

  // A new filter is a new list: drop the selection (adjusting state during render).
  if (selectionKey !== search) {
    setSelectionKey(search);
    setSelected(new Set());
  }

  const place = wide && panelId ? alerts.findIndex((alert) => alert.id === panelId) : -1;
  const placed = alerts[place];
  // An alert that leaves the list by what was done with it, as one that is not new any more, stays
  // in the panel until whoever reads it goes on, and the next one is the one that took its place.
  const [kept, setKept] = useState<{ alert: Alert; index: number } | null>(null);
  if (placed && (kept?.alert !== placed || kept.index !== place)) {
    setKept({ alert: placed, index: place });
  }
  const gone = !placed && kept !== null && wide && kept.alert.id === panelId;
  const panelAlert = placed ?? (gone ? kept.alert : undefined);
  const panelIndex = gone ? kept.index : place;
  const following = alerts[gone ? panelIndex : panelIndex + 1];
  const preceding = alerts[panelIndex - 1];

  const showInPanel = useCallback(
    (id: string | null) =>
      update((current) => {
        if (id) current.set(PANEL_PARAM, id);
        else current.delete(PANEL_PARAM);
        return current;
      }),
    [update],
  );

  function closePanel() {
    const id = panelAlert?.id;
    showInPanel(null);
    // Focus returns to the row the panel was opened from.
    if (id) {
      window.requestAnimationFrame(() => {
        document.querySelector<HTMLElement>(`tr[data-row-id="${CSS.escape(id)}"]`)?.focus();
      });
    }
  }

  const visibleSelected = alerts.filter((alert) => selected.has(alert.id));
  const allSelected = alerts.length > 0 && visibleSelected.length === alerts.length;

  function toggle(id: string) {
    const next = new Set(selected);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setSelected(next);
  }

  function acknowledgeSelected() {
    const ids = visibleSelected.filter((alert) => alert.status === 'new').map((alert) => alert.id);
    if (ids.length === 0) return;
    // The rows show "Acknowledged" at once; a refusal puts them back and says so.
    flight.run(() =>
      bulk.mutateAsync(
        { ids, status: 'acknowledged' },
        {
          onSuccess: ({ updated }) => {
            setSelected(new Set());
            push({ title: t('alerts.bulk.done', { value: format.number(updated) }) });
          },
          onError: (error) =>
            push({
              tone: 'error',
              title: t('alerts.bulk.failed'),
              description: t('alerts.bulk.rolledBack', {
                action: describeError(t, error).action,
              }),
            }),
        },
      ),
    );
  }

  const selection: Column<Alert> = {
    id: 'select',
    header: (
      <Checkbox
        aria-label={t('alerts.table.selectAll')}
        checked={allSelected}
        indeterminate={!allSelected && visibleSelected.length > 0}
        onChange={() => setSelected(allSelected ? new Set() : new Set(alerts.map((a) => a.id)))}
      />
    ),
    cell: (alert) => (
      <Checkbox
        aria-label={t('alerts.table.select', { title: titles.ofAlert(alert) })}
        checked={selected.has(alert.id)}
        onChange={() => toggle(alert.id)}
      />
    ),
    // A checkbox has no baseline to share with the row's text: it is placed by its top.
    className: 'w-10 pr-0 align-top',
    headerClassName: 'align-middle',
    skeleton: () => (
      <span className="flex h-[1lh] items-center">
        <Skeleton className="size-[18px] rounded-badge" />
      </span>
    ),
  };
  const columns: Array<Column<Alert>> = [
    // Alerts are ticked to acknowledge them together.
    ...(can ? [selection] : []),
    {
      id: 'level',
      header: t('alerts.table.level'),
      cell: (alert) => <SeverityBadge level={alert.level} />,
      className: 'w-32',
      skeleton: () => <SkeletonText className="w-20" />,
    },
    {
      id: 'title',
      header: t('alerts.table.title'),
      cell: (alert) => (
        <span className="flex flex-col items-start gap-1">
          <Link
            to={`/alerts/${alert.id}`}
            className="font-semibold text-fg underline decoration-transparent underline-offset-3 hover:decoration-line-strong"
            tabIndex={-1}
            onClick={(event) => {
              // The title does what its row does. With a key it opens another tab, as any link.
              if (!wide || event.metaKey || event.ctrlKey || event.shiftKey) return;
              event.preventDefault();
              showInPanel(alert.id);
            }}
          >
            {titles.ofAlert(alert)}
          </Link>
          {says.has(alert.id) ? (
            <span className="line-clamp-2 max-w-prose text-small text-muted">
              {says.get(alert.id)}
            </span>
          ) : null}
          <span className="flex flex-wrap items-center gap-x-3 gap-y-1 @3xl:hidden">
            <span className="@4xl:hidden">
              <StatusBadge status={alert.status} />
            </span>
            <time dateTime={alert.lastSeen} className="text-small text-muted">
              {format.relative(alert.lastSeen)}
            </time>
          </span>
        </span>
      ),
      // Title, then (on narrow tables) the status and time line under it.
      skeleton: (index) => (
        <span className="flex flex-col gap-1">
          <SkeletonText className={lineWidth(index)} />
          <span className="@3xl:hidden">
            <SkeletonText className="w-28" />
          </span>
        </span>
      ),
    },
    {
      id: 'technique',
      header: t('alerts.table.technique'),
      cell: (alert) =>
        alert.techniques[0] ? <TechniqueChip id={alert.techniques[0]} /> : <None feminine />,
      className: 'hidden @2xl:table-cell w-28',
    },
    {
      id: 'status',
      header: t('alerts.table.status'),
      cell: (alert) => <StatusBadge status={alert.status} />,
      className: 'hidden @4xl:table-cell w-32',
    },
    {
      id: 'host',
      header: t('alerts.table.host'),
      cell: (alert) =>
        alert.host ? (
          <Truncate text={alert.host} className="max-w-[9rem] font-mono text-small" />
        ) : (
          <None />
        ),
      className: 'hidden @3xl:table-cell w-36',
    },
    {
      id: 'entities',
      header: t('alerts.table.entities'),
      cell: (alert) => <EntitySummary entities={alert.entities} />,
      className: 'hidden @6xl:table-cell w-52',
    },
    {
      id: 'count',
      header: t('alerts.table.count'),
      cell: (alert) => format.number(alert.count),
      className: 'hidden @4xl:table-cell w-20 text-right',
    },
    {
      id: 'lastSeen',
      header: t('alerts.table.lastSeen'),
      cell: (alert) => (
        <time
          dateTime={alert.lastSeen}
          title={format.dateTime(alert.lastSeen)}
          className="whitespace-nowrap text-muted"
        >
          {format.shortDateTime(alert.lastSeen)}
        </time>
      ),
      className: 'hidden @3xl:table-cell w-36 text-right',
    },
  ];

  const newSelected = visibleSelected.filter((alert) => alert.status === 'new').length;

  return (
    <section className={clsx(panelAlert && 'lg:pr-[400px]')}>
      <PageHeader
        title={t('pages.alerts.title')}
        description={t('pages.alerts.description')}
        actions={
          <>
            <LivePill />
            <SelectField
              label={t('alerts.sort.label')}
              hideLabel
              icon={ArrowDownWideNarrow}
              value={filters.sort}
              onChange={(event) => {
                const { value } = event.target;
                update({ sort: value === 'recent' ? '' : value });
              }}
              options={ALERT_ORDERS.map((value) => ({ value, label: t(`alerts.sort.${value}`) }))}
            />
            <TimeRangeSelect
              compact
              value={filters.range}
              onChange={(range) => update((current) => writeTimeRange(current, range))}
            />
          </>
        }
      />
      <AlertFilterBar
        key={ALERT_TEXT_FILTERS.map((key) => filters.text[key] ?? '').join('|')}
        filters={filters}
      />
      <AlertsByHour filters={filters} />
      {list.data === undefined ? (
        list.isError ? (
          <ErrorState error={list.error} onRetry={() => list.refetch()} />
        ) : (
          <TableSkeleton columns={columns} label={t('alerts.loading')} />
        )
      ) : (
        <>
          {list.isRefetchError ? (
            <RefreshFailed error={list.error} onRetry={() => list.refetch()} />
          ) : null}
          <Updating active={list.isPlaceholderData}>
            {alerts.length === 0 ? (
              <EmptyState
                title={t('alerts.empty.title')}
                description={t(
                  filters.text.ip ? 'alerts.empty.address' : 'alerts.empty.description',
                )}
                action={
                  filters.text.ip ? (
                    <Link to={eventsNaming(filters.text.ip)} className={LINK}>
                      {t('alerts.empty.inEvents', { ip: filters.text.ip })}
                    </Link>
                  ) : undefined
                }
              />
            ) : (
              <>
                <DataTable
                  caption={t(`alerts.table.caption.${filters.sort}`)}
                  columns={columns}
                  rows={alerts}
                  getRowId={(alert) => alert.id}
                  rowLabel={(alert) => `${t(`levels.${alert.level}`)}: ${titles.ofAlert(alert)}`}
                  isRowSelected={(alert) => selected.has(alert.id)}
                  isRowFresh={(alert) => fresh.has(alert.id)}
                  onOpen={(alert) => void navigate(`/alerts/${alert.id}`)}
                  onChoose={wide ? (alert) => showInPanel(alert.id) : undefined}
                  isRowCurrent={(alert) => alert.id === panelAlert?.id}
                  renderCard={(alert) => <AlertCard alert={alert} says={says.get(alert.id)} />}
                />
                <LoadMore
                  shown={alerts.length}
                  hasMore={list.hasNextPage}
                  loading={list.isFetchingNextPage}
                  failed={list.isFetchNextPageError}
                  onLoadMore={() => void list.fetchNextPage({ cancelRefetch: false })}
                />
              </>
            )}
          </Updating>
        </>
      )}
      {/* The batch bar floats over the end of the list and is only there while something is
          selected (DESIGN.md principle 7), so choosing a row does not move the rows. The
          line that counts the selection is always in the page, for it to be announced. */}
      <div
        className={clsx(
          'sticky bottom-4 z-10 mx-auto mt-4 flex w-fit max-w-full flex-wrap items-center gap-x-4 gap-y-2',
          visibleSelected.length > 0 || flight.busy
            ? 'animate-toast-in rounded-panel border border-line-strong bg-raised py-2 pr-2 pl-4 shadow-[0_8px_24px_rgb(0_0_0/0.35)]'
            : 'sr-only',
        )}
      >
        <span className="text-fg" aria-live="polite">
          {/* The rows already show the new status; this says it is still being saved. */}
          {flight.busy
            ? t('alerts.bulk.saving')
            : visibleSelected.length === 0
              ? ''
              : newSelected === 0
                ? t('alerts.bulk.nothingNew', { value: format.number(visibleSelected.length) })
                : t('alerts.bulk.selected', { value: format.number(visibleSelected.length) })}
        </span>
        {visibleSelected.length > 0 || flight.busy ? (
          <span className="flex gap-1">
            <Button variant="quiet" onClick={() => setSelected(new Set())} disabled={flight.busy}>
              {t('alerts.bulk.clear')}
            </Button>
            <Button
              icon={FolderPlus}
              disabled={flight.busy}
              onClick={() => setForCase(visibleSelected)}
            >
              {t('cases.into.title')}
            </Button>
            <Button
              variant="primary"
              icon={CheckCheck}
              loading={flight.busy}
              disabled={newSelected === 0}
              onClick={acknowledgeSelected}
            >
              {t('alerts.bulk.acknowledge')}
            </Button>
          </span>
        ) : null}
      </div>
      {forCase ? (
        <ToCaseDrawer
          alerts={forCase}
          onClose={() => setForCase(null)}
          onDone={() => {
            setForCase(null);
            setSelected(new Set());
          }}
        />
      ) : null}
      {panelAlert ? (
        <div className="fixed inset-y-0 right-0 z-20 hidden w-[392px] animate-drawer-in lg:block">
          <AlertSidePanel
            alert={panelAlert}
            position={gone ? null : panelIndex + 1}
            total={alerts.length}
            onPrevious={preceding ? () => showInPanel(preceding.id) : undefined}
            onNext={following ? () => showInPanel(following.id) : undefined}
            onClose={closePanel}
          />
        </div>
      ) : null}
    </section>
  );
}

/** The alerts of the list per bucket, with the same filters (direction D, S54). */
function AlertsByHour({ filters }: { filters: ReturnType<typeof readAlertFilters> }) {
  const { t } = useTranslation();
  const format = useFormat();
  const query = useMemo(() => seriesQuery(filters.range), [filters.range]);
  const counted = useAlertHistogram({ ...alertConditions(filters), ...query });
  if (counted.data === undefined) return null;
  const to = query.to ?? new Date().toISOString();
  const series = fillBuckets(counted.data.overTime, query.from, to, query);
  return (
    <div className="mb-4 rounded-panel border border-line bg-raised px-3.5 pt-3 pb-1">
      <p className="flex items-baseline justify-between gap-3 text-small text-muted">
        <span>{t(`overview.alertsPer.${query.bucket}`)}</span>
        <span>
          <strong className="font-bold text-fg">{format.number(counted.data.alerts)}</strong>{' '}
          {t('alerts.byHour.total', { count: counted.data.alerts })}
        </span>
      </p>
      <TimeSeriesChart
        label={t('overview.alertsOverTime')}
        data={series}
        bucket={query.bucket}
        kind="bar"
        series="alerts"
        heightClass="h-20"
      />
    </div>
  );
}

/** An alert as a card on a phone (DTelAlertas): level and time, the title, technique and host. */
function AlertCard({ alert, says }: { alert: Alert; says: string | undefined }) {
  const { t } = useTranslation();
  const titles = useTitles();
  const format = useFormat();
  return (
    <span className="flex flex-col gap-1.5">
      <span className="flex items-center justify-between gap-3">
        <span
          className={clsx(
            'inline-flex items-center gap-2 font-bold',
            alert.level === 'critical' ? 'text-sev-critical' : 'text-fg',
          )}
        >
          <LevelPips level={alert.level} />
          {t(`levels.${alert.level}`)}
        </span>
        <time dateTime={alert.lastSeen} className="font-mono text-small text-muted">
          {format.shortDateTime(alert.lastSeen)}
        </time>
      </span>
      <span className="font-bold text-fg">{titles.ofAlert(alert)}</span>
      {says ? <span className="line-clamp-3 text-small text-muted">{says}</span> : null}
      <span className="flex flex-wrap items-center gap-x-3 gap-y-1 text-small">
        {alert.techniques[0] ? <TechniqueChip id={alert.techniques[0]} /> : null}
        {alert.host ? <span className="font-mono text-fg">{alert.host}</span> : null}
        {alert.count > 1 ? (
          <span className="text-muted">{t('alerts.card.times', { count: alert.count })}</span>
        ) : null}
        {alert.status !== 'new' ? <StatusBadge status={alert.status} /> : null}
      </span>
    </span>
  );
}
