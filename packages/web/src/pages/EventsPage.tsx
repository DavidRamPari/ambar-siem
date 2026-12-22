import type { NormalizedEvent } from '@centinela/shared';
import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { useSearchParams } from 'react-router';
import { z } from 'zod';
import { flattenPages, useEventsList } from '../api/hooks';
import { DataTable, TableSkeleton, type Column } from '../components/ui/DataTable';
import { LoadMore } from '../components/ui/LoadMore';
import { None } from '../components/ui/None';
import { PageHeader } from '../components/ui/PageHeader';
import { EmptyState, ErrorState, RefreshFailed, Updating } from '../components/ui/States';
import { EventDrawer } from '../features/events/EventDrawer';
import { EventFilterBar } from '../features/events/EventFilterBar';
import {
  EVENT_TEXT_FILTERS,
  eventQueryParams,
  readEventFilters,
} from '../features/events/event-filters';
import { eventGist } from '../features/events/gist';
import { OutcomeLabel } from '../features/events/OutcomeLabel';
import { displayUser } from '../features/alerts/entities';
import { Truncate } from '../components/ui/Truncate';
import { useFormat } from '../lib/format';
import { useParamUpdater } from '../lib/search-params';
import { writeTimeRange } from '../lib/time-range';
import { TimeRangeSelect } from '../components/ui/TimeRangeSelect';
import { useDocumentTitle } from '../lib/document-title';

const eventIdSchema = z.uuid();

/**
 * Events (direction D): the time range at the top right, the search in one toolbar, then
 * the table; a row opens the event in a drawer. On a phone the rows are cards. The last
 * column has the room that is left and says what each event says (`eventGist`): the raw
 * line begins with the time and the host, which two other columns already show.
 */
export default function EventsPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('pages.events.title'));
  const format = useFormat();
  const [params] = useSearchParams();
  const update = useParamUpdater();
  // The drawer is part of the URL too, so a link can open one event; it does not filter.
  const listSearch = useMemo(() => {
    const copy = new URLSearchParams(params);
    copy.delete('event');
    return copy.toString();
  }, [params]);
  const filters = useMemo(() => readEventFilters(new URLSearchParams(listSearch)), [listSearch]);
  const query = useMemo(() => eventQueryParams(filters), [filters]);
  const list = useEventsList(query);
  const events = flattenPages(list.data);
  const openId = eventIdSchema.safeParse(params.get('event'));

  const columns: Array<Column<NormalizedEvent>> = [
    {
      id: 'time',
      header: t('events.table.time'),
      cell: (event) => (
        <time
          dateTime={event.ts}
          title={format.dateTime(event.ts)}
          className="font-mono text-small whitespace-nowrap text-muted"
        >
          {format.eventTime(event.ts)}
        </time>
      ),
      className: 'w-36',
    },
    {
      id: 'source',
      header: t('events.table.source'),
      cell: (event) => t(`sources.${event.source}`),
      // The action tells most sources apart, so this waits for a very wide table.
      className: 'hidden @min-[92rem]:table-cell whitespace-nowrap w-40',
    },
    {
      id: 'host',
      header: t('events.table.host'),
      cell: (event) => (
        <Truncate text={event.host} mono className="max-w-[7rem] text-fg @4xl:max-w-[9rem]" />
      ),
      className: '@4xl:w-36',
    },
    {
      id: 'action',
      header: t('events.table.action'),
      cell: (event) => (
        <Truncate text={event.action} mono className="max-w-[9rem] @4xl:max-w-[11rem]" />
      ),
      className: '@4xl:w-44',
    },
    {
      id: 'outcome',
      header: t('events.table.outcome'),
      cell: (event) => <OutcomeLabel outcome={event.outcome} />,
      className: 'hidden @2xl:table-cell w-32',
    },
    {
      id: 'user',
      header: t('events.table.user'),
      cell: (event) => {
        const user = displayUser(event);
        return user ? <Truncate text={user} mono className="max-w-[10rem]" /> : <None />;
      },
      className: 'hidden @5xl:table-cell w-40',
    },
    {
      id: 'srcIp',
      header: t('events.table.srcIp'),
      cell: (event) =>
        event.srcIp ? (
          <span className="font-mono text-small whitespace-nowrap">{event.srcIp}</span>
        ) : (
          <None feminine />
        ),
      className: 'hidden @4xl:table-cell w-36',
    },
    {
      id: 'gist',
      header: t('events.table.gist'),
      cell: (event) => <Truncate text={eventGist(event)} mono className="text-fg" />,
      // The flexible column: it takes the room left and truncates instead of widening the
      // table (a no-wrap cell would otherwise ask for its whole text as minimum width). It
      // stays when the user and the address no longer fit: most lines name both.
      className: 'hidden @xl:table-cell w-full max-w-0',
    },
  ];

  return (
    <section>
      <PageHeader
        title={t('pages.events.title')}
        description={t('pages.events.description')}
        actions={
          <TimeRangeSelect
            compact
            value={filters.range}
            onChange={(range) => update((current) => writeTimeRange(current, range))}
          />
        }
      />
      <EventFilterBar
        key={EVENT_TEXT_FILTERS.map((key) => filters.text[key] ?? '').join('|')}
        filters={filters}
      />
      {list.data === undefined ? (
        list.isError ? (
          <ErrorState error={list.error} onRetry={() => list.refetch()} />
        ) : (
          <TableSkeleton columns={columns} label={t('events.loading')} />
        )
      ) : (
        <>
          {list.isRefetchError ? (
            <RefreshFailed error={list.error} onRetry={() => list.refetch()} />
          ) : null}
          <Updating active={list.isPlaceholderData}>
            {events.length === 0 ? (
              <EmptyState
                title={t('events.empty.title')}
                description={t('events.empty.description')}
              />
            ) : (
              <>
                <DataTable
                  caption={t('events.table.caption')}
                  columns={columns}
                  rows={events}
                  getRowId={(event) => event.id}
                  rowLabel={(event) => `${event.host} ${event.action} ${format.dateTime(event.ts)}`}
                  onOpen={(event) => update({ event: event.id })}
                  renderCard={(event) => <EventCard event={event} />}
                />
                <LoadMore
                  shown={events.length}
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
      {openId.success ? (
        <EventDrawer id={openId.data} onClose={() => update({ event: undefined })} />
      ) : null}
    </section>
  );
}

/** An event as a card on a phone (DFinalTelEventos): time and outcome, host and action, the gist. */
function EventCard({ event }: { event: NormalizedEvent }) {
  const format = useFormat();
  return (
    <span className="flex flex-col gap-1.5">
      <span className="flex items-center justify-between gap-3">
        <time dateTime={event.ts} className="font-mono text-small text-muted">
          {format.eventTime(event.ts)}
        </time>
        <OutcomeLabel outcome={event.outcome} />
      </span>
      <span className="flex min-w-0 items-baseline gap-2">
        <span className="truncate font-mono font-bold text-fg">{event.host}</span>
        <span className="truncate font-mono text-small text-muted">{event.action}</span>
      </span>
      {/* Log content is attacker-controlled: plain text, never markup. */}
      <span className="block truncate font-mono text-caption text-fg">{eventGist(event)}</span>
    </span>
  );
}
