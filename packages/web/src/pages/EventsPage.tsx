import { editSearch, parseSearch, type NormalizedEvent } from '@centinela/shared';
import { clsx } from 'clsx';
import { ListFilter } from 'lucide-react';
import { useMemo, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useLocation, useSearchParams } from 'react-router';
import { z } from 'zod';
import { flattenPages, useEventsList } from '../api/hooks';
import { Button } from '../components/ui/Button';
import { DataTable, TableSkeleton, type Column } from '../components/ui/DataTable';
import { LoadMore } from '../components/ui/LoadMore';
import { None } from '../components/ui/None';
import { PageHeader } from '../components/ui/PageHeader';
import { EmptyState, ErrorState, RefreshFailed, Updating } from '../components/ui/States';
import { TimeRangeSelect } from '../components/ui/TimeRangeSelect';
import { Truncate } from '../components/ui/Truncate';
import { displayUser } from '../features/alerts/entities';
import { ArchivedDays } from '../features/archive/ArchivedDays';
import { EventDrawer } from '../features/events/EventDrawer';
import { EventsFound } from '../features/events/EventsFound';
import { FieldsPanel } from '../features/events/FieldsPanel';
import { OutcomeLabel } from '../features/events/OutcomeLabel';
import {
  SavedSearchButtons,
  SavedSearchPanel,
  type SavedView,
} from '../features/events/SavedSearches';
import { SearchBox } from '../features/events/SearchBox';
import {
  eventConditions,
  readEventSearch,
  writeEventSearch,
  type EventSearch,
} from '../features/events/event-search';
import { eventGist } from '../features/events/gist';
import { useDocumentTitle } from '../lib/document-title';
import { useFormat } from '../lib/format';
import { useMediaQuery, WIDE_QUERY } from '../lib/media';
import { useParamUpdater } from '../lib/search-params';
import { widerPreset, writeTimeRange, type RangePreset } from '../lib/time-range';
import { isToSearch } from '../lib/to-search';

const eventIdSchema = z.uuid();
const PAGE = 50;
const FIELDS_ID = 'event-fields';

/**
 * Events (direction D): the time range at the top right, the search with its language, how
 * many events it finds and when, and under that the fields they have beside the events
 * themselves; a row opens the event in a drawer. The URL holds the whole search, so a link
 * or the back button brings it back.
 */
export default function EventsPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('pages.events.title'));
  const [params] = useSearchParams();
  const location = useLocation();
  const update = useParamUpdater();
  // The drawer is part of the URL too, so a link can open one event; it does not search.
  const written = useMemo(() => {
    const copy = new URLSearchParams(params);
    copy.delete('event');
    return copy.toString();
  }, [params]);
  const search = useMemo(() => readEventSearch(new URLSearchParams(written)), [written]);
  const [saved, setSaved] = useState<SavedView>();
  const wide = useMediaQuery(WIDE_QUERY);
  const [fieldsOpen, setFieldsOpen] = useState(false);
  const openId = eventIdSchema.safeParse(params.get('event'));
  const onSearch = (q: string) => update((current) => writeEventSearch(current, q));

  return (
    <section>
      <PageHeader
        title={t('pages.events.title')}
        description={t('pages.events.description')}
        actions={
          <TimeRangeSelect
            compact
            value={search.range}
            onChange={(range) => update((current) => writeTimeRange(current, range))}
          />
        }
      />
      <SearchBox
        q={search.q}
        ready={isToSearch(location.state) ? location.key : undefined}
        onSearch={onSearch}
        actions={
          <>
            {wide ? null : (
              <Button
                icon={ListFilter}
                aria-expanded={fieldsOpen}
                aria-controls={fieldsOpen ? FIELDS_ID : undefined}
                onClick={() => setFieldsOpen(!fieldsOpen)}
              >
                {t('events.values.title')}
              </Button>
            )}
            <SavedSearchButtons q={search.q} view={saved} onView={setSaved} />
          </>
        }
      >
        <SavedSearchPanel q={search.q} view={saved} onView={setSaved} onSearch={onSearch} />
      </SearchBox>
      {parseSearch(search.q).ok ? (
        <Results
          search={search}
          wide={wide}
          fieldsOpen={fieldsOpen}
          onSearch={onSearch}
          onFields={(fields) => update({ fields })}
          onOpen={(event) => update({ event: event.id })}
          onPeriod={(preset) =>
            update((current) => writeTimeRange(current, { kind: 'preset', preset }))
          }
        />
      ) : (
        <EmptyState
          title={t('events.mistake.title')}
          description={t('events.mistake.description')}
        />
      )}
      {openId.success ? (
        <EventDrawer
          id={openId.data}
          onClose={() => update({ event: undefined })}
          narrow={{ editor: editSearch(search.q), onSearch }}
        />
      ) : null}
    </section>
  );
}

/** What a search finds. */
function Results({
  search,
  wide,
  fieldsOpen,
  onSearch,
  onFields,
  onOpen,
  onPeriod,
}: {
  search: EventSearch;
  /** There is room for the fields beside the events; without it they open over them. */
  wide: boolean;
  fieldsOpen: boolean;
  onSearch: (q: string) => void;
  onFields: (fields: string[]) => void;
  onOpen: (event: NormalizedEvent) => void;
  onPeriod: (preset: RangePreset) => void;
}) {
  const { t } = useTranslation();
  // The same period for every request, so the numbers are of the events that are listed.
  const conditions = useMemo(() => eventConditions(search), [search]);
  const page = useMemo(() => ({ ...conditions, limit: PAGE }), [conditions]);
  const list = useEventsList(page);
  const events = flattenPages(list.data);
  const names = useMemo(
    () => [...new Set(events.flatMap((event) => Object.keys(event.fields)))].sort(),
    // eslint-disable-next-line react-hooks/exhaustive-deps -- `events` is new on every render
    [list.data],
  );
  // Nothing has no fields in common, so all the room is for what to do next.
  const beside = wide && !(list.data !== undefined && events.length === 0);
  const wider = widerPreset(search.range);
  const panel = (
    <FieldsPanel
      q={search.q}
      conditions={conditions}
      added={search.fields}
      names={names}
      onSearch={onSearch}
      onFields={onFields}
    />
  );
  return (
    <>
      <ArchivedDays from={conditions.from} to={conditions.to} />
      <EventsFound range={search.range} conditions={conditions} />
      {!wide && fieldsOpen ? (
        <div id={FIELDS_ID} className="mb-4 animate-expand-in">
          {panel}
        </div>
      ) : null}
      <div className={clsx(beside && 'grid grid-cols-[236px_minmax(0,1fr)] items-start gap-x-3.5')}>
        {beside ? panel : null}
        <EventList
          list={list}
          events={events}
          onOpen={onOpen}
          nothing={
            <EmptyState
              title={t('events.empty.title')}
              description={t('events.empty.description')}
              action={
                wider === undefined ? null : (
                  <Button onClick={() => onPeriod(wider)}>
                    {t('events.empty.wider', { period: t(`timeRange.in.${wider}`) })}
                  </Button>
                )
              }
            />
          }
        />
      </div>
    </>
  );
}

function EventList({
  list,
  events,
  onOpen,
  nothing,
}: {
  list: ReturnType<typeof useEventsList>;
  events: NormalizedEvent[];
  onOpen: (event: NormalizedEvent) => void;
  /** What is said when there are none. */
  nothing: ReactNode;
}) {
  const { t } = useTranslation();
  const format = useFormat();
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
      // The detail says most of what the name of the action does, and the fields count them.
      className: 'hidden @6xl:table-cell w-44',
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
        return user ? <Truncate text={user} mono className="max-w-[9rem]" /> : <None />;
      },
      className: 'hidden @3xl:table-cell w-32',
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

  if (list.data === undefined) {
    return list.isError ? (
      <ErrorState error={list.error} onRetry={() => list.refetch()} />
    ) : (
      <TableSkeleton columns={columns} label={t('events.loading')} />
    );
  }
  return (
    <div className="min-w-0">
      {list.isRefetchError ? (
        <RefreshFailed error={list.error} onRetry={() => list.refetch()} />
      ) : null}
      <Updating active={list.isPlaceholderData}>
        {events.length === 0 ? (
          nothing
        ) : (
          <>
            <DataTable
              caption={t('events.table.caption')}
              columns={columns}
              rows={events}
              getRowId={(event) => event.id}
              rowLabel={(event) => `${event.host} ${event.action} ${format.dateTime(event.ts)}`}
              onOpen={onOpen}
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
    </div>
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
