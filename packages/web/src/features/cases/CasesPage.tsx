/**
 * Cases (S33): what is being worked on, who has it, and how long it takes. The state, whose
 * they are and the search are in the address of the page.
 */
import { CASE_STATES, type Case, type CaseTimes } from '@centinela/shared';
import { FolderPlus, Search } from 'lucide-react';
import { useState, type FormEvent, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate, useSearchParams } from 'react-router';
import { SeverityBadge } from '../../components/ui/Badges';
import { Button } from '../../components/ui/Button';
import { DataTable, TableSkeleton, type Column } from '../../components/ui/DataTable';
import { Segmented, SelectField, TextField } from '../../components/ui/Fields';
import { LoadMore } from '../../components/ui/LoadMore';
import { None } from '../../components/ui/None';
import { PageHeader } from '../../components/ui/PageHeader';
import { EmptyState, ErrorState, RefreshFailed, Updating } from '../../components/ui/States';
import { useDocumentTitle } from '../../lib/document-title';
import { useFormat } from '../../lib/format';
import { readTextParam, useParamUpdater } from '../../lib/search-params';
import { Can } from '../auth/access';
import { useCases, useCaseTimes, type CaseFilters } from './hooks';
import { casePath } from './links';
import { OpenCaseDrawer } from './OpenCaseDrawer';
import { CaseStateBadge, Owner } from './parts';

const STATES = [...CASE_STATES, 'all'] as const;
const OWNERS = ['me', 'nobody'] as const;

function readFilters(params: URLSearchParams): CaseFilters & { shown: (typeof STATES)[number] } {
  const shown = STATES.find((state) => state === params.get('state')) ?? 'open';
  return {
    shown,
    state: shown === 'all' ? undefined : shown,
    owner: OWNERS.find((owner) => owner === params.get('owner')),
    q: readTextParam(params, 'q'),
  };
}

export default function CasesPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('cases.title'));
  const format = useFormat();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const update = useParamUpdater();
  const { shown, ...filters } = readFilters(params);
  const list = useCases(filters);
  const times = useCaseTimes();
  const [opening, setOpening] = useState(false);
  const items = list.data?.pages.flatMap((page) => page.items) ?? [];

  const when = (iso: string) => (
    <time dateTime={iso} title={format.dateTime(iso)}>
      {format.relative(iso)}
    </time>
  );
  const columns: Array<Column<Case>> = [
    {
      id: 'number',
      header: t('cases.table.number'),
      cell: ({ number }) => <span className="font-mono text-muted">{number}</span>,
      className: 'w-14',
    },
    {
      id: 'title',
      header: t('cases.table.title'),
      cell: ({ title, waitingActions }) => (
        <span className="flex flex-col items-start">
          <span className="font-bold break-words text-fg">{title}</span>
          <ToApprove count={waitingActions} />
        </span>
      ),
    },
    {
      id: 'level',
      header: t('cases.table.level'),
      cell: ({ level }) => (level === null ? <None /> : <SeverityBadge level={level} />),
      className: 'hidden @xl:table-cell w-36',
    },
    {
      id: 'owner',
      header: t('cases.owner'),
      cell: ({ owner }) => <Owner owner={owner} />,
      className: 'hidden @2xl:table-cell w-44',
    },
    {
      id: 'alerts',
      header: t('cases.table.alerts'),
      cell: ({ alerts }) => <span className="font-mono">{format.number(alerts)}</span>,
      className: 'hidden @3xl:table-cell w-24 text-right',
    },
    ...(shown === 'open'
      ? []
      : [
          {
            id: 'state',
            header: t('cases.table.state'),
            cell: ({ state }: Case) => <CaseStateBadge state={state} />,
            className: 'hidden @3xl:table-cell w-28',
          },
        ]),
    {
      id: 'opened',
      header: t('cases.table.opened'),
      cell: ({ openedAt }) => when(openedAt),
      className: 'hidden @4xl:table-cell w-36 whitespace-nowrap',
    },
    {
      id: 'updated',
      header: t('cases.table.updated'),
      cell: ({ updatedAt }) => when(updatedAt),
      className: 'hidden @5xl:table-cell w-36 whitespace-nowrap',
    },
  ];

  return (
    <section>
      <PageHeader
        title={t('cases.title')}
        description={t('cases.description')}
        actions={
          <Can role="analyst">
            <Button variant="primary" icon={FolderPlus} onClick={() => setOpening(true)}>
              {t('cases.open.title')}
            </Button>
          </Can>
        }
      />
      {times.data ? <Times times={times.data} /> : null}
      <div className="mb-4 flex flex-wrap items-end gap-x-5 gap-y-3">
        <Segmented
          label={t('cases.table.state')}
          showLabel={false}
          options={STATES.map((state) => ({ value: state, label: t(`cases.shown.${state}`) }))}
          value={shown}
          onChange={(state) => update({ state: state === 'open' ? undefined : state })}
        />
        <SelectField
          hideLabel
          label={t('cases.owner')}
          value={filters.owner ?? ''}
          onChange={(event) => update({ owner: event.target.value })}
          options={[
            { value: '', label: t('cases.owners.all') },
            ...OWNERS.map((owner) => ({ value: owner, label: t(`cases.owners.${owner}`) })),
          ]}
        />
        <SearchField key={filters.q ?? ''} q={filters.q ?? ''} onSearch={(q) => update({ q })} />
      </div>
      {list.data === undefined ? (
        list.isError ? (
          <ErrorState error={list.error} onRetry={() => list.refetch()} />
        ) : (
          <TableSkeleton columns={columns} label={t('cases.loading')} />
        )
      ) : (
        <>
          {list.isRefetchError ? (
            <RefreshFailed error={list.error} onRetry={() => list.refetch()} />
          ) : null}
          <Updating active={list.isPlaceholderData}>
            {items.length === 0 ? (
              <NoCases filters={filters} />
            ) : (
              <>
                <DataTable
                  caption={t('cases.title')}
                  columns={columns}
                  rows={items}
                  getRowId={({ id }) => id}
                  rowLabel={({ number, title }) => t('cases.numbered', { number, title })}
                  onOpen={({ id }) => void navigate(casePath(id))}
                  renderCard={(item) => <CaseCard item={item} />}
                />
                <LoadMore
                  shown={items.length}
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
      {opening ? <OpenCaseDrawer alerts={[]} onClose={() => setOpening(false)} /> : null}
    </section>
  );
}

/** How many wait, and how long half of the last ones took. */
function Times({ times }: { times: CaseTimes }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { open, withoutOwner, toOpen, toClose, days } = times;
  return (
    <div className="mb-5">
      <dl aria-label={t('cases.times.label')} className="flex flex-wrap gap-x-7 gap-y-1">
        <Figure term={t('cases.times.open', { count: open })}>{format.number(open)}</Figure>
        <Figure term={t('cases.times.withoutOwner')}>{format.number(withoutOwner)}</Figure>
        {toOpen === null ? null : (
          <Figure term={t('cases.times.toOpen')}>{format.span(toOpen * 1000)}</Figure>
        )}
        {toClose === null ? null : (
          <Figure term={t('cases.times.toClose')}>{format.span(toClose * 1000)}</Figure>
        )}
      </dl>
      {toOpen === null && toClose === null ? null : (
        <p className="text-small text-muted">{t('cases.times.hint', { count: days })}</p>
      )}
    </div>
  );
}

function Figure({ term, children }: { term: string; children: ReactNode }) {
  return (
    <div className="flex items-baseline gap-2">
      <dt className="order-2 text-muted">{term}</dt>
      <dd className="order-1 text-title font-bold text-fg">{children}</dd>
    </div>
  );
}

/** Searches when it is sent, and when it is emptied. */
function SearchField({ q, onSearch }: { q: string; onSearch: (q: string) => void }) {
  const { t } = useTranslation();
  const [text, setText] = useState(q);
  function submit(event: FormEvent) {
    event.preventDefault();
    onSearch(text.trim());
  }
  return (
    <form
      role="search"
      onSubmit={submit}
      className="flex min-w-0 flex-1 basis-72 items-end gap-2 sm:max-w-md"
    >
      <span className="min-w-0 flex-1">
        <TextField
          hideLabel
          type="search"
          label={t('cases.search')}
          placeholder={t('cases.search')}
          value={text}
          maxLength={200}
          onChange={(event) => {
            setText(event.target.value);
            if (event.target.value === '' && q !== '') onSearch('');
          }}
        />
      </span>
      <Button type="submit" icon={Search}>
        {t('common.search')}
      </Button>
    </form>
  );
}

function NoCases({ filters }: { filters: CaseFilters }) {
  const { t } = useTranslation();
  if (filters.q !== undefined || filters.owner !== undefined) {
    return <EmptyState title={t('cases.empty.found')} />;
  }
  return filters.state === 'closed' ? (
    <EmptyState title={t('cases.empty.closed')} />
  ) : (
    <EmptyState title={t('cases.empty.open')} description={t('cases.empty.hint')} />
  );
}

/** On a phone. Phrasing content only: the card is a button. */
function CaseCard({ item }: { item: Case }) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <span className="flex flex-col gap-1.5">
      <span className="flex items-center justify-between gap-3">
        {item.level === null ? <None /> : <SeverityBadge level={item.level} />}
        <span className="text-small text-muted">{format.relative(item.updatedAt)}</span>
      </span>
      <span className="font-bold break-words text-fg">
        {t('cases.numbered', { number: item.number, title: item.title })}
      </span>
      <span className="flex flex-wrap gap-x-4 gap-y-1 text-small">
        <Owner owner={item.owner} />
        <CaseStateBadge state={item.state} />
        <span className="text-muted">
          {t('cases.alerts', { count: item.alerts, value: format.number(item.alerts) })}
        </span>
        <ToApprove count={item.waitingActions} />
      </span>
    </span>
  );
}

/** Actions that wait for somebody (S36): the one thing of a case that cannot wait for long. */
function ToApprove({ count }: { count: number }) {
  const { t } = useTranslation();
  if (count === 0) return null;
  return (
    <span className="text-small font-semibold text-accent-text">
      {t('cases.runs.toApprove', { count })}
    </span>
  );
}
