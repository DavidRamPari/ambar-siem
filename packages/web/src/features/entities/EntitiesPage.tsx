/**
 * Risk (S28): the hosts, users and addresses whose open alerts add up to most, to know where
 * to look first, and the inventory that says how much each one matters. The kind, the search
 * and whether the ones without alerts are listed are in the address of the page.
 */
import {
  ENTITY_KINDS,
  MAX_ENTITY_NAME_LENGTH,
  type Entity,
  type EntityKind,
} from '@centinela/shared';
import { ClipboardList, Search, TriangleAlert } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate, useSearchParams } from 'react-router';
import { Button } from '../../components/ui/Button';
import { DataTable, TableSkeleton, type Column } from '../../components/ui/DataTable';
import { Checkbox, Segmented, TextField } from '../../components/ui/Fields';
import { LoadMore } from '../../components/ui/LoadMore';
import { None } from '../../components/ui/None';
import { PageHeader } from '../../components/ui/PageHeader';
import { EmptyState, ErrorState, RefreshFailed, Updating } from '../../components/ui/States';
import { Truncate } from '../../components/ui/Truncate';
import { useDocumentTitle } from '../../lib/document-title';
import { useFormat } from '../../lib/format';
import { readTextParam, useParamUpdater } from '../../lib/search-params';
import { Can } from '../auth/access';
import { useEntities, type EntityFilters } from './hooks';
import { InventoryDrawer } from './InventoryDrawer';
import { entityPath } from './links';
import { AddressPlace, CountryCredit, EntityTags, RiskPoints } from './parts';

function readFilters(params: URLSearchParams): EntityFilters {
  const kind = ENTITY_KINDS.find((item) => item === params.get('kind')) ?? 'host';
  return {
    kind,
    q: readTextParam(params, 'q'),
    show: params.get('show') === 'all' ? 'all' : 'risk',
  };
}

export default function EntitiesPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('pages.risk.title'));
  const format = useFormat();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const update = useParamUpdater();
  const filters = readFilters(params);
  const [inventory, setInventory] = useState(false);
  const list = useEntities(filters);
  const first = list.data?.pages[0];
  const items = list.data?.pages.flatMap((page) => page.items) ?? [];

  const kindLabel = (kind: EntityKind) =>
    first ? `${t(`entities.kinds.${kind}`)} ${format.number(first.atRisk[kind])}` : undefined;

  const lastAlert = (entity: Entity) =>
    entity.lastAlertAt ? (
      <time dateTime={entity.lastAlertAt} title={format.dateTime(entity.lastAlertAt)}>
        {format.relative(entity.lastAlertAt)}
      </time>
    ) : (
      <None feminine />
    );

  const columns: Array<Column<Entity>> = [
    {
      id: 'risk',
      header: t('entities.table.risk'),
      cell: (entity) => <RiskPoints points={entity.points} risk={entity.risk} />,
      className: 'w-40',
    },
    {
      id: 'name',
      header: t(`entities.kind.${filters.kind}`),
      cell: (entity) => (
        <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
          <Truncate mono text={entity.name} className="max-w-[20rem] font-bold" />
          <EntityTags entity={entity} />
        </span>
      ),
    },
    ...(filters.kind === 'address'
      ? [
          {
            id: 'place',
            header: t('entities.table.place'),
            cell: ({ address }: Entity) =>
              address ? <AddressPlace address={address} /> : <None />,
            className: 'hidden @2xl:table-cell w-44',
          },
        ]
      : []),
    {
      id: 'top',
      header: t('entities.table.top'),
      cell: ({ topRule }) =>
        topRule === null ? (
          <None feminine />
        ) : (
          <Truncate text={topRule} className="max-w-[24rem]" />
        ),
      className: 'hidden @3xl:table-cell',
    },
    {
      id: 'alerts',
      header: t('entities.table.alerts'),
      cell: (entity) => <span className="font-mono">{format.number(entity.openAlerts)}</span>,
      className: 'hidden @xl:table-cell w-28 text-right',
    },
    {
      id: 'last',
      header: t('entities.table.last'),
      cell: lastAlert,
      className: 'hidden @4xl:table-cell w-36',
    },
  ];

  return (
    <section>
      <PageHeader
        title={t('pages.risk.title')}
        description={t('pages.risk.description')}
        actions={
          <Can role="analyst">
            <Button icon={ClipboardList} onClick={() => setInventory(true)}>
              {t('entities.inventory.open')}
            </Button>
          </Can>
        }
      />
      <div className="mb-4 flex flex-wrap items-end gap-x-5 gap-y-3">
        <Segmented
          label={t('entities.kindsLabel')}
          showLabel={false}
          options={ENTITY_KINDS.map((kind) => ({
            value: kind,
            label: kindLabel(kind) ?? t(`entities.kinds.${kind}`),
          }))}
          value={filters.kind}
          onChange={(kind) => update({ kind: kind === 'host' ? undefined : kind })}
        />
        <SearchField key={filters.q ?? ''} q={filters.q ?? ''} onSearch={(q) => update({ q })} />
        <span className="flex h-9 items-center">
          <Checkbox
            label={t('entities.showAll')}
            checked={filters.show === 'all'}
            onChange={(event) => update({ show: event.target.checked ? 'all' : undefined })}
          />
        </span>
      </div>
      {first?.full ? <TooManyNames host={first.full} /> : null}
      {list.data === undefined ? (
        list.isError ? (
          <ErrorState error={list.error} onRetry={() => list.refetch()} />
        ) : (
          <TableSkeleton columns={columns} label={t('entities.loading')} />
        )
      ) : (
        <>
          {list.isRefetchError ? (
            <RefreshFailed error={list.error} onRetry={() => list.refetch()} />
          ) : null}
          <Updating active={list.isPlaceholderData}>
            {items.length === 0 ? (
              <NobodyHere filters={filters} onShowAll={() => update({ show: 'all' })} />
            ) : (
              <>
                <DataTable
                  caption={t(`entities.caption.${filters.kind}`)}
                  columns={columns}
                  rows={items}
                  getRowId={(entity) => `${entity.kind} ${entity.name}`}
                  rowLabel={(entity) => entity.name}
                  onOpen={(entity) => void navigate(entityPath(entity.kind, entity.name))}
                  renderCard={(entity) => <EntityCard entity={entity} />}
                />
                <LoadMore
                  shown={items.length}
                  hasMore={list.hasNextPage}
                  loading={list.isFetchingNextPage}
                  failed={list.isFetchNextPageError}
                  onLoadMore={() => void list.fetchNextPage({ cancelRefetch: false })}
                />
                <CountryCredit
                  source={
                    items.some(({ address }) => address?.country)
                      ? (first?.countries ?? null)
                      : null
                  }
                  className="mt-3"
                />
              </>
            )}
          </Updating>
        </>
      )}
      {inventory ? <InventoryDrawer onClose={() => setInventory(false)} /> : null}
    </section>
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
          label={t('entities.search')}
          placeholder={t('entities.search')}
          value={text}
          maxLength={Math.min(200, MAX_ENTITY_NAME_LENGTH)}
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

function NobodyHere({ filters, onShowAll }: { filters: EntityFilters; onShowAll: () => void }) {
  const { t } = useTranslation();
  const { kind, q, show } = filters;
  if (q !== undefined) {
    return (
      <EmptyState
        title={t('entities.empty.search', { text: q })}
        description={show === 'all' ? undefined : t('entities.empty.searchHint')}
      />
    );
  }
  if (show === 'all') {
    return (
      <EmptyState
        title={t('entities.empty.all')}
        description={t(`entities.empty.allHint.${kind}`)}
      />
    );
  }
  return (
    <EmptyState
      title={t('entities.empty.risk')}
      description={t('entities.empty.riskHint')}
      action={<Button onClick={onShowAll}>{t('entities.empty.showAll')}</Button>}
    />
  );
}

/** One host has brought so many names that no more are noted from it (ARCHITECTURE §8.11). */
function TooManyNames({ host }: { host: string }) {
  const { t } = useTranslation();
  return (
    <p className="mb-4 flex max-w-prose items-start gap-2.5 text-fg">
      <TriangleAlert
        aria-hidden="true"
        strokeWidth={2}
        className="mt-0.5 size-4 shrink-0 text-warn"
      />
      <span>{t('entities.full', { host })}</span>
    </p>
  );
}

/** On a phone: how much risk, who it is, and what weighs most. Phrasing content only. */
function EntityCard({ entity }: { entity: Entity }) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <span className="flex flex-col gap-1.5">
      <span className="flex items-baseline justify-between gap-3">
        <RiskPoints points={entity.points} risk={entity.risk} />
        <span className="text-right text-small text-muted">
          {t('entities.openAlerts', {
            count: entity.openAlerts,
            value: format.number(entity.openAlerts),
          })}
        </span>
      </span>
      <span className="flex flex-wrap items-center gap-2">
        <span className="min-w-0 font-mono font-bold text-fg [overflow-wrap:anywhere]">
          {entity.name}
        </span>
        <EntityTags entity={entity} />
      </span>
      {entity.address ? (
        <span className="text-small text-muted">
          <AddressPlace address={entity.address} />
        </span>
      ) : null}
      {entity.topRule ? <span className="line-clamp-2 text-small">{entity.topRule}</span> : null}
    </span>
  );
}
