/**
 * Threat lists (S27): what somebody calls dangerous and every event is compared with. The page
 * says of each list what it has, how old it is and what it has found, which is how to tell a
 * list that is worth having from one that only makes noise.
 */
import type { IndicatorList } from '@centinela/shared';
import { Plus } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { DataTable, TableSkeleton, type Column } from '../../components/ui/DataTable';
import { None } from '../../components/ui/None';
import { PageHeader } from '../../components/ui/PageHeader';
import { EmptyState, ErrorState, RefreshFailed } from '../../components/ui/States';
import { Truncate } from '../../components/ui/Truncate';
import { useDocumentTitle } from '../../lib/document-title';
import { useFormat } from '../../lib/format';
import { Can } from '../auth/access';
import { useThreatLists } from './hooks';
import { ListDrawer } from './ListDrawer';
import { NewListDrawer } from './NewListDrawer';
import { ListState, WhatItHas } from './parts';

export default function ThreatListsPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('pages.threats.title'));
  const format = useFormat();
  const lists = useThreatLists();
  const [adding, setAdding] = useState(false);
  const [openId, setOpenId] = useState<string | null>(null);
  const items = lists.data?.items;
  const open = items?.find(({ id }) => id === openId);

  const brought = ({ broughtAt }: IndicatorList) => (
    <time dateTime={broughtAt} title={format.dateTime(broughtAt)}>
      {format.relative(broughtAt)}
    </time>
  );
  const found = ({ matches, lastMatchAt }: IndicatorList) =>
    matches === 0 || lastMatchAt === null ? (
      <None />
    ) : (
      <span className="flex flex-col">
        <span>{t('threats.events', { count: matches, value: format.number(matches) })}</span>
        <time
          dateTime={lastMatchAt}
          title={format.dateTime(lastMatchAt)}
          className="text-small text-muted"
        >
          {t('threats.last', { when: format.relative(lastMatchAt) })}
        </time>
      </span>
    );

  const columns: Array<Column<IndicatorList>> = [
    {
      id: 'name',
      header: t('threats.table.name'),
      cell: (list) => (
        <span className="flex min-w-0 flex-col">
          <Truncate text={list.name} className="max-w-[22rem] font-bold" />
          {list.origin === null ? null : (
            <Truncate text={list.origin} className="max-w-[22rem] text-small text-muted" />
          )}
        </span>
      ),
    },
    { id: 'has', header: t('threats.table.has'), cell: (list) => <WhatItHas list={list} /> },
    {
      id: 'found',
      header: t('threats.table.found'),
      cell: found,
      className: 'hidden @xl:table-cell w-56',
    },
    {
      id: 'brought',
      header: t('threats.table.brought'),
      cell: brought,
      className: 'hidden @2xl:table-cell w-36',
    },
    {
      id: 'state',
      header: t('threats.table.state'),
      cell: (list) => <ListState list={list} />,
      className: 'w-52',
    },
  ];

  return (
    <section>
      <PageHeader
        title={t('pages.threats.title')}
        description={t('pages.threats.description')}
        actions={
          <Can role="analyst">
            <Button variant="primary" icon={Plus} onClick={() => setAdding(true)}>
              {t('threats.add')}
            </Button>
          </Can>
        }
      />
      {items === undefined ? (
        lists.isError ? (
          <ErrorState error={lists.error} onRetry={() => lists.refetch()} />
        ) : (
          <TableSkeleton columns={columns} label={t('threats.loading')} />
        )
      ) : (
        <>
          {lists.isRefetchError ? (
            <RefreshFailed error={lists.error} onRetry={() => lists.refetch()} />
          ) : null}
          {items.length === 0 ? (
            <EmptyState title={t('threats.empty')} description={t('threats.emptyHint')} />
          ) : (
            <DataTable
              caption={t('pages.threats.title')}
              columns={columns}
              rows={items}
              getRowId={({ id }) => id}
              rowLabel={({ name }) => name}
              onOpen={({ id }) => setOpenId(id)}
              renderCard={(list) => (
                <span className="flex flex-col gap-1">
                  <span className="font-bold text-fg [overflow-wrap:anywhere]">{list.name}</span>
                  <span className="text-small text-muted">
                    <WhatItHas list={list} />
                  </span>
                  <ListState list={list} />
                </span>
              )}
            />
          )}
        </>
      )}
      {adding ? (
        <NewListDrawer
          onClose={() => setAdding(false)}
          onMade={(id) => {
            setAdding(false);
            setOpenId(id);
          }}
        />
      ) : null}
      {open ? <ListDrawer list={open} onClose={() => setOpenId(null)} /> : null}
    </section>
  );
}
