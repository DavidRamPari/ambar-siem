/**
 * Actions (S36): what the programs of the organization can do for a case when a person approves
 * it. The page says what each one does, who can approve it and how it went the last time.
 */
import type { Action } from '@centinela/shared';
import { Plus, Zap } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { DataTable, TableSkeleton, type Column } from '../../components/ui/DataTable';
import { None } from '../../components/ui/None';
import { PageHeader } from '../../components/ui/PageHeader';
import { EmptyState, ErrorState, RefreshFailed } from '../../components/ui/States';
import { StatusLine } from '../../components/ui/StatusLine';
import { Truncate } from '../../components/ui/Truncate';
import { useDocumentTitle } from '../../lib/document-title';
import { useFormat } from '../../lib/format';
import { Can, LookOnly } from '../auth/access';
import { useCan } from '../auth/hooks';
import { ActionDrawer, NewActionDrawer } from './ActionDrawer';
import { useActions } from './hooks';
import { RunStateLine } from './parts';

export default function ActionsPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('pages.actions.title'));
  const format = useFormat();
  const can = useCan('admin');
  const actions = useActions();
  const [adding, setAdding] = useState(false);
  const [openId, setOpenId] = useState<string | null>(null);
  /** The key of one that was made now, until somebody says that they have it. */
  const [secret, setSecret] = useState<string | null>(null);
  const items = actions.data?.items;
  const open = items?.find(({ id }) => id === openId);

  const columns: Array<Column<Action>> = [
    {
      id: 'name',
      header: t('actions.table.name'),
      cell: (action) => <Name action={action} />,
    },
    {
      id: 'target',
      header: t('actions.table.target'),
      cell: ({ target }) => t(`actions.targets.${target}`),
      className: 'hidden @2xl:table-cell w-36',
    },
    {
      id: 'approvers',
      header: t('actions.table.approvers'),
      cell: ({ approvers }) => t(`actions.approvers.${approvers}`),
      className: 'hidden @4xl:table-cell w-64',
    },
    {
      id: 'last',
      header: t('actions.table.last'),
      cell: ({ lastRun }) =>
        lastRun === null ? (
          <None feminine />
        ) : (
          <span className="flex flex-col">
            <RunStateLine state={lastRun.state} />
            <time
              dateTime={lastRun.at}
              title={format.dateTime(lastRun.at)}
              className="text-small text-muted"
            >
              {format.relative(lastRun.at)}
            </time>
          </span>
        ),
      className: 'hidden @2xl:table-cell w-44',
    },
    {
      id: 'state',
      header: t('actions.table.state'),
      cell: ({ enabled }) => <State enabled={enabled} />,
      className: 'w-32',
    },
  ];

  return (
    <section>
      <PageHeader
        title={t('pages.actions.title')}
        description={t('pages.actions.description')}
        actions={
          <Can role="admin">
            <Button variant="primary" icon={Plus} onClick={() => setAdding(true)}>
              {t('actions.add')}
            </Button>
          </Can>
        }
      />
      {items === undefined ? (
        actions.isError ? (
          <ErrorState error={actions.error} onRetry={() => actions.refetch()} />
        ) : (
          <TableSkeleton columns={columns} rows={3} label={t('actions.loading')} />
        )
      ) : (
        <>
          {actions.isRefetchError ? (
            <RefreshFailed error={actions.error} onRetry={() => actions.refetch()} />
          ) : null}
          {items.length === 0 ? (
            <EmptyState
              icon={Zap}
              title={t('actions.empty')}
              description={
                <>
                  <p>{t('actions.emptyHint')}</p>
                  {can ? null : <LookOnly role="admin" />}
                </>
              }
            />
          ) : (
            <DataTable
              caption={t('pages.actions.title')}
              columns={columns}
              rows={items}
              getRowId={({ id }) => id}
              rowLabel={({ name }) => name}
              onOpen={({ id }) => setOpenId(id)}
              renderCard={(action) => (
                <span className="flex flex-col gap-1">
                  <Name action={action} />
                  <State enabled={action.enabled} />
                </span>
              )}
            />
          )}
        </>
      )}
      {adding ? (
        <NewActionDrawer
          onClose={() => setAdding(false)}
          onMade={({ action, signingSecret }) => {
            setAdding(false);
            setSecret(signingSecret);
            setOpenId(action.id);
          }}
        />
      ) : null}
      {open ? (
        <ActionDrawer
          key={open.id}
          action={open}
          signingSecret={secret}
          onSecret={setSecret}
          onSecretSeen={() => setSecret(null)}
          onClose={() => {
            setOpenId(null);
            setSecret(null);
          }}
        />
      ) : null}
    </section>
  );
}

function Name({ action: { name, description } }: { action: Action }) {
  return (
    <span className="flex min-w-0 flex-col">
      <Truncate text={name} className="max-w-[24rem] font-bold text-fg" />
      {description === '' ? null : (
        <Truncate text={description} className="max-w-[24rem] text-small text-muted" />
      )}
    </span>
  );
}

function State({ enabled }: { enabled: boolean }) {
  const { t } = useTranslation();
  return enabled ? (
    <StatusLine tone="ok">{t('actions.state.on')}</StatusLine>
  ) : (
    <span className="text-small text-muted">{t('actions.state.off')}</span>
  );
}
