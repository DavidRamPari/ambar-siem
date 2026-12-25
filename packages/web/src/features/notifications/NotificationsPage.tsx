/**
 * Notifications (S34): where Ámbar tells people about new alerts and cases, so that nobody has
 * to keep the dashboard open. The page says of each place what it is told, when, and whether
 * it arrives.
 */
import type { Destination } from '@centinela/shared';
import { BellRing, Plus } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { DataTable, TableSkeleton, type Column } from '../../components/ui/DataTable';
import { None } from '../../components/ui/None';
import { PageHeader } from '../../components/ui/PageHeader';
import { EmptyState, ErrorState, RefreshFailed } from '../../components/ui/States';
import { useToasts } from '../../components/ui/toast-context';
import { Truncate } from '../../components/ui/Truncate';
import { useDocumentTitle } from '../../lib/document-title';
import { useFormat } from '../../lib/format';
import { Can, LookOnly } from '../auth/access';
import { useCan } from '../auth/hooks';
import { DestinationDrawer } from './DestinationDrawer';
import { useDestinations } from './hooks';
import { KIND_ICONS, whereOf } from './kinds';
import { NewDestinationDrawer } from './NewDestinationDrawer';
import { DestinationState } from './parts';
import { useRulesInWords } from './words';

export default function NotificationsPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('pages.notifications.title'));
  const format = useFormat();
  const toasts = useToasts();
  const inWords = useRulesInWords();
  const can = useCan('admin');
  const destinations = useDestinations();
  const [adding, setAdding] = useState(false);
  const [openId, setOpenId] = useState<string | null>(null);
  /** The key of a webhook that was made now, until somebody says that they have it. */
  const [secret, setSecret] = useState<string | null>(null);
  const items = destinations.data?.items;
  const open = items?.find(({ id }) => id === openId);

  function close() {
    setOpenId(null);
    setSecret(null);
  }

  const lastSent = ({ lastSentAt }: Destination) =>
    lastSentAt === null ? (
      <None />
    ) : (
      <time dateTime={lastSentAt} title={format.dateTime(lastSentAt)}>
        {format.relative(lastSentAt)}
      </time>
    );
  const columns: Array<Column<Destination>> = [
    {
      id: 'name',
      header: t('notifications.table.name'),
      cell: (destination) => <Name destination={destination} />,
    },
    {
      id: 'told',
      header: t('notifications.table.told'),
      cell: ({ rules }) => {
        const { told, when } = inWords(rules);
        return (
          <span className="flex flex-col">
            <span>{told}</span>
            <span className="text-small text-muted">{when}</span>
          </span>
        );
      },
    },
    {
      id: 'last',
      header: t('notifications.table.last'),
      cell: lastSent,
      className: 'hidden @2xl:table-cell w-40',
    },
    {
      id: 'state',
      header: t('notifications.table.state'),
      cell: (destination) => <DestinationState destination={destination} />,
      className: 'w-44',
    },
  ];

  return (
    <section>
      <PageHeader
        title={t('pages.notifications.title')}
        description={t('pages.notifications.description')}
        actions={
          <Can role="admin">
            <Button variant="primary" icon={Plus} onClick={() => setAdding(true)}>
              {t('notifications.add')}
            </Button>
          </Can>
        }
      />
      {items === undefined ? (
        destinations.isError ? (
          <ErrorState error={destinations.error} onRetry={() => destinations.refetch()} />
        ) : (
          <TableSkeleton columns={columns} rows={3} label={t('notifications.loading')} />
        )
      ) : (
        <>
          {destinations.isRefetchError ? (
            <RefreshFailed error={destinations.error} onRetry={() => destinations.refetch()} />
          ) : null}
          {destinations.data?.unreadable ? (
            <p className="mb-3 border-l-2 border-warn py-1 pl-3 text-fg">
              {t('notifications.unreadable', { count: destinations.data.unreadable })}
            </p>
          ) : null}
          {items.length === 0 ? (
            <EmptyState
              icon={BellRing}
              title={t('notifications.empty')}
              description={
                <>
                  <p>{t('notifications.emptyHint')}</p>
                  {can ? null : <LookOnly role="admin" />}
                </>
              }
            />
          ) : (
            <DataTable
              caption={t('pages.notifications.title')}
              columns={columns}
              rows={items}
              getRowId={({ id }) => id}
              rowLabel={({ name }) => name}
              onOpen={({ id }) => setOpenId(id)}
              renderCard={(destination) => (
                <span className="flex flex-col gap-1">
                  <Name destination={destination} />
                  <span className="text-small text-fg">{inWords(destination.rules).told}</span>
                  <DestinationState destination={destination} />
                </span>
              )}
            />
          )}
        </>
      )}
      {adding ? (
        <NewDestinationDrawer
          onClose={() => setAdding(false)}
          onMade={({ destination, signingSecret }) => {
            setAdding(false);
            setSecret(signingSecret);
            setOpenId(destination.id);
            toasts.push({ title: t('notifications.added', { name: destination.name }) });
          }}
        />
      ) : null}
      {open ? (
        <DestinationDrawer
          key={open.id}
          destination={open}
          signingSecret={secret}
          onSecret={setSecret}
          onSecretSeen={() => setSecret(null)}
          onClose={close}
        />
      ) : null}
    </section>
  );
}

function Name({ destination }: { destination: Destination }) {
  const { t } = useTranslation();
  const Icon = KIND_ICONS[destination.kind];
  const kind = t(`notifications.kinds.${destination.kind}.name`);
  const where = whereOf(destination);
  return (
    <span className="flex min-w-0 items-start gap-3">
      <Icon
        aria-hidden="true"
        strokeWidth={1.75}
        className="mt-0.5 size-[18px] shrink-0 text-muted"
      />
      <span className="flex min-w-0 flex-col">
        <Truncate text={destination.name} className="max-w-[20rem] font-bold text-fg" />
        <Truncate
          text={where === null ? kind : t('notifications.kindTo', { kind, where })}
          className="max-w-[20rem] text-small text-muted"
        />
      </span>
    </span>
  );
}
