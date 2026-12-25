/**
 * Hosts (S14): every machine that sends events, and adding one with Fluent Bit. Direction D
 * (S50): how many hosts are in each state, the table, and "Add a host" at the top right,
 * which opens the assistant in a side panel.
 */
import type { HostStatus, HostSummary } from '@centinela/shared';
import { clsx } from 'clsx';
import { Plus, Server } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useSearchParams } from 'react-router';
import { Button } from '../../components/ui/Button';
import { PageHeader } from '../../components/ui/PageHeader';
import { EmptyState, ErrorState, RefreshFailed } from '../../components/ui/States';
import { useDocumentTitle } from '../../lib/document-title';
import { useFormat } from '../../lib/format';
import { Can } from '../auth/access';
import { AddHostDrawer } from './AddHost';
import { HostsTable } from './HostsTable';
import { useHosts } from './hooks';

const STATES: readonly HostStatus[] = ['ok', 'silent', 'waiting'];

/**
 * How many hosts are in each state, counted from the list the table shows: three figures in
 * a line, not three boxes, since the table under them is the page (S50b-08).
 */
function HostCounts({ hosts }: { hosts: readonly HostSummary[] }) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <ul
      aria-label={t('hosts.counts.label')}
      className="mb-4 grid grid-cols-3 gap-x-3 sm:mb-5 sm:flex sm:gap-x-10"
    >
      {STATES.map((status) => {
        const count = hosts.filter((host) => host.status === status).length;
        const alarm = status === 'silent' && count > 0;
        return (
          <li
            key={status}
            data-status={status}
            className="flex min-w-0 flex-col sm:flex-row sm:items-baseline sm:gap-2"
          >
            <span
              className={clsx(
                'text-[26px] leading-8 font-extrabold',
                alarm ? 'text-danger' : count > 0 ? 'text-fg' : 'text-muted',
              )}
            >
              {format.number(count)}
            </span>
            <span className={clsx('text-small sm:text-body', alarm ? 'text-fg' : 'text-muted')}>
              {t(`hosts.counts.${status}`)}
            </span>
          </li>
        );
      })}
    </ul>
  );
}

export default function HostsPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('hosts.title'));
  const hosts = useHosts();
  const [params, setParams] = useSearchParams();
  // The first steps of the Overview come here to add one (S43).
  const [adding, setAdding] = useState(params.has('add'));
  const closeAdding = () => {
    setAdding(false);
    if (params.has('add')) setParams({}, { replace: true });
  };

  return (
    <section>
      <PageHeader
        title={t('hosts.title')}
        description={t('hosts.description')}
        actions={
          <Can role="admin">
            <Button variant="primary" icon={Plus} onClick={() => setAdding(true)}>
              {t('hosts.add.title')}
            </Button>
          </Can>
        }
      />
      {hosts.data === undefined ? (
        hosts.isError ? (
          <ErrorState error={hosts.error} onRetry={() => hosts.refetch()} />
        ) : (
          <HostsTable hosts={undefined} />
        )
      ) : (
        <>
          {hosts.isRefetchError ? (
            <RefreshFailed error={hosts.error} onRetry={() => hosts.refetch()} />
          ) : null}
          {hosts.data.items.length === 0 ? (
            <div className="rounded-panel border border-line bg-raised px-4 py-4">
              <EmptyState
                compact
                icon={Server}
                title={t('hosts.empty')}
                description={t('hosts.emptyHint')}
              />
            </div>
          ) : (
            <>
              <HostCounts hosts={hosts.data.items} />
              <HostsTable hosts={hosts.data.items} />
            </>
          )}
        </>
      )}
      {adding ? (
        <Can role="admin">
          <AddHostDrawer onClose={closeAdding} />
        </Can>
      ) : null}
    </section>
  );
}
