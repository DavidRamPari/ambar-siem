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
import { Button } from '../../components/ui/Button';
import { PageHeader } from '../../components/ui/PageHeader';
import { EmptyState, ErrorState, RefreshFailed } from '../../components/ui/States';
import { useDocumentTitle } from '../../lib/document-title';
import { useFormat } from '../../lib/format';
import { AddHostDrawer } from './AddHost';
import { HostsTable } from './HostsTable';
import { useHosts } from './hooks';

const STATES: readonly HostStatus[] = ['ok', 'silent', 'waiting'];

/** How many hosts are in each state, counted from the list the table shows. */
function HostCounts({ hosts }: { hosts: readonly HostSummary[] }) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <ul
      aria-label={t('hosts.counts.label')}
      className="mb-4 grid grid-cols-3 gap-2 sm:gap-3 lg:max-w-[75%]"
    >
      {STATES.map((status) => {
        const count = hosts.filter((host) => host.status === status).length;
        const alarm = status === 'silent' && count > 0;
        return (
          <li
            key={status}
            data-status={status}
            className={clsx(
              'flex min-w-0 flex-col rounded-panel border bg-raised px-3 py-2.5 sm:px-3.5 sm:py-3',
              alarm ? 'border-danger' : 'border-line',
            )}
          >
            <span
              className={clsx(
                'text-[24px] leading-8 font-extrabold sm:text-[30px] sm:leading-9',
                alarm ? 'text-danger' : 'text-fg',
              )}
            >
              {format.number(count)}
            </span>
            <span className="text-small text-muted">{t(`hosts.counts.${status}`)}</span>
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
  const [adding, setAdding] = useState(false);

  return (
    <section>
      <PageHeader
        title={t('hosts.title')}
        description={t('hosts.description')}
        actions={
          <Button variant="primary" icon={Plus} onClick={() => setAdding(true)}>
            {t('hosts.add.title')}
          </Button>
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
      {adding ? <AddHostDrawer onClose={() => setAdding(false)} /> : null}
    </section>
  );
}
