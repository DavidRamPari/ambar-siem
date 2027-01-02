/**
 * Hosts (S14): every machine that sends events, and adding one with Fluent Bit. Direction D
 * (S50): how many hosts are in each state, the table, and "Add a host" at the top right,
 * which opens the assistant in a side panel. With many (S48), each figure shows its hosts
 * alone, which the address of the page keeps, and a box finds one by what the table says. The
 * address can also open one host, for whoever comes from the page that says what is wrong (S59).
 * The ones that were retired are only there for whoever asks for them (S67).
 */
import type { HostStatus, HostSummary } from '@centinela/shared';
import { clsx } from 'clsx';
import { Plus, Server } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useSearchParams } from 'react-router';
import { Button } from '../../components/ui/Button';
import { FindInList } from '../../components/ui/FindInList';
import { PageHeader } from '../../components/ui/PageHeader';
import { EmptyState, ErrorState, RefreshFailed } from '../../components/ui/States';
import { useDocumentTitle } from '../../lib/document-title';
import { MANY_ROWS } from '../../lib/find-rows';
import { useFormat } from '../../lib/format';
import { useParamUpdater } from '../../lib/search-params';
import { Can } from '../auth/access';
import { useCan } from '../auth/hooks';
import { AddHostDrawer, type What } from './AddHost';
import { HostsTable } from './HostsTable';
import { useHosts } from './hooks';
import { isDevice } from './places';

const STATES: readonly HostStatus[] = ['ok', 'silent', 'waiting', 'retired'];

/**
 * How many hosts are in each state, counted from the list the table shows: three figures in
 * a line, not three boxes, since the table under them is the page (S50b-08).
 */
function HostCounts({
  hosts,
  only,
  onOnly,
}: {
  hosts: readonly HostSummary[];
  /** The state whose hosts are shown alone. */
  only: HostStatus | undefined;
  onOnly: (status: HostStatus | undefined) => void;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <ul
      aria-label={t('hosts.counts.label')}
      className="mb-4 grid grid-cols-3 gap-x-3 sm:mb-5 sm:flex sm:gap-x-10"
    >
      {STATES.map((status) => {
        const count = hosts.filter((host) => host.status === status).length;
        const apart = status === 'retired';
        if (apart && count === 0) return null;
        const alarm = status === 'silent' && count > 0;
        const line = 'flex min-w-0 flex-col sm:flex-row sm:items-baseline sm:gap-2';
        const figure = (
          <>
            <span
              className={clsx(
                'text-[26px] leading-8 font-extrabold',
                alarm ? 'text-danger' : count > 0 ? 'text-fg' : 'text-muted',
              )}
            >
              {format.number(count)}
            </span>{' '}
            <span className={clsx('text-small sm:text-body', alarm ? 'text-fg' : 'text-muted')}>
              {t(`hosts.counts.${status}`)}
            </span>
          </>
        );
        const pressed = only === status;
        return (
          <li key={status} data-status={status} className="min-w-0">
            {pressed || apart || (hosts.length > MANY_ROWS && count > 0) ? (
              <button
                type="button"
                aria-pressed={pressed}
                onClick={() => onOnly(pressed ? undefined : status)}
                className={clsx(
                  line,
                  'border-b-2 text-left',
                  pressed ? 'border-accent-edge' : 'border-line-strong hover:border-line-hover',
                )}
              >
                {figure}
              </button>
            ) : (
              <span className={line}>{figure}</span>
            )}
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
  const update = useParamUpdater();
  const opened = params.get('host') ?? undefined;
  const all = hosts.data?.items ?? [];
  const retired = all.filter(({ status }) => status === 'retired');
  const asked = STATES.find((status) => status === params.get('state'));
  // The last of the retired ones may be back, and its figure with it is not there to be left.
  const only =
    retired.length === 0 && asked === 'retired'
      ? undefined
      : (asked ?? (retired.some(({ name }) => name === opened) ? 'retired' : undefined));
  const shown = all.filter(({ status }) =>
    only === undefined ? status !== 'retired' : status === only,
  );
  /** What the table shows of a host, to find it by. */
  const textOf = (host: HostSummary) =>
    [
      host.name,
      host.note ?? '',
      t(`hosts.status.${host.status}`),
      ...host.sources.map((source) => t(`sources.${source}`)),
    ].join(' ');
  // The first steps of the Overview come here to add one (S43).
  const [adding, setAdding] = useState(params.has('add'));
  /** The one whose steps somebody wants to see again. */
  const [again, setAgain] = useState<string>();
  const admin = useCan('admin');
  /** What one that was retired had in it, to begin with the same. */
  const kindOf = (name: string | undefined): What | undefined => {
    const sources = all.find((host) => host.name === name)?.sources ?? [];
    if (isDevice(sources)) return 'device';
    return sources.includes('windows_event') ? 'windows' : undefined;
  };
  const closeAdding = () => {
    setAdding(false);
    setAgain(undefined);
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
          {all.length === 0 ? null : (
            <HostCounts hosts={all} only={only} onOnly={(state) => update({ state })} />
          )}
          <FindInList key={only} rows={shown} textOf={textOf} label={t('hosts.find')}>
            {(found) => (
              <HostsTable
                hosts={found}
                none={
                  shown.length === 0 && only === undefined ? (
                    <div className="rounded-panel border border-line bg-raised px-4 py-4">
                      <EmptyState
                        compact
                        icon={Server}
                        title={t('hosts.empty')}
                        description={t('hosts.emptyHint')}
                      />
                    </div>
                  ) : undefined
                }
                opened={opened}
                onClosed={() => update({ host: undefined })}
                onAgain={admin ? setAgain : undefined}
              />
            )}
          </FindInList>
        </>
      )}
      {adding || again !== undefined ? (
        <Can role="admin">
          <AddHostDrawer again={again} first={kindOf(again)} onClose={closeAdding} />
        </Can>
      ) : null}
    </section>
  );
}
