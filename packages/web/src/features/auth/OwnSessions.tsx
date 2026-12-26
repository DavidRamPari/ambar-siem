/**
 * Where one's own account is open (S40): each browser with its address and when it was used, to
 * close what one forgot in another place or does not know.
 */
import type { OwnSession } from '@centinela/shared';
import { clsx } from 'clsx';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { Panel } from '../../components/ui/Panel';
import { Skeleton } from '../../components/ui/Skeleton';
import { ErrorState } from '../../components/ui/States';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { useEndOtherSessions, useEndSession, useOwnSessions } from './hooks';
import { useBrowserName } from './use-browser-name';
import { useFailure } from './use-failure';

export function OwnSessions() {
  const { t } = useTranslation();
  const sessions = useOwnSessions();
  const endOthers = useEndOtherSessions();
  const failed = useFailure();
  const flight = useSingleFlight();
  const items = sessions.data?.items;
  // With one alone, its own button is enough.
  const several = (items?.filter(({ current }) => !current).length ?? 0) > 1;
  return (
    <Panel title={t('auth.sessions.title')}>
      <div className="flex flex-col gap-4">
        <p className="-mt-1 text-fg">{t('auth.sessions.description')}</p>
        {items === undefined ? (
          sessions.isError ? (
            <ErrorState error={sessions.error} onRetry={() => sessions.refetch()} />
          ) : (
            <Skeleton className="h-10" />
          )
        ) : (
          <>
            <ul
              className={clsx(
                'divide-y divide-line border-t border-line',
                several ? 'border-b' : '-mb-3',
              )}
            >
              {items.map((session) => (
                <SessionRow key={session.id} session={session} />
              ))}
            </ul>
            {several ? (
              <Button
                className="w-fit"
                loading={flight.busy}
                onClick={() =>
                  flight.run(() => endOthers.mutateAsync(undefined, { onError: failed }))
                }
              >
                {t('auth.sessions.endOthers')}
              </Button>
            ) : null}
          </>
        )}
      </div>
    </Panel>
  );
}

function SessionRow({ session }: { session: OwnSession }) {
  const { t } = useTranslation();
  const format = useFormat();
  const nameOf = useBrowserName();
  const end = useEndSession();
  const failed = useFailure();
  const flight = useSingleFlight();
  const name = nameOf(session.userAgent);
  const since = format.shortDateTime(session.createdAt);
  return (
    <li className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 py-3">
      <span className="flex min-w-0 flex-col gap-0.5">
        <span className="font-bold break-words text-fg" title={session.userAgent ?? undefined}>
          {name}
        </span>
        <span className="text-small text-muted">
          {session.ip === null
            ? t('auth.sessions.since', { since })
            : t('auth.sessions.sinceFrom', { since, ip: session.ip })}{' '}
          {session.signedInWith === 'password'
            ? null
            : t(`auth.sessions.with.${session.signedInWith}`)}
        </span>
        {session.current ? null : (
          <span className="text-small text-muted">
            {t('auth.sessions.lastSeen', { when: format.relative(session.lastSeenAt) })}
          </span>
        )}
      </span>
      {session.current ? (
        <span className="inline-flex items-center gap-2 text-small text-fg">
          <span aria-hidden="true" className="size-[9px] shrink-0 rounded-full bg-ok" />
          {t('auth.sessions.current')}
        </span>
      ) : (
        <Button
          size="sm"
          loading={flight.busy}
          aria-label={t('auth.sessions.endLabel', { name, since })}
          onClick={() => flight.run(() => end.mutateAsync(session.id, { onError: failed }))}
        >
          {t('auth.sessions.end')}
        </Button>
      )}
    </li>
  );
}
