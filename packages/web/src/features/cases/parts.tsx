/** What the list and the page of a case have in common (S33). */
import type { Alert, Case } from '@centinela/shared';
import { clsx } from 'clsx';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { LevelPips } from '../../components/ui/Badges';
import { useFormat } from '../../lib/format';
import { useTitles } from '../rules/titles';
import { personName } from './links';

/** Open, with a dot, or closed: the word says it, never the colour alone. */
export function CaseStateBadge({ state }: { state: Case['state'] }) {
  const { t } = useTranslation();
  return (
    <span className="inline-flex items-baseline gap-1.5 font-semibold whitespace-nowrap text-fg">
      <span
        aria-hidden="true"
        className={clsx(
          'size-[7px] self-center rounded-full',
          state === 'open' ? 'bg-accent' : 'bg-line-strong',
        )}
      />
      {t(`cases.states.${state}`)}
    </span>
  );
}

export function Owner({ owner }: { owner: Case['owner'] }) {
  const { t } = useTranslation();
  if (owner === null) return <span className="text-muted">{t('cases.nobody')}</span>;
  return (
    <span title={owner.username} className="break-words text-fg">
      {personName(owner)}
    </span>
  );
}

/** A mark, and what it is about beside it: the same room for the level of an alert and an icon. */
export const MARKED = 'grid min-w-0 grid-cols-[1.75rem_minmax(0,1fr)] gap-x-2';

/** One alert in a list of them: how bad it is, what it is, where, and when unless `aside`. */
export function AlertLine({ alert, aside }: { alert: Alert; aside?: ReactNode }) {
  const { t } = useTranslation();
  const titles = useTitles();
  const format = useFormat();
  return (
    <span className={MARKED}>
      <span className="flex h-[1lh] items-center">
        <LevelPips level={alert.level} />
      </span>
      <span className="flex min-w-0 flex-col">
        <span className="break-words">
          <span className="sr-only">{t(`levels.${alert.level}`)}: </span>
          <Link
            to={`/alerts/${alert.id}`}
            className={clsx(
              'font-semibold underline decoration-transparent underline-offset-3 hover:decoration-line-strong',
              alert.level === 'critical' ? 'text-sev-critical' : 'text-fg',
            )}
          >
            {titles.ofAlert(alert)}
          </Link>
        </span>
        <span className="flex flex-wrap items-center gap-x-3 text-small text-muted">
          {alert.host ? <span className="font-mono break-all">{alert.host}</span> : null}
          {aside === undefined ? (
            <time dateTime={alert.lastSeen} title={format.dateTime(alert.lastSeen)}>
              {format.shortDateTime(alert.lastSeen)}
            </time>
          ) : (
            aside
          )}
        </span>
      </span>
    </span>
  );
}
