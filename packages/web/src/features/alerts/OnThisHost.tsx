/**
 * What else happened on an alert's host: how many other alerts in the day before and the
 * day after it, with a link to them, and on the alert's page the most severe ones.
 *
 * The days are counted from the alert and not from now (S50b-05, changing S50-08): of an
 * alert opened three days later, "the last 24 hours" said that a host in the middle of an
 * attack had been quiet.
 */
import type { Alert } from '@centinela/shared';
import { clsx } from 'clsx';
import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { useAlertsPage } from '../../api/hooks';
import { LevelPips } from '../../components/ui/Badges';
import { SkeletonLines } from '../../components/ui/Skeleton';
import { useFormat } from '../../lib/format';
import { byUrgency } from '../overview/urgency';
import { useTitles } from '../rules/titles';

/** Alerts read to count them; more shows as "100+". */
const HOST_ALERTS_LIMIT = 100;
const DAY_MS = 24 * 60 * 60 * 1000;

function dayAround(alert: Pick<Alert, 'firstSeen' | 'lastSeen'>): { from: string; to: string } {
  return {
    from: new Date(Date.parse(alert.firstSeen) - DAY_MS).toISOString(),
    to: new Date(Date.parse(alert.lastSeen) + DAY_MS).toISOString(),
  };
}

export function OnThisHost({
  alert,
  host,
  shown = 0,
  heading: Heading = 'h3',
  className,
}: {
  alert: Alert;
  host: string;
  /** How many of the other alerts to list, the most severe first. */
  shown?: number;
  heading?: 'h2' | 'h3';
  className?: string;
}) {
  const { t } = useTranslation();
  const titles = useTitles();
  const format = useFormat();
  const { firstSeen, lastSeen } = alert;
  const around = useMemo(() => dayAround({ firstSeen, lastSeen }), [firstSeen, lastSeen]);
  const page = useAlertsPage(
    useMemo(() => ({ ...around, host, limit: HOST_ALERTS_LIMIT }), [around, host]),
  );
  const others = page.data?.items.filter((item) => item.id !== alert.id);
  const more = page.data?.nextCursor !== null && page.data?.nextCursor !== undefined;
  const href = `/alerts?${new URLSearchParams({ host, ...around }).toString()}`;
  return (
    <div className={className}>
      <Heading
        className={
          Heading === 'h2' ? 'text-lead font-bold text-fg' : 'text-small font-bold text-muted'
        }
      >
        {t('alerts.panel.onThisHost')}
      </Heading>
      {others === undefined ? (
        <SkeletonLines lines={1} className="mt-1.5" />
      ) : others.length === 0 ? (
        <p className="mt-1 text-fg">{t('alerts.panel.noOthers', { host })}</p>
      ) : (
        <>
          <p className="mt-1 text-fg">
            <strong className="font-bold">
              {t('alerts.panel.others', {
                count: others.length,
                value: `${format.number(others.length)}${more ? '+' : ''}`,
              })}
            </strong>{' '}
            {t('alerts.panel.othersOn', { host })}{' '}
            <Link
              to={href}
              className="text-link underline decoration-transparent underline-offset-3 hover:decoration-link"
            >
              {t('alerts.panel.seeThem')}
            </Link>
          </p>
          {shown > 0 ? (
            <ul className="mt-2 flex flex-col">
              {byUrgency(others)
                .slice(0, shown)
                .map((other) => (
                  <li key={other.id} className="border-t border-line">
                    <Link
                      to={`/alerts/${other.id}`}
                      className="-mx-2 grid grid-cols-[auto_minmax(0,1fr)] items-start gap-x-2.5 rounded-control px-2 py-2 transition-colors duration-100 hover:bg-hover active:bg-pressed"
                    >
                      <span className="flex h-[1lh] items-center text-small">
                        <LevelPips level={other.level} />
                      </span>
                      <span className="flex min-w-0 flex-col">
                        <span
                          className={clsx(
                            'text-small font-semibold',
                            other.level === 'critical' ? 'text-sev-critical' : 'text-fg',
                          )}
                        >
                          <span className="sr-only">{t(`levels.${other.level}`)}: </span>
                          {titles.ofAlert(other)}
                        </span>
                        <time dateTime={other.lastSeen} className="text-small text-muted">
                          {format.shortDateTime(other.lastSeen)}
                        </time>
                      </span>
                    </Link>
                  </li>
                ))}
            </ul>
          ) : null}
        </>
      )}
    </div>
  );
}
