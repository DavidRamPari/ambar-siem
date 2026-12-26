/**
 * A rule over the events that are stored (S21): what it would have found before it was there,
 * or while it was off. The last answer stays, for whoever opens the page next.
 */
import { MAX_HUNT_DAYS, type Hunt, type HuntMatch, type RuleMeta } from '@centinela/shared';
import { Search, Square } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { ApiError } from '../../api/client';
import { Button } from '../../components/ui/Button';
import { SelectField } from '../../components/ui/Fields';
import { Panel } from '../../components/ui/Panel';
import { RefreshFailed } from '../../components/ui/States';
import { useToasts } from '../../components/ui/toast-context';
import { describeError } from '../../lib/error-text';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { fillBuckets, utcOffset } from '../../lib/time-range';
import { displayUser } from '../alerts/entities';
import { byState, daysOf, spanOf, useArchive } from '../archive/hooks';
import { useCan } from '../auth/hooks';
import { eventGist } from '../events/gist';
import { TimeSeriesChart } from '../overview/TimeSeriesChart';
import { useHunt, useStartHunt, useStopHunt } from './hunt';

const DAY_MS = 24 * 60 * 60 * 1000;
/** Days to look at, back from now. The last one is everything there is. */
const PERIODS = ['1', '7', '30', '90', `${MAX_HUNT_DAYS}`] as const;
type Period = (typeof PERIODS)[number];
/** Matches in sight before asking for the rest. */
const SHOWN = 5;

export function HistoryPanel({ rule }: { rule: RuleMeta }) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const [period, setPeriod] = useState<Period>('30');
  const last = useHunt(rule.id);
  const start = useStartHunt(rule.id);
  const stop = useStopHunt(rule.id);
  const flight = useSingleFlight();
  const can = useCan('analyst');
  const hunt = last.data?.hunt ?? null;
  const running = hunt?.state === 'running';

  const failed = (title: string) => (error: unknown) => {
    const busy = error instanceof ApiError && error.status === 409;
    push({
      tone: 'error',
      title,
      description: busy ? t('hunt.busy') : describeError(t, error).action,
    });
  };
  const begin = () => {
    const now = Date.now();
    const body = {
      from: new Date(now - Number(period) * DAY_MS).toISOString(),
      to: new Date(now).toISOString(),
      utcOffset: utcOffset(now),
    };
    return start.mutateAsync(body, { onError: failed(t('hunt.notStarted')) });
  };

  return (
    <Panel title={t('hunt.title')}>
      <p className="max-w-prose text-muted">{t('hunt.intro')}</p>
      {can ? (
      <div className="mt-3 flex flex-wrap items-end gap-2">
        <SelectField
          label={t('timeRange.label')}
          value={period}
          disabled={running}
          onChange={(event) => setPeriod(event.target.value as Period)}
          options={PERIODS.map((days) => ({ value: days, label: t(`hunt.periods.${days}`) }))}
        />
        {running ? (
          <Button
            icon={Square}
            loading={flight.busy}
            onClick={() =>
              flight.run(() => stop.mutateAsync(undefined, { onError: failed(t('hunt.notStopped')) }))
            }
          >
            {t('hunt.stop')}
          </Button>
        ) : (
          <Button
            icon={Search}
            loading={flight.busy}
            // Until the last one is known there could be one running.
            disabled={last.data === undefined}
            onClick={() => flight.run(begin)}
          >
            {t(hunt === null ? 'hunt.start' : 'hunt.again')}
          </Button>
        )}
      </div>
      ) : null}
      <NotLooked days={Number(period)} />
      {last.isError ? (
        <div className="mt-4">
          <RefreshFailed error={last.error} onRetry={() => last.refetch()} />
        </div>
      ) : null}
      {hunt === null ? null : <Answer hunt={hunt} rule={rule} />}
    </Panel>
  );
}

/** The part of the period that is not looked at, because it left the database (S22). */
function NotLooked({ days }: { days: number }) {
  const { t } = useTranslation();
  const [now] = useState(() => Date.now());
  const range = useMemo(
    () => daysOf(new Date(now - days * DAY_MS).toISOString(), undefined, now),
    [days, now],
  );
  const archive = useArchive(range);
  const { away, coming, failed } = byState(archive.data?.days ?? []);
  const missing = [...away, ...coming, ...failed].sort((a, b) => (a.day < b.day ? -1 : 1));
  const count = missing.length;
  if (count === 0) return null;
  const { from, to } = spanOf(missing);
  const period = new URLSearchParams({ from: `${from}T00:00:00Z`, to: `${to}T23:59:59Z` });
  return (
    <p className="mt-3 max-w-prose text-small text-muted">
      {t('archive.notLooked', { count })}{' '}
      <Link
        to={`/events?${period.toString()}`}
        className="text-link underline decoration-transparent underline-offset-3 hover:decoration-link"
      >
        {t('archive.fromEvents', { count })}
      </Link>
    </p>
  );
}

/** How far it is or how it ended, how many matches there are, when, and the newest ones. */
function Answer({ hunt, rule }: { hunt: Hunt; rule: RuleMeta }) {
  const { t } = useTranslation();
  const format = useFormat();
  const reached = format.dateTime(hunt.doneTo);
  return (
    <div className="mt-4 flex flex-col gap-3 border-t border-line pt-4">
      {hunt.state === 'running' ? <Progress hunt={hunt} /> : null}
      <div role="status" className="flex max-w-prose flex-col gap-1 text-fg">
        {hunt.state === 'stopped' ? <p>{t('hunt.stopped', { date: reached })}</p> : null}
        {hunt.state === 'failed' ? <p>{t('hunt.failed', { date: reached })}</p> : null}
        {hunt.matches > 0 ? (
          <p>
            <strong className="font-bold">{format.number(hunt.matches)}</strong>{' '}
            {t('hunt.matches', { count: hunt.matches })}.{' '}
            {rule.buildingBlock
              ? t('hunt.feeds')
              : t('hunt.alerts', { count: hunt.alerts, value: format.number(hunt.alerts) })}
          </p>
        ) : hunt.state === 'done' ? (
          <p>
            {t('hunt.none', { from: format.date(hunt.from), to: format.date(hunt.to) })}
          </p>
        ) : null}
        {hunt.leftOut > 0 ? (
          <p>{t('hunt.leftOut', { count: hunt.leftOut, value: format.number(hunt.leftOut) })}</p>
        ) : null}
        {hunt.firstMatch && hunt.lastMatch && hunt.matches > 1 ? (
          <p className="text-muted">
            {t('hunt.between', {
              first: format.dateTime(hunt.firstMatch),
              last: format.dateTime(hunt.lastMatch),
            })}
          </p>
        ) : null}
      </div>
      {hunt.matches > 0 ? (
        <TimeSeriesChart
          label={t('hunt.overTime')}
          data={fillBuckets(hunt.overTime, hunt.from, hunt.to, hunt)}
          bucket={hunt.bucket}
          kind="bar"
          series="alerts"
          heightClass="h-24"
        />
      ) : null}
      {hunt.found.length > 0 ? <Matches found={hunt.found} total={hunt.matches} /> : null}
      <p className="text-small text-muted">
        {t('hunt.asked', {
          user: hunt.startedBy,
          date: format.dateTime(hunt.startedAt),
          count: hunt.events,
          events: format.number(hunt.events),
        })}
      </p>
    </div>
  );
}

/** The part of the period that is looked at already. */
function Progress({ hunt }: { hunt: Hunt }) {
  const { t } = useTranslation();
  const format = useFormat();
  const [from, to, done] = [hunt.from, hunt.to, hunt.doneTo].map((iso) => Date.parse(iso));
  const percent = Math.round((100 * ((done ?? 0) - (from ?? 0))) / Math.max(1, (to ?? 0) - (from ?? 0)));
  const label = t('hunt.running', { date: format.date(hunt.doneTo) });
  return (
    <div className="flex flex-col gap-1.5">
      <p className="text-fg">{label}</p>
      <div
        role="progressbar"
        aria-label={t('hunt.title')}
        aria-valuenow={percent}
        aria-valuetext={label}
        className="h-1.5 overflow-hidden rounded-full bg-line"
      >
        <div className="h-full bg-accent" style={{ width: `${percent}%` }} />
      </div>
    </div>
  );
}

function Matches({ found, total }: { found: readonly HuntMatch[]; total: number }) {
  const { t } = useTranslation();
  const [all, setAll] = useState(false);
  const shown = all ? found : found.slice(0, SHOWN);
  return (
    <div>
      <h3 className="text-small font-semibold text-fg">
        {t(total > found.length ? 'hunt.newest' : 'hunt.every', { count: found.length })}
      </h3>
      <ol className="mt-1 flex flex-col">
        {shown.map((match, index) => (
          <Match key={`${match.t} ${match.event?.id ?? index}`} match={match} />
        ))}
      </ol>
      {found.length > shown.length ? (
        <Button size="sm" variant="quiet" className="mt-1 -ml-2.5" onClick={() => setAll(true)}>
          {t('hunt.showAll', { count: found.length })}
        </Button>
      ) : null}
    </div>
  );
}

function Match({ match: { t: at, silentSince, events, event } }: { match: HuntMatch }) {
  const { t } = useTranslation();
  const format = useFormat();
  const who = event === null ? [] : [event.host, displayUser(event), event.srcIp];
  return (
    <li className="grid grid-cols-1 gap-x-3 gap-y-1 border-t border-line py-2.5 first:border-t-0 sm:grid-cols-[9.5rem_minmax(0,1fr)_auto]">
      <time dateTime={at} className="font-mono text-small whitespace-nowrap text-muted">
        {format.eventTime(at)}
      </time>
      {event === null ? (
        <span className="text-small text-muted">{t('hunt.gone')}</span>
      ) : (
        <>
          <span className="flex min-w-0 flex-col gap-0.5">
            <span className="flex flex-wrap gap-x-3 font-mono text-small text-fg">
              {who.map((value) => (value ? <span key={value}>{value}</span> : null))}
              {events > 1 ? (
                <span className="font-sans text-muted">{t('hunt.events', { count: events })}</span>
              ) : null}
              {silentSince === null ? null : (
                <span className="font-sans text-muted">
                  {t('hunt.silent', { time: format.eventTime(silentSince) })}
                </span>
              )}
            </span>
            {/* Log content is attacker-controlled: plain text, never markup. */}
            <span className="truncate font-mono text-caption text-muted">{eventGist(event)}</span>
          </span>
          <Link
            to={`/events?event=${event.id}`}
            className="text-small text-link underline decoration-transparent underline-offset-3 hover:decoration-link"
          >
            {t('hunt.open')}
          </Link>
        </>
      )}
    </li>
  );
}
