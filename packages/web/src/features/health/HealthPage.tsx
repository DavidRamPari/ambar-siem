/**
 * Health (S46): whether Ámbar itself works. It answers that first, with what there is to do when
 * something is wrong, and has under it what it takes in, how long it needs and the room it has.
 */
import { STATUS_BUCKET_MINUTES, STATUS_HOURS, type Status } from '@centinela/shared';
import { useTranslation } from 'react-i18next';
import { PageHeader } from '../../components/ui/PageHeader';
import { Panel } from '../../components/ui/Panel';
import { LoadingRegion, SkeletonLines } from '../../components/ui/Skeleton';
import { ErrorState, RefreshFailed } from '../../components/ui/States';
import { useDocumentTitle } from '../../lib/document-title';
import { useFormat } from '../../lib/format';
import { chartYWidth } from '../overview/axis';
import { TimeSeriesChart } from '../overview/TimeSeriesChart';
import { Figures } from './Figures';
import { useStatus } from './hooks';
import { Answer } from './Problems';

export default function HealthPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('health.title'));
  const status = useStatus();
  return (
    <section>
      <PageHeader title={t('health.title')} description={t('health.description')} />
      {status.data === undefined ? (
        status.isError ? (
          <ErrorState error={status.error} onRetry={() => status.refetch()} />
        ) : (
          <LoadingRegion label={t('health.loading')} className="answer-frame px-[22px] py-5">
            <SkeletonLines lines={6} />
          </LoadingRegion>
        )
      ) : (
        <>
          {status.isRefetchError ? (
            <RefreshFailed error={status.error} onRetry={() => status.refetch()} />
          ) : null}
          <div className="flex flex-col gap-4">
            <Answer status={status.data} />
            <Figures status={status.data} />
            <Charts status={status.data} />
          </div>
        </>
      )}
    </section>
  );
}

const BUCKET_MS = STATUS_BUCKET_MINUTES * 60_000;

/** The points of the last hours, with nothing in those without one: the server was off. */
function lastHours({ at, hours }: Status) {
  const known = new Map(hours.map((point) => [Date.parse(point.at), point]));
  const last = Math.floor(Date.parse(at) / BUCKET_MS) * BUCKET_MS;
  const length = (STATUS_HOURS * 60) / STATUS_BUCKET_MINUTES;
  return Array.from({ length }, (_, index) => {
    const time = last - (length - 1 - index) * BUCKET_MS;
    const { events = 0, delayMs = null } = known.get(time) ?? {};
    return { t: new Date(time).toISOString(), events, delayMs: delayMs ?? 0 };
  });
}

function Charts({ status }: { status: Status }) {
  const { t } = useTranslation();
  const format = useFormat();
  const hours = lastHours(status);
  const events = hours.map((point) => ({ t: point.t, count: point.events }));
  const delays = hours.map((point) => ({ t: point.t, count: point.delayMs }));
  const days = status.days.map(({ day, bytes }) => ({ t: `${day}T00:00:00.000Z`, count: bytes }));
  const number = (value: number) => format.number(value);
  const time = (value: number) => format.durationMs(value);
  const yWidth = Math.max(chartYWidth(events, number), chartYWidth(delays, time));
  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
      <Panel title={t('health.charts.events')} aside={t('health.charts.last24h')}>
        <div className="flex flex-1 flex-col gap-3">
          <TimeSeriesChart
            label={t('health.charts.events')}
            data={events}
            bucket="5m"
            kind="bar"
            series="events"
            heightClass="min-h-24 flex-1"
            yWidth={yWidth}
            hideTimes
          />
          <div className="flex flex-1 flex-col">
            <p className="text-small font-bold text-muted">{t('health.charts.delay')}</p>
            <TimeSeriesChart
              label={t('health.charts.delay')}
              data={delays}
              bucket="5m"
              kind="bar"
              series="events"
              heightClass="min-h-28 flex-1"
              yWidth={yWidth}
              say={time}
            />
          </div>
        </div>
      </Panel>
      <Panel title={t('health.charts.size')} aside={t('health.charts.last30d')}>
        {days.length < 2 ? (
          <p className="text-muted">{t('health.charts.sizeSoon')}</p>
        ) : (
          <TimeSeriesChart
            label={t('health.charts.size')}
            data={days}
            bucket="1d"
            kind="area"
            series="events"
            heightClass="min-h-56 flex-1"
            say={(value) => format.bytes(value)}
          />
        )}
      </Panel>
    </div>
  );
}
