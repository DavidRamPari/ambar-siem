/**
 * How many events a search finds and when they were (direction D), with the files that hold
 * them. On a phone only the number and the files: the chart would push the first event off
 * the screen.
 */
import { EVENT_EXPORT_FORMATS, MAX_EXPORTED_EVENTS } from '@centinela/shared';
import { Download } from 'lucide-react';
import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { Skeleton } from '../../components/ui/Skeleton';
import { RefreshFailed, Updating } from '../../components/ui/States';
import { searchTookTooLong } from '../../lib/error-text';
import { useFormat } from '../../lib/format';
import { usePhone } from '../../lib/media';
import { bucketFor, fillBuckets, utcOffset, type TimeRange } from '../../lib/time-range';
import { useCan } from '../auth/hooks';
import { TimeSeriesChart } from '../overview/TimeSeriesChart';
import { exportUrl } from './api';
import type { EventConditions } from './event-search';
import { useEventHistogram } from './hooks';

export function EventsFound({
  range,
  conditions,
}: {
  range: TimeRange;
  conditions: EventConditions;
}) {
  const { t } = useTranslation();
  const can = useCan('analyst');
  const format = useFormat();
  const phone = usePhone();
  const params = useMemo(
    () => ({ ...conditions, bucket: bucketFor(range), utcOffset: utcOffset() }),
    [conditions, range],
  );
  const histogram = useEventHistogram(params);
  const found = histogram.data;
  if (found === undefined && histogram.isError) {
    return searchTookTooLong(histogram.error) ? (
      <p className="mb-4 text-small text-muted">{t('events.found.tooMany')}</p>
    ) : (
      <RefreshFailed error={histogram.error} onRetry={() => histogram.refetch()} />
    );
  }
  if (found?.events === 0) {
    // The list says it in full, with what to do next.
    return (
      <p role="status" className="sr-only">
        {`${format.number(0)} ${t('events.found.total', { count: 0 })}`}
      </p>
    );
  }
  const to = conditions.to ?? new Date().toISOString();
  return (
    <Updating
      active={histogram.isPlaceholderData}
      className="mb-4 rounded-panel border border-line bg-raised px-3.5 pt-2.5 pb-2.5 sm:pb-1"
    >
      <div className="flex min-h-7 flex-wrap items-center gap-x-4 gap-y-1 text-small text-muted">
        <span className="max-sm:hidden">{t(`overview.eventsPer.${params.bucket}`)}</span>
        <span className="sm:ml-auto" role="status">
          {found === undefined ? (
            <Skeleton inline className="h-3 w-24 rounded-badge" />
          ) : (
            <>
              <strong className="font-bold text-fg">{format.number(found.events)}</strong>{' '}
              {t('events.found.total', { count: found.events })}
            </>
          )}
        </span>
        {found === undefined || !can ? null : (
          <span className="flex items-center gap-1 max-sm:ml-auto">
            {EVENT_EXPORT_FORMATS.map((kind) => {
              const label = t('events.found.export', { format: t(`events.found.formats.${kind}`) });
              const cut =
                found.events > MAX_EXPORTED_EVENTS
                  ? ` ${t('events.found.newest', { value: format.number(MAX_EXPORTED_EVENTS) })}`
                  : '';
              return (
                <a
                  key={kind}
                  href={exportUrl(conditions, kind)}
                  download
                  title={`${label}.${cut}`}
                  aria-label={`${label}.${cut}`}
                  className="inline-flex h-7 items-center gap-1.5 rounded-control border border-line-strong px-2 font-semibold text-fg transition-colors duration-100 hover:border-line-hover hover:bg-hover active:bg-pressed"
                >
                  <Download aria-hidden="true" strokeWidth={1.75} className="size-3.5" />
                  {t(`events.found.formats.${kind}`)}
                </a>
              );
            })}
          </span>
        )}
      </div>
      {phone ? null : found === undefined ? (
        <Skeleton className="mt-2 mb-8 h-12 rounded-control" />
      ) : (
        <TimeSeriesChart
          label={t('overview.eventsOverTime')}
          data={fillBuckets(found.overTime, conditions.from, to, params)}
          bucket={params.bucket}
          kind="bar"
          series="events"
          heightClass="h-20"
        />
      )}
    </Updating>
  );
}
