/**
 * What a list finds most (S61). One that finds too much nearly always does it for one or two of
 * its entries, such as the server of names that every machine asks, and whoever has to take them
 * out of the file has to know which.
 */
import { searchTerm, THREAT_FIELDS } from '@centinela/shared';
import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { SkeletonLines } from '../../components/ui/Skeleton';
import { ErrorState } from '../../components/ui/States';
import { useFormat } from '../../lib/format';
import { rangeQuery, type RangePreset } from '../../lib/time-range';
import { useEventValues } from '../events/hooks';
import { eventsOfList } from './found';

const PERIOD: RangePreset = '30d';
const SHOWN = 5;

export function MostFound({ name }: { name: string }) {
  const { t } = useTranslation();
  const format = useFormat();
  const titleId = useId();
  const found = useEventValues({
    q: eventsOfList(name),
    fields: THREAT_FIELDS.value,
    limit: SHOWN,
    ...rangeQuery({ kind: 'preset', preset: PERIOD }),
  });
  const [field] = found.data?.fields ?? [];
  // What it found before that is in the count above, and its events may have left the server.
  if (found.data !== undefined && (field === undefined || field.values.length === 0)) return null;
  return (
    <section aria-labelledby={titleId} className="flex flex-col gap-2">
      <h3 id={titleId} className="font-bold text-fg">
        {t('threats.most.title')}
      </h3>
      {field === undefined ? (
        found.isError ? (
          <ErrorState error={found.error} onRetry={() => found.refetch()} />
        ) : (
          <SkeletonLines lines={2} />
        )
      ) : (
        <>
          <p className="text-small text-muted">
            {t('threats.most.period')}
            {found.data?.complete === false
              ? ` ${t('events.values.newest', { value: format.number(found.data.events) })}`
              : null}
          </p>
          <ul className="flex flex-col">
            {field.values.map(({ value, events }) => (
              <li
                key={value}
                className="flex flex-wrap items-baseline justify-between gap-x-4 border-t border-line py-1.5"
              >
                <Link
                  to={`/events?${new URLSearchParams({ q: searchTerm(THREAT_FIELDS.value, value), range: PERIOD }).toString()}`}
                  className="font-mono text-link underline decoration-line-strong underline-offset-3 [overflow-wrap:anywhere] hover:decoration-link"
                >
                  {value}
                </Link>
                <span className="text-muted">
                  {t('threats.events', { count: events, value: format.number(events) })}
                </span>
              </li>
            ))}
          </ul>
          {field.different > field.values.length ? (
            <p className="text-small text-muted">
              {t('threats.most.more', {
                count: field.different - field.values.length,
                value: format.number(field.different - field.values.length),
              })}
            </p>
          ) : null}
        </>
      )}
    </section>
  );
}
