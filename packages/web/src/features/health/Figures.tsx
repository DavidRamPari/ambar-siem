import type { Status } from '@centinela/shared';
import { clsx } from 'clsx';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { ExternalLink } from '../../components/ui/ExternalLink';
import { None } from '../../components/ui/None';
import { useFormat } from '../../lib/format';
import { copiesGuide } from '../../lib/links';
import { busySays, databaseSays, diskSays } from './says';

/** What it takes in, how long it needs, and the room: a number each, with what it means. */
export function Figures({ status }: { status: Status }) {
  const { t, i18n } = useTranslation();
  const format = useFormat();
  const { ingest, detection, database, disk, copy, problems } = status;
  const low = problems.some(({ code }) => code === 'disk_low' || code === 'disk_full');
  const { events, rejected } = ingest;
  return (
    <dl
      aria-label={t('health.figures.label')}
      className="grid grid-cols-1 rounded-panel border border-line bg-raised max-xl:divide-y max-xl:divide-line sm:grid-cols-2 xl:grid-cols-5 xl:divide-x xl:divide-line"
    >
      <Figure
        term={t('health.figures.arriving')}
        value={format.number(roundTo(ingest.perMinute))}
        hints={[
          t('health.figures.arrivingHint', { count: events, number: format.number(events) }),
          rejected === 0
            ? null
            : t('health.figures.lost', { count: rejected, number: format.number(rejected) }),
        ]}
      />
      <Figure
        term={t('health.figures.delay')}
        value={
          detection.delayMs === null ? <None /> : format.span(Math.max(1000, detection.delayMs))
        }
        hints={[
          detection.delayMs === null
            ? t('health.figures.delayNone')
            : detection.windowMs === 0
              ? null
              : t('health.figures.delayWindow', { time: format.span(detection.windowMs) }),
          detection.busy === null ? null : busySays(detection.busy, t, format),
        ]}
      />
      <Figure
        term={t('health.figures.database')}
        value={format.bytes(database.bytes)}
        hints={databaseSays(database, t, format)}
      />
      <Figure
        term={t('health.figures.disk')}
        value={disk === null ? t('health.figures.diskUnknown') : format.bytes(disk.free)}
        hints={[disk === null ? null : diskSays(disk, database, t, format)]}
      >
        {disk === null ? null : (
          <span
            aria-hidden="true"
            className="mt-2 block h-1.5 overflow-hidden rounded-full bg-line"
          >
            <span
              className={clsx('block h-full rounded-full', low ? 'bg-danger' : 'bg-chart-events')}
              style={{ width: `${Math.round((1 - disk.free / disk.total) * 100)}%` }}
            />
          </span>
        )}
      </Figure>
      <Figure
        term={t('health.figures.copy')}
        value={copy === null ? <None feminine /> : format.relative(copy.at, Date.parse(status.at))}
        hints={
          copy === null
            ? [t('health.figures.copyNone')]
            : [
                t('health.figures.copyTried'),
                t('health.figures.copyAll', { size: format.bytes(copy.bytes) }),
              ]
        }
      >
        {copy === null ? (
          <span className="mt-1.5 block text-small">
            <ExternalLink href={copiesGuide(i18n.resolvedLanguage)}>
              {t('health.figures.copyGuide')}
            </ExternalLink>
          </span>
        ) : null}
      </Figure>
    </dl>
  );
}

/** One decimal while there are few: "0.4" says more than "0". */
const roundTo = (value: number): number =>
  value < 10 ? Math.round(value * 10) / 10 : Math.round(value);

function Figure({
  term,
  value,
  hints,
  children,
}: {
  term: string;
  value: ReactNode;
  hints: readonly (string | null)[];
  children?: ReactNode;
}) {
  return (
    <div className="px-4 py-4">
      <dt className="text-small font-bold text-muted">{term}</dt>
      <dd className="mt-1">
        <span className="block text-title font-bold text-fg">{value}</span>
        {children}
        {hints.map((hint) =>
          hint === null ? null : (
            <span key={hint} className="mt-1.5 block text-small text-muted">
              {hint}
            </span>
          ),
        )}
      </dd>
    </div>
  );
}
