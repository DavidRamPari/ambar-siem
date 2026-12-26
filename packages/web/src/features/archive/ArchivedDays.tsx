/**
 * Above the events: the days of the period that are not among them because they left the
 * database (S22), with the way to bring them back, and how the ones that were asked for are.
 */
import type { ArchivedDay, ArchiveProblem } from '@centinela/shared';
import {
  Archive,
  ArchiveRestore,
  CircleAlert,
  RotateCw,
  Undo2,
  type LucideIcon,
} from 'lucide-react';
import { useMemo, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { SelectField } from '../../components/ui/Fields';
import { RefreshFailed } from '../../components/ui/States';
import { useToasts } from '../../components/ui/toast-context';
import { describeError } from '../../lib/error-text';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { useCan } from '../auth/hooks';
import { byState, daysOf, spanOf, useArchive, useReleaseDays, useRestoreDays } from './hooks';

/** Days that they can stay. */
const STAYS = ['1', '7', '30', '90'] as const;
type Stay = (typeof STAYS)[number];

export function ArchivedDays({ from, to }: { from: string; to?: string | undefined }) {
  const { t } = useTranslation();
  const range = useMemo(() => daysOf(from, to), [from, to]);
  const archive = useArchive(range);
  if (archive.data === undefined) {
    return archive.isError ? (
      <RefreshFailed error={archive.error} onRetry={() => archive.refetch()} />
    ) : null;
  }
  const { enabled, problem, days } = archive.data;
  const { away, coming, back, leaving, failed } = byState(days);
  const rows = [
    problem === null ? null : (
      <Row
        key="problem"
        icon={CircleAlert}
        wrong
        title={t(problem === 'unreadable' ? 'archive.stuck.oneDay' : 'archive.stuck.title')}
      >
        {t(`archive.stuck.${problem}`)}
      </Row>
    ),
    coming.length === 0 ? null : <Coming key="coming" days={coming} ready={back.length} />,
    failed.length === 0 ? null : <Failed key="failed" days={failed} />,
    away.length === 0 ? null : <Away key="away" days={away} enabled={enabled} />,
    back.length === 0 ? null : <Back key="back" days={back} />,
    leaving.length === 0 ? null : (
      <Row key="leaving" icon={Archive} title={t('archive.leaving', { count: leaving.length })} />
    ),
  ].filter((row) => row !== null);
  if (rows.length === 0) return null;
  return (
    <section
      aria-label={t('archive.title')}
      className="mb-4 flex flex-col divide-y divide-line rounded-panel border border-line bg-raised px-3.5"
    >
      {rows}
    </section>
  );
}

function Row({
  icon: Icon,
  title,
  wrong = false,
  actions,
  children,
}: {
  icon: LucideIcon;
  title: ReactNode;
  wrong?: boolean;
  actions?: ReactNode;
  children?: ReactNode;
}) {
  const can = useCan('analyst');
  return (
    <div className="flex flex-wrap items-start gap-x-3 gap-y-2.5 py-3">
      <Icon
        aria-hidden="true"
        strokeWidth={1.75}
        className={`mt-0.5 size-4.5 shrink-0 ${wrong ? 'text-danger' : 'text-info'}`}
      />
      <div className="flex min-w-0 flex-1 basis-72 flex-col gap-0.5">
        <p className="font-semibold text-fg">{title}</p>
        {children ? <div className="max-w-prose text-small text-muted">{children}</div> : null}
      </div>
      {actions && can ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

/** Asks the server for something about some days, one time, and says so when it cannot. */
function useAction(failure: string) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const flight = useSingleFlight();
  const onError = (error: unknown) =>
    push({ tone: 'error', title: failure, description: describeError(t, error).action });
  return {
    busy: flight.busy,
    run: (work: (options: { onError: (error: unknown) => void }) => Promise<unknown>) =>
      flight.run(() => work({ onError })),
  };
}

/** "Sep 1, 2026 – Sep 12, 2026", or the one there is. */
function useDates() {
  const { t } = useTranslation();
  const format = useFormat();
  return (days: readonly ArchivedDay[]) => {
    const { from, to } = spanOf(days);
    return from === to
      ? format.day(from)
      : t('archive.dates', { from: format.day(from), to: format.day(to) });
  };
}

function Away({ days, enabled }: { days: ArchivedDay[]; enabled: boolean }) {
  const { t } = useTranslation();
  const format = useFormat();
  const dates = useDates();
  const [stay, setStay] = useState<Stay>('7');
  const restore = useRestoreDays();
  const { busy, run } = useAction(t('archive.away.failed'));
  const count = days.length;
  const size = format.bytes(days.reduce((sum, day) => sum + day.storedBytes, 0));
  return (
    <Row
      icon={Archive}
      title={t('archive.away.title', { count })}
      actions={
        enabled ? (
          <>
            <SelectField
              hideLabel
              label={t('archive.away.stay')}
              value={stay}
              disabled={busy}
              onChange={(event) => setStay(event.target.value as Stay)}
              options={STAYS.map((value) => ({ value, label: t(`archive.away.stays.${value}`) }))}
            />
            <Button
              icon={ArchiveRestore}
              loading={busy}
              onClick={() =>
                run((options) =>
                  restore.mutateAsync({ ...spanOf(days), keepDays: Number(stay) }, options),
                )
              }
            >
              {t('archive.away.restore', { count })}
            </Button>
          </>
        ) : null
      }
    >
      <p>
        {dates(days)}. {t('archive.away.why', { count })}{' '}
        {enabled ? t('archive.away.size', { count, size }) : t('archive.away.disabled')}
      </p>
    </Row>
  );
}

function Coming({ days, ready }: { days: ArchivedDay[]; ready: number }) {
  const { t } = useTranslation();
  const release = useReleaseDays();
  const { busy, run } = useAction(t('archive.coming.failed'));
  const total = days.length + ready;
  const title = t('archive.coming.title', { count: total });
  const progress = t('archive.coming.ready', { count: total, ready });
  return (
    <Row
      icon={ArchiveRestore}
      title={title}
      actions={
        <Button
          loading={busy}
          onClick={() => run((options) => release.mutateAsync(spanOf(days), options))}
        >
          {t('archive.coming.stop')}
        </Button>
      }
    >
      <div className="flex flex-col gap-1.5">
        <p role="status">{progress}</p>
        <div
          role="progressbar"
          aria-label={title}
          aria-valuenow={Math.round((100 * ready) / total)}
          aria-valuetext={progress}
          className="h-1.5 overflow-hidden rounded-full bg-line"
        >
          <div className="h-full bg-accent" style={{ width: `${(100 * ready) / total}%` }} />
        </div>
      </div>
    </Row>
  );
}

function Back({ days }: { days: ArchivedDay[] }) {
  const { t } = useTranslation();
  const format = useFormat();
  const release = useReleaseDays();
  const { busy, run } = useAction(t('archive.back.failed'));
  const count = days.length;
  const [first, last] = [...days.map(({ until }) => until ?? '')]
    .sort()
    .flatMap((until, n, all) => (n === 0 || n === all.length - 1 ? [format.date(until)] : []));
  return (
    <Row
      icon={ArchiveRestore}
      title={t('archive.back.title', { count })}
      actions={
        <Button
          size="sm"
          icon={Undo2}
          loading={busy}
          onClick={() => run((options) => release.mutateAsync(spanOf(days), options))}
        >
          {t('archive.back.release', { count })}
        </Button>
      }
    >
      <p>
        {last === undefined || first === last
          ? t('archive.back.until', { count, date: first })
          : t('archive.back.from', { date: first })}
      </p>
    </Row>
  );
}

function Failed({ days }: { days: ArchivedDay[] }) {
  const { t } = useTranslation();
  const dates = useDates();
  const restore = useRestoreDays();
  const { busy, run } = useAction(t('archive.away.failed'));
  const problems = [...new Set(days.map(({ problem }): ArchiveProblem => problem ?? 'error'))];
  return (
    <Row
      icon={CircleAlert}
      wrong
      title={t('archive.failed.title', { count: days.length })}
      actions={
        <Button
          icon={RotateCw}
          loading={busy}
          onClick={() =>
            run((options) => restore.mutateAsync({ ...spanOf(days), keepDays: 7 }, options))
          }
        >
          {t('common.retry')}
        </Button>
      }
    >
      <p>
        {dates(days)}. {problems.map((problem) => t(`archive.failed.${problem}`)).join(' ')}
      </p>
    </Row>
  );
}
