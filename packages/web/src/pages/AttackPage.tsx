import { clsx } from 'clsx';
import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useSearchParams } from 'react-router';
import { Breakable } from '../components/ui/Breakable';
import { useAttackMatrix, useCoverage } from '../api/hooks';
import { Checkbox, Segmented } from '../components/ui/Fields';
import { PageHeader } from '../components/ui/PageHeader';
import { LoadingRegion, Skeleton, SkeletonText } from '../components/ui/Skeleton';
import { lineWidth } from '../components/ui/skeleton-widths';
import { EmptyState, ErrorState, RefreshFailed, Updating } from '../components/ui/States';
import { TimeRangeSelect } from '../components/ui/TimeRangeSelect';
import { AttackList } from '../features/attack/AttackList';
import { HEAT_CLASSES, heatLevel } from '../features/attack/heat';
import {
  activeKey,
  countText,
  hasWaiting,
  isActive,
  isBlind,
  valueOf,
  type Mode,
  type Tactic,
  type Technique,
} from '../features/attack/matrix';
import { WhatToConnect } from '../features/attack/WhatToConnect';
import { LivePill } from '../features/live/LiveIndicator';
import { useFormat } from '../lib/format';
import { usePhone } from '../lib/media';
import { useParamUpdater } from '../lib/search-params';
import { rangeQuery, readTimeRange, writeTimeRange, type TimeRange } from '../lib/time-range';
import { useDocumentTitle } from '../lib/document-title';

/** Range params to carry from the matrix to the list a cell links to. */
function rangeSearch(range: TimeRange): URLSearchParams {
  return writeTimeRange(new URLSearchParams(), range);
}

/**
 * ATT&CK: which techniques have we seen, and where are we blind? By default only techniques
 * with activity are shown, and tactics without any are folded away; "Show all techniques"
 * brings back the full matrix (`?all=1`). Of the rules, `?blind=1` leaves what has some and none of
 * them has anything to look at. Direction D: live state and the time range at the
 * top right, the controls and legend in one row; on a phone the matrix is a list by tactic.
 */
export default function AttackPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('pages.attack.title'));
  const format = useFormat();
  const phone = usePhone();
  const [params] = useSearchParams();
  const update = useParamUpdater();
  const search = params.toString();
  const range = useMemo(() => readTimeRange(new URLSearchParams(search)), [search]);
  const query = useMemo(() => rangeQuery(range), [range]);
  const matrix = useAttackMatrix(query);
  const mode: Mode = params.get('view') === 'coverage' ? 'coverage' : 'alerts';
  // Of the rules, what would not be seen today is asked for alone (S54).
  const blindOnly = mode === 'coverage' && params.get('blind') === '1';
  const showAll = params.get('all') === '1' && !blindOnly;

  const tactics = matrix.data?.tactics ?? [];
  const max = Math.max(
    0,
    ...tactics.flatMap((tactic) => tactic.techniques.map((tech) => valueOf(mode, tech))),
  );
  const shows = (technique: Technique): boolean =>
    blindOnly ? isBlind(technique) : showAll || isActive(mode, technique);
  const visible = showAll ? tactics : tactics.filter((tactic) => tactic.techniques.some(shows));
  const hidden = blindOnly ? 0 : tactics.length - visible.length;
  const anyBlind = tactics.some((tactic) => tactic.techniques.some(isBlind));

  function cellHref(technique: Technique): string {
    if (mode === 'coverage') return `/rules?technique=${technique.id}`;
    const next = rangeSearch(range);
    next.set('technique', technique.id);
    return `/alerts?${next.toString()}`;
  }

  const legend =
    phone || blindOnly ? null : max > 0 ? (
      <Legend max={max} mode={mode} />
    ) : matrix.isPending ? (
      <LegendSkeleton mode={mode} />
    ) : null;

  return (
    <section>
      <PageHeader
        title={t('pages.attack.title')}
        description={t('pages.attack.description')}
        actions={
          <>
            <LivePill />
            <TimeRangeSelect
              compact
              value={range}
              onChange={(next) => update((current) => writeTimeRange(current, next))}
            />
          </>
        }
      />
      <div
        className={clsx(
          'flex flex-wrap items-center gap-x-5 gap-y-3',
          mode === 'coverage' ? 'mb-4' : 'mb-2',
        )}
      >
        <span className="flex items-center gap-2">
          <span aria-hidden="true" className="text-small text-muted max-sm:sr-only">
            {t('attack.mode.label')}
          </span>
          <Segmented
            label={t('attack.mode.label')}
            showLabel={false}
            value={mode}
            onChange={(option) => update({ view: option === 'coverage' ? 'coverage' : undefined })}
            options={[
              { value: 'alerts', label: t('attack.mode.alerts') },
              { value: 'coverage', label: t('attack.mode.coverage') },
            ]}
          />
        </span>
        <Checkbox
          className="min-h-8"
          label={t('attack.showAll')}
          checked={showAll}
          onChange={(event) =>
            update({ all: event.target.checked ? '1' : undefined, blind: undefined })
          }
        />
        {mode === 'coverage' ? (
          <Checkbox
            className="min-h-8"
            label={t('attack.blindOnly')}
            checked={blindOnly}
            onChange={(event) =>
              update({ blind: event.target.checked ? '1' : undefined, all: undefined })
            }
          />
        ) : null}
        {mode === 'alerts' ? legend : null}
      </div>
      {mode === 'coverage' ? <Connect alone={matrix.data === undefined} /> : null}
      <div className="mb-3.5 flex flex-wrap items-center gap-x-5 gap-y-2">
        <p className="text-small text-muted">
          {hidden > 0 && matrix.data !== undefined ? (
            <>{t('attack.hiddenTactics', { count: hidden, value: format.number(hidden) })} </>
          ) : null}
          {t(mode === 'alerts' ? 'attack.openAlerts' : 'attack.openRules')}
          {mode === 'coverage' && anyBlind && !phone ? <> {t('attack.dashed')}</> : null}
        </p>
        {/* Beside the matrix, which here has what to connect over it. */}
        {mode === 'coverage' ? legend : null}
      </div>

      {matrix.data === undefined ? (
        matrix.isError ? (
          <ErrorState error={matrix.error} onRetry={() => matrix.refetch()} />
        ) : (
          <MatrixSkeleton showAll={showAll} />
        )
      ) : (
        <>
          {matrix.isRefetchError ? (
            <RefreshFailed error={matrix.error} onRetry={() => matrix.refetch()} />
          ) : null}
          <Updating active={matrix.isPlaceholderData}>
            {visible.length === 0 ? (
              <EmptyState
                title={t(
                  blindOnly
                    ? 'attack.noneBlind'
                    : mode === 'alerts'
                      ? 'attack.emptyAlerts'
                      : 'attack.empty',
                )}
                description={mode === 'alerts' ? t('attack.emptyAlertsHint') : undefined}
              />
            ) : phone ? (
              <AttackList tactics={visible} mode={mode} max={max} shows={shows} href={cellHref} />
            ) : (
              /* Positioned: the cells' visually hidden counts are absolute and must scroll with
                    the matrix, not widen the page (S7b-18). */
              <div
                className="relative overflow-x-auto pb-3"
                tabIndex={0}
                aria-label={t('attack.matrix')}
              >
                <div
                  className="grid items-start gap-x-2.5"
                  // One column per visible tactic; they share the width and scroll only when
                  // the minimum no longer fits (React sets this through the CSSOM, CSP-safe).
                  style={{ gridTemplateColumns: matrixColumns(visible.length, showAll) }}
                >
                  {visible.map((tactic) => (
                    <TacticColumn
                      key={tactic.id}
                      tactic={tactic}
                      mode={mode}
                      max={max}
                      shows={shows}
                      href={cellHref}
                    />
                  ))}
                </div>
              </div>
            )}
          </Updating>
        </>
      )}
    </section>
  );
}

/**
 * What to connect, over the matrix that it would fill (S29). `alone`: the matrix is not there
 * either, and what went wrong is said once, in its place.
 */
function Connect({ alone }: { alone: boolean }) {
  const { t } = useTranslation();
  const coverage = useCoverage();
  if (coverage.data !== undefined) return <WhatToConnect coverage={coverage.data} />;
  if (coverage.isError) {
    return alone ? null : (
      <div className="mb-4">
        <ErrorState error={coverage.error} onRetry={() => coverage.refetch()} />
      </div>
    );
  }
  return (
    <LoadingRegion label={t('attack.connect.loading')} className="mb-5">
      <Skeleton className="h-64 rounded-panel" />
    </LoadingRegion>
  );
}

/** Techniques per placeholder column: a made-up, uneven shape, the same on every render. */
const SKELETON_CELLS = [4, 2, 5, 3, 2, 4, 3, 1, 3, 2, 4, 2, 3, 2] as const;

/** Grid columns of the matrix, shared by the matrix and its placeholder. */
function matrixColumns(count: number, showAll: boolean): string {
  return `repeat(${count}, minmax(${showAll ? '9rem' : '7.5rem'}, 1fr))`;
}

/**
 * The matrix before its first answer: tactic columns with technique cells of the real
 * cell's height. The number of columns is a guess (all 14 tactics, or a typical 6).
 */
function MatrixSkeleton({ showAll }: { showAll: boolean }) {
  const { t } = useTranslation();
  const count = showAll ? 14 : 6;
  return (
    <LoadingRegion label={t('attack.loading')} className="overflow-x-hidden pb-3">
      <div
        aria-hidden="true"
        className="grid gap-x-2.5"
        style={{ gridTemplateColumns: matrixColumns(count, showAll) }}
      >
        {Array.from({ length: count }, (_, column) => (
          <div key={column} className="flex min-w-0 flex-col">
            <div className="mb-2">
              <span className="block text-small">
                <SkeletonText className={lineWidth(column)} />
              </span>
              <span className="mt-0.5 block min-h-[2lh] text-caption">
                <SkeletonText className="w-1/2" />
              </span>
            </div>
            <div className="flex flex-col gap-1.5">
              {Array.from({ length: SKELETON_CELLS[column] ?? 2 }, (_, cell) => (
                <Skeleton key={cell} className="h-[50px] rounded-badge" />
              ))}
            </div>
          </div>
        ))}
      </div>
    </LoadingRegion>
  );
}

/** The legend's place while the matrix loads, so the controls do not move when it arrives. */
function LegendSkeleton({ mode }: { mode: Mode }) {
  const { t } = useTranslation();
  return (
    <div className="flex items-center gap-1.5 sm:ml-auto" aria-hidden="true">
      <span className="mr-1 text-small text-muted">
        {t(mode === 'alerts' ? 'attack.legendAlerts' : 'attack.legendRules')}
      </span>
      {[0, 1, 2, 3].map((step) => (
        <Skeleton key={step} className="h-5 w-9 rounded-badge" />
      ))}
    </div>
  );
}

function TacticColumn({
  tactic,
  mode,
  max,
  shows,
  href,
}: {
  tactic: Tactic;
  mode: Mode;
  max: number;
  shows: (technique: Technique) => boolean;
  href: (technique: Technique) => string;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const active = tactic.techniques.filter((tech) => valueOf(mode, tech) > 0).length;
  const techniques = tactic.techniques.filter(shows);
  return (
    <section aria-labelledby={`tactic-${tactic.id}`} className="flex min-w-0 flex-col">
      <header className="mb-2">
        {/* Room for a name of two lines, written at its foot: every column's cells start level. */}
        <h2
          id={`tactic-${tactic.id}`}
          className="flex min-h-[2lh] items-end text-small font-bold text-fg"
        >
          {tactic.name}
        </h2>
        <p className="mt-0.5 min-h-[2lh] text-caption text-muted">
          {t(activeKey(mode), {
            value: format.number(active),
            total: format.number(tactic.techniques.length),
          })}
        </p>
      </header>
      <ul className="flex flex-col gap-1.5">
        {techniques.map((technique) => {
          const level = heatLevel(valueOf(mode, technique), max);
          const label = countText(t, format, mode, technique);
          const blind = mode === 'coverage' && isBlind(technique);
          return (
            <li key={technique.id}>
              <Link
                to={href(technique)}
                data-technique={technique.id}
                className={clsx(
                  // Hover is a neutral inner line, not a colour: the fill already carries the count.
                  'flex flex-col gap-[3px] rounded-badge border border-line px-2 py-1.5 text-caption transition-shadow duration-100 hover:ring-1 hover:ring-line-hover hover:ring-inset active:ring-2',
                  HEAT_CLASSES[mode][level],
                  // It has rules, and none of them has anything to look at.
                  blind && 'border-dashed border-line-strong',
                )}
              >
                <span
                  className={clsx(
                    'min-w-0 [overflow-wrap:anywhere]',
                    level > 0 ? 'font-bold' : 'font-semibold',
                  )}
                >
                  <Breakable text={technique.name} />
                </span>{' '}
                <span className="flex flex-wrap items-baseline justify-between gap-x-1.5 font-mono text-[0.786rem]">
                  <span className="whitespace-nowrap">{technique.id}</span>{' '}
                  {hasWaiting(mode, technique) ? (
                    // The column is narrow: the word is for who cannot see it is a count.
                    <>
                      <span aria-hidden="true" className="whitespace-nowrap">
                        {t('attack.ofRules', {
                          value: format.number(valueOf(mode, technique)),
                          total: format.number(technique.rules),
                        })}
                      </span>
                      <span className="sr-only">{label}</span>
                    </>
                  ) : level > 0 ? (
                    <span className="whitespace-nowrap">{label}</span>
                  ) : (
                    <span className="sr-only">{label}</span>
                  )}
                </span>
              </Link>
            </li>
          );
        })}
        {techniques.length === 0 ? (
          <li className="py-1 text-small text-muted">{t('attack.none')}</li>
        ) : null}
      </ul>
    </section>
  );
}

/** Colour scale explained in text, so the heatmap is readable without colour. */
function Legend({ max, mode }: { max: number; mode: Mode }) {
  const { t } = useTranslation();
  const format = useFormat();
  const steps = [1, 2, 3, 4] as const;
  const label = t(mode === 'alerts' ? 'attack.legendAlerts' : 'attack.legendRules');
  return (
    <div className="flex items-center gap-1.5 sm:ml-auto">
      <span className="mr-1 text-small text-muted" aria-hidden="true">
        {label}
      </span>
      <ul aria-label={label} className="flex items-center gap-1.5">
        {steps.map((step) => {
          // The counts heatLevel() puts in this step: (step - 1) / 4 of max < count <= step / 4.
          const low = Math.floor((max * (step - 1)) / 4) + 1;
          const high = Math.floor((max * step) / 4);
          if (low > high) return null;
          return (
            <li
              key={step}
              className={clsx(
                'rounded-badge px-[7px] font-mono text-caption leading-5',
                HEAT_CLASSES[mode][step],
              )}
            >
              {low >= high ? format.number(high) : `${format.number(low)}–${format.number(high)}`}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
