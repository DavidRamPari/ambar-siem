/**
 * The Overview's first answer: what needs attention now. A scoreboard of new alerts in
 * Corridor numerals inside the page's one framed area, then the new alerts to start with,
 * most severe first (docs/decisions/S7b.md).
 */
import { foundApart, type Alert } from '@centinela/shared';
import { clsx } from 'clsx';
import { ShieldCheck } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { CorridorNumber } from '../../components/brand/CorridorNumber';
import { LevelPips, TechniqueChip } from '../../components/ui/Badges';
import { Skeleton, SkeletonText } from '../../components/ui/Skeleton';
import { lineWidth } from '../../components/ui/skeleton-widths';
import { byUrgency } from './urgency';
import { EmptyState } from '../../components/ui/States';
import { useFormat } from '../../lib/format';
import { usePhone } from '../../lib/media';
import { useInShort } from '../alerts/use-in-short';
import { useFreshAlerts } from '../live/live-context';
import { useTitles } from '../rules/titles';

interface AttentionProps {
  newAlerts: readonly Alert[];
  /** The page of new alerts was cut at the limit: counts are "at least". */
  more: boolean;
  acknowledged: number;
  /** Link to the alerts list filtered on new alerts in the same range. */
  reviewHref: string;
  rangeLabel: string;
}

export function AttentionScoreboard({
  newAlerts,
  more,
  acknowledged,
  reviewHref,
  rangeLabel,
}: AttentionProps) {
  const { t } = useTranslation();
  const format = useFormat();
  const critical = newAlerts.filter((alert) => alert.level === 'critical').length;
  const high = newAlerts.filter((alert) => alert.level === 'high').length;
  const count = (value: number) => `${format.number(value)}${more ? '+' : ''}`;
  const top = byUrgency(newAlerts).slice(0, 5);
  const fresh = useFreshAlerts();
  const phone = usePhone();
  const inShort = useInShort(top);
  // On a phone the four figures share one row, so the alerts to start with are on the first
  // screen: smaller numerals and one-word labels.
  const label = (key: 'new' | 'critical' | 'high' | 'acknowledged') =>
    phone ? t(`overview.attention.short.${key}`) : t(`overview.attention.${key}`);
  const height = phone ? SCORE_HEIGHT_PHONE : SCORE_HEIGHT;

  return (
    // In a narrow frame (a phone) the button goes under the numbers, full width (DTelResumen);
    // `contents` lets the header's two parts take their own places in the column.
    <section aria-labelledby="attention-title" className={clsx(FRAME, 'flex flex-col @2xl:block')}>
      <div className="contents @2xl:flex @2xl:flex-wrap @2xl:items-start @2xl:justify-between @2xl:gap-x-6 @2xl:gap-y-3">
        <AttentionHeading rangeLabel={rangeLabel} />
        {newAlerts.length > 0 ? (
          <Link
            to={reviewHref}
            className="order-3 mt-5 inline-flex h-11 items-center justify-center rounded-control border border-accent-edge bg-accent px-3.5 font-bold text-accent-fg transition-colors duration-100 hover:bg-accent-hover active:translate-y-px active:bg-accent-pressed @2xl:order-none @2xl:mt-0 @2xl:h-9"
          >
            {t('overview.attention.review')}
          </Link>
        ) : null}
      </div>

      <dl className={clsx(SCORES, 'order-2')}>
        <Score label={label('new')} value={count(newAlerts.length)} tone="fg" height={height} />
        <Score
          label={label('critical')}
          value={count(critical)}
          tone={critical > 0 ? 'critical' : 'fg'}
          height={height}
        />
        <Score label={label('high')} value={count(high)} tone="fg" height={height} />
        <Score
          label={label('acknowledged')}
          value={format.number(acknowledged)}
          tone="muted"
          height={height}
        />
      </dl>

      <div className="order-4 mt-6 border-t border-line pt-4">
        {top.length === 0 ? (
          <EmptyState
            compact
            icon={ShieldCheck}
            title={t('overview.attention.clearTitle')}
            description={t('overview.attention.clearDescription')}
          />
        ) : (
          <>
            <h3 className="mb-2 font-semibold text-fg">{t('overview.attention.startHere')}</h3>
            <ul className="flex flex-col">
              {top.map((alert) => (
                <AttentionRow
                  key={alert.id}
                  alert={alert}
                  inShort={inShort.get(alert.ruleId)}
                  fresh={fresh.has(alert.id)}
                />
              ))}
            </ul>
          </>
        )}
      </div>
    </section>
  );
}

const FRAME = '@container answer-frame px-3.5 py-4 sm:px-[22px] sm:py-5';
const SCORES = 'mt-4 grid grid-cols-4 gap-x-3 sm:mt-5 sm:gap-x-6';
/** Height of the scoreboard's Corridor numerals, in pixels. */
const SCORE_HEIGHT = 44;
const SCORE_HEIGHT_PHONE = 30;
/** The figures, in the order they are shown. */
const SCORE_KEYS = ['new', 'critical', 'high', 'acknowledged'] as const;

function AttentionHeading({ rangeLabel }: { rangeLabel: string }) {
  const { t } = useTranslation();
  return (
    <div>
      <h2 id="attention-title" className="text-lead font-bold text-fg">
        {t('overview.attention.title')}
      </h2>
      <p className="mt-0.5 text-muted">{t('overview.attention.subtitle', { range: rangeLabel })}</p>
    </div>
  );
}

/**
 * The scoreboard before its first answer: the same frame, headings and labels, with
 * placeholders where the numbers and the alerts go (S7b-17). Place it in a `LoadingRegion`.
 */
export function AttentionSkeleton({ rangeLabel }: { rangeLabel: string }) {
  const { t } = useTranslation();
  const phone = usePhone();
  const labels = SCORE_KEYS.map((key) =>
    phone ? t(`overview.attention.short.${key}`) : t(`overview.attention.${key}`),
  );
  return (
    <div className={FRAME}>
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
        <AttentionHeading rangeLabel={rangeLabel} />
        <Skeleton className="hidden h-9 w-40 rounded-control @2xl:block" />
      </div>
      <div className={SCORES} aria-hidden="true">
        {labels.map((label) => (
          <div key={label} className="flex flex-col-reverse justify-end gap-2">
            <span className="text-small text-muted sm:text-body">{label}</span>
            {/* Inline, like the Corridor numeral's SVG, so it takes the same line box. */}
            <span>
              <Skeleton inline className="h-[30px] w-10 rounded-panel sm:h-[44px] sm:w-16" />
            </span>
          </div>
        ))}
      </div>
      <Skeleton className="mt-5 h-11 w-full rounded-control @2xl:hidden" />
      <div className="mt-6 border-t border-line pt-4" aria-hidden="true">
        <p className="mb-2 font-semibold text-fg">{t('overview.attention.startHere')}</p>
        <ul className="flex flex-col">
          {[0, 1, 2, 3, 4].map((index) => (
            <li key={index} className="border-b border-line py-3 last:border-b-0">
              <span className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-4 @3xl:grid-cols-[7.5rem_minmax(0,1fr)_minmax(0,14rem)_8rem]">
                <SkeletonText className="w-20" />
                {/* Titles take two lines in a narrow frame. */}
                <span className="flex flex-col">
                  <SkeletonText className={lineWidth(index)} />
                  <span className="@xl:hidden">
                    <SkeletonText className="w-1/2" />
                  </span>
                </span>
                <span className="col-start-2 @3xl:col-start-auto">
                  <SkeletonText className="w-1/2" />
                </span>
                <span className="col-start-2 @3xl:col-start-auto">
                  <SkeletonText className="w-16 @3xl:ml-auto" />
                </span>
              </span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

function Score({
  label,
  value,
  tone,
  height,
}: {
  label: string;
  value: string;
  tone: 'fg' | 'critical' | 'muted';
  height: number;
}) {
  return (
    // The label comes first for screen readers, the number first on screen.
    <div className="flex flex-col-reverse justify-end gap-2">
      <dt className="text-small text-muted sm:text-body">{label}</dt>
      <dd
        className={clsx(
          tone === 'critical' && 'text-sev-critical',
          tone === 'fg' && 'text-fg',
          tone === 'muted' && 'text-muted',
        )}
      >
        <CorridorNumber text={value} height={height} />
      </dd>
    </div>
  );
}

function AttentionRow({
  alert,
  inShort,
  fresh,
}: {
  alert: Alert;
  /** What its rule alerts of, in a sentence. */
  inShort: string | undefined;
  fresh: boolean;
}) {
  const { t } = useTranslation();
  const titles = useTitles();
  const format = useFormat();
  const technique = alert.techniques[0];
  const found = foundApart(alert);
  const at = found ?? alert.lastSeen;
  return (
    <li className="border-b border-line last:border-b-0">
      <Link
        to={`/alerts/${alert.id}`}
        className={clsx(
          'group -mx-2 grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-1 rounded-control px-2 py-2.5 transition-[background-color,box-shadow] duration-150 ease-out [grid-template-areas:"level_time"_"title_title"_"meta_meta"] hover:bg-hover active:bg-pressed',
          '@3xl:grid-cols-[7rem_minmax(0,1fr)_16rem_8.5rem] @3xl:[grid-template-areas:"level_title_meta_time"]',
          fresh && 'bg-arrive shadow-[inset_3px_0_0_var(--c-info)]',
        )}
        data-fresh={fresh || undefined}
      >
        <span className="inline-flex items-center gap-2 font-bold [grid-area:level]">
          <LevelPips level={alert.level} />
          <span className={alert.level === 'critical' ? 'text-sev-critical' : 'text-fg'}>
            {t(`levels.${alert.level}`)}
          </span>
        </span>
        <span className="flex min-w-0 flex-col [grid-area:title]">
          <span className="font-bold text-fg group-hover:underline group-hover:decoration-line-strong group-hover:underline-offset-3">
            {titles.ofAlert(alert)}
          </span>
          {inShort ? <span className="text-small text-muted">{inShort}</span> : null}
        </span>
        <span className="flex min-w-0 items-center gap-3 [grid-area:meta]">
          {technique ? <TechniqueChip id={technique} /> : null}
          {alert.host ? (
            <span className="min-w-0 truncate font-mono text-small text-fg">{alert.host}</span>
          ) : null}
        </span>
        <time
          dateTime={at}
          title={format.dateTime(at)}
          className="text-right text-small whitespace-nowrap text-muted [grid-area:time] @3xl:text-body @3xl:text-balance @3xl:whitespace-normal"
        >
          {found ? t('alerts.found', { time: format.relative(found) }) : format.relative(at)}
        </time>
      </Link>
    </li>
  );
}
