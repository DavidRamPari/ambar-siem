/**
 * What a host sent that nobody could read (S59, ARCHITECTURE §8.24): of each log and each reason,
 * how many lines and some of them as they came. Whoever sends writes what they want in a line, so
 * it is text in a <pre>, never HTML.
 */
import {
  SOURCE_TYPES,
  UNREAD_KEPT_AT_EACH_END,
  type SourceType,
  type UnreadLines as Unread,
  type UnreadSample,
} from '@centinela/shared';
import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { LoadingRegion, SkeletonLines } from '../../components/ui/Skeleton';
import { ErrorState } from '../../components/ui/States';
import { useFormat } from '../../lib/format';
import { useRefusal } from '../../lib/refusal';
import { useUnreadLines } from './hooks';

const KNOWN: ReadonlySet<string> = new Set(SOURCE_TYPES);
const isKnown = (source: string): source is SourceType => KNOWN.has(source);

export function UnreadLines({ host }: { host: string }) {
  const { t } = useTranslation();
  const titleId = useId();
  const unread = useUnreadLines(host);
  return (
    <section
      aria-labelledby={titleId}
      className="mb-5 flex flex-col gap-4 border-b border-line pb-5"
    >
      <div className="flex flex-col gap-1.5">
        <h3 id={titleId} className="font-bold text-fg">
          {t('hosts.unread.title')}
        </h3>
        <p className="text-small text-muted">{t('hosts.unread.text')}</p>
      </div>
      {unread.data === undefined ? (
        unread.isError ? (
          <ErrorState error={unread.error} onRetry={() => unread.refetch()} />
        ) : (
          <LoadingRegion label={t('hosts.unread.loading')}>
            <SkeletonLines lines={3} />
          </LoadingRegion>
        )
      ) : unread.data.items.length === 0 ? (
        <p className="text-fg">{t('hosts.unread.gone')}</p>
      ) : (
        unread.data.items.map((item) => (
          <Reason key={`${item.source} ${item.reason} ${item.firstAt}`} item={item} />
        ))
      )}
    </section>
  );
}

function Reason({ item }: { item: Unread['items'][number] }) {
  const { t } = useTranslation();
  const format = useFormat();
  const refusal = useRefusal();
  const first = item.samples.slice(0, UNREAD_KEPT_AT_EACH_END);
  const last = item.samples.slice(UNREAD_KEPT_AT_EACH_END);
  const between = item.lines - item.samples.length;
  const words = refusal(item.reason);
  return (
    <div className="flex flex-col gap-2">
      <p className="flex flex-col gap-0.5">
        <span className="font-bold text-fg">{words}</span>
        <span className="text-small text-muted">
          {t('hosts.unread.lines', {
            count: item.lines,
            value: format.number(item.lines),
            source: isKnown(item.source) ? t(`sources.${item.source}`) : item.source,
            when: format.relative(item.lastAt),
          })}
        </span>
      </p>
      <ol
        aria-label={words}
        className="flex flex-col divide-y divide-line rounded-control border border-line bg-code"
      >
        {first.map((sample, i) => (
          <Sample key={i} sample={sample} />
        ))}
        {between > 0 ? (
          <li className="px-3 py-1.5 text-caption text-muted">
            {t('hosts.unread.between', { count: between, value: format.number(between) })}
          </li>
        ) : null}
        {last.map((sample, i) => (
          <Sample key={i} sample={sample} />
        ))}
      </ol>
    </div>
  );
}

function Sample({ sample }: { sample: UnreadSample }) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <li className="flex flex-col gap-0.5 px-3 py-2">
      <time dateTime={sample.at} className="text-caption text-muted">
        {format.eventTime(sample.at)}
      </time>
      {sample.text.trim() === '' ? (
        <span className="text-caption text-muted">{t('hosts.unread.blank')}</span>
      ) : (
        <pre
          tabIndex={0}
          className="relative max-h-40 overflow-auto font-mono text-caption whitespace-pre-wrap [overflow-wrap:anywhere] text-fg"
        >
          {sample.text}
        </pre>
      )}
      {sample.cut ? <span className="text-caption text-muted">{t('hosts.unread.cut')}</span> : null}
    </li>
  );
}
