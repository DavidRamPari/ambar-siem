/** What is said of a list of threat indicators wherever one is shown (S27). */
import { INDICATOR_KINDS, type IndicatorList } from '@centinela/shared';
import { useTranslation } from 'react-i18next';
import { StatusLine } from '../../components/ui/StatusLine';
import { useFormat } from '../../lib/format';

/** "12,345 addresses, 20 names". */
export function WhatItHas({ list: { counts } }: { list: Pick<IndicatorList, 'counts'> }) {
  const { t } = useTranslation();
  const format = useFormat();
  const some = INDICATOR_KINDS.filter((kind) => counts[kind] > 0);
  if (some.length === 0) return <>{t('threats.nothing')}</>;
  return (
    <>
      {some
        .map((kind) =>
          t(`threats.count.${kind}`, { count: counts[kind], value: format.number(counts[kind]) }),
        )
        .join(', ')}
    </>
  );
}

/** Whether the time for which a list is good is over. */
export const isPast = ({ goodUntil }: Pick<IndicatorList, 'goodUntil'>, now = Date.now()) =>
  goodUntil !== null && Date.parse(goodUntil) <= now;

/** The one thing that whoever looks after the lists has to know of this one. */
export function ListState({ list }: { list: IndicatorList }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { lookBack, counts } = list;
  const has = counts.address + counts.domain + counts.file;
  if (!list.enabled) return <span className="text-small text-muted">{t('threats.state.off')}</span>;
  if (has === 0) return <StatusLine tone="warn">{t('threats.state.empty')}</StatusLine>;
  if (isPast(list)) return <StatusLine tone="warn">{t('threats.state.past')}</StatusLine>;
  switch (lookBack?.state) {
    case 'too-many':
      return <StatusLine tone="warn">{t('threats.state.tooMany')}</StatusLine>;
    case 'failed':
      return <StatusLine tone="warn">{t('threats.state.failed')}</StatusLine>;
    case 'waiting':
      return <StatusLine tone="pending">{t('threats.state.waiting')}</StatusLine>;
    case 'running': {
      const { from, to, doneFrom } = lookBack;
      const whole = Date.parse(to) - Date.parse(from);
      const done = whole <= 0 ? 1 : (Date.parse(to) - Date.parse(doneFrom)) / whole;
      const percent = format.number(Math.floor(Math.min(1, Math.max(0, done)) * 100));
      return <StatusLine tone="pending">{t('threats.state.running', { percent })}</StatusLine>;
    }
    default:
      return <StatusLine tone="ok">{t('threats.state.on')}</StatusLine>;
  }
}
