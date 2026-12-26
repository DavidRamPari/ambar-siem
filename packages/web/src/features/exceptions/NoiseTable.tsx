/**
 * The rules that raise the most alerts (S26): how many of those were nothing and what is the
 * same in most of them. It is where the exceptions that are missing are found.
 */
import type { Noise, NoiseRule } from '@centinela/shared';
import { Plus } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { SeverityBadge } from '../../components/ui/Badges';
import { Button } from '../../components/ui/Button';
import { useFormat } from '../../lib/format';
import { PRESET_MS, RANGE_PRESETS } from '../../lib/time-range';
import { useCan } from '../auth/hooks';
import { useTitles } from '../rules/titles';

const TITLE =
  'font-bold text-fg underline decoration-transparent underline-offset-3 hover:decoration-line-strong';
const LINK = 'text-link underline decoration-transparent underline-offset-3 hover:decoration-link';

export function NoiseTable({ noise, onAdd }: { noise: Noise; onAdd: (rule: NoiseRule) => void }) {
  const { t } = useTranslation();
  const titles = useTitles();
  const can = useCan('analyst');
  return (
    <div className="@container">
      <ul aria-label={t('exceptions.noise.title')} className="flex flex-col divide-y divide-line">
        {noise.rules.map((rule) => (
          <li
            key={rule.id}
            className="grid grid-cols-1 gap-x-6 gap-y-2.5 py-3 first:pt-0 last:pb-0 @3xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)_auto] @3xl:items-center"
          >
            <NoisyRule rule={rule} noise={noise} />
            <Often rule={rule} />
            {/* A rule that is not there any more has nothing to leave out. */}
            {rule.level === null || !can ? null : (
              <Button size="sm" icon={Plus} className="w-fit" onClick={() => onAdd(rule)}>
                {t('exceptions.add')}{' '}
                <span className="sr-only">
                  {t('exceptions.noise.forRule', { rule: titles.ofRule(rule) })}
                </span>
              </Button>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** The period of the report, as the list of alerts takes it. */
const periodOf = ({ days, from }: Noise): Record<string, string> => {
  const preset = RANGE_PRESETS.find((name) => PRESET_MS[name] === days * PRESET_MS['24h']);
  return preset === undefined ? { from } : { range: preset };
};

function NoisyRule({ rule, noise }: { rule: NoiseRule; noise: Noise }) {
  const { t } = useTranslation();
  const titles = useTitles();
  const format = useFormat();
  const share = Math.round((100 * rule.alerts) / Math.max(noise.alerts, 1));
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <span className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
        <Link to={`/rules/${rule.id}`} className={TITLE}>
          {titles.ofRule(rule)}
        </Link>
        {rule.level === null ? null : <SeverityBadge level={rule.level} />}
      </span>
      <span className="text-small text-muted">
        <Link
          to={`/alerts?${new URLSearchParams({ ruleId: rule.id, ...periodOf(noise) }).toString()}`}
          className={LINK}
        >
          {t('exceptions.noise.alerts', { count: rule.alerts, value: format.number(rule.alerts) })}
        </Link>
        {t('exceptions.noise.share', { share: format.number(share) })}
        {rule.closed === 0
          ? null
          : ` ${t('exceptions.noise.harmless', {
              count: rule.closed,
              closed: format.number(rule.closed),
              harmless: format.number(rule.harmless),
            })}`}
        {rule.exceptions === 0
          ? null
          : ` ${t('exceptions.noise.exceptions', {
              count: rule.exceptions,
              value: format.number(rule.leftOut),
            })}`}
      </span>
    </div>
  );
}

/** "Host db-01 in 36": what an exception would name. */
function Often({ rule: { often } }: { rule: NoiseRule }) {
  const { t } = useTranslation();
  const format = useFormat();
  if (often.length === 0) {
    return <p className="text-small text-muted">{t('exceptions.noise.varied')}</p>;
  }
  return (
    <ul
      aria-label={t('exceptions.noise.often')}
      className="flex min-w-0 flex-col gap-0.5 text-small"
    >
      {often.map(({ what, value, alerts }) => (
        <li key={what} className="min-w-0">
          <span className="text-muted">{t(`exceptions.known.${what}`)}</span>{' '}
          <span className="font-mono break-all text-fg">{value}</span>{' '}
          <span className="text-muted">
            {t('exceptions.noise.inSome', { value: format.number(alerts) })}
          </span>
        </li>
      ))}
    </ul>
  );
}
