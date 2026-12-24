/**
 * What is said of a host, a user or an address wherever one is shown (S28): its points of risk,
 * how much it matters, whether it is new and where an address is. Names come from the logs and
 * notes from analysts: all of it renders as text.
 */
import type { AddressFacts, CountrySource, Entity, Importance, Level } from '@centinela/shared';
import { clsx } from 'clsx';
import { useTranslation } from 'react-i18next';
import { LevelPips } from '../../components/ui/Badges';
import { ExternalLink } from '../../components/ui/ExternalLink';
import { useFormat } from '../../lib/format';
import { useCountryName } from './country-name';

/** Its points, with the level that they reach. Nothing is 0 points and no level. */
export function RiskPoints({
  points,
  risk,
  size = 'md',
}: {
  points: number;
  risk: Level | null;
  size?: 'md' | 'lg';
}) {
  const { t } = useTranslation();
  const format = useFormat();
  if (risk === null) return <span className="text-muted">{t('entities.noRisk')}</span>;
  return (
    <span
      data-risk={risk}
      className={clsx(
        'inline-flex items-baseline gap-2 font-bold whitespace-nowrap',
        size === 'lg' && 'text-lead',
        risk === 'critical' ? 'text-sev-critical' : 'text-fg',
      )}
    >
      <LevelPips level={risk} size={size} />
      <span>
        {t('entities.points', { count: points, value: format.number(points) })}
        <span className="sr-only">, {t('entities.riskOf', { level: t(`levels.${risk}`) })}</span>
      </span>
    </span>
  );
}

const TAG =
  'inline-flex items-center rounded-badge border px-1.5 text-caption leading-5 font-semibold whitespace-nowrap';

/** Said only when somebody chose another than the usual one. */
export function ImportanceTag({ importance }: { importance: Importance }) {
  const { t } = useTranslation();
  if (importance === 'normal') return null;
  return (
    <span
      data-importance={importance}
      className={clsx(
        TAG,
        importance === 'low' ? 'border-line text-muted' : 'border-line-strong text-fg',
      )}
    >
      {t(`entities.importanceTag.${importance}`)}
    </span>
  );
}

export function NewTag() {
  const { t } = useTranslation();
  return <span className={clsx(TAG, 'border-accent-edge text-fg')}>{t('entities.new')}</span>;
}

/** The country of a public address, or the network that another one belongs to. */
export function AddressPlace({ address }: { address: AddressFacts }) {
  const { t } = useTranslation();
  const nameOf = useCountryName();
  if (address.country !== null) return <>{nameOf(address.country)}</>;
  return <>{t(`entities.networks.${address.network}`)}</>;
}

/** What is worth knowing of one beside its name, in a line; null when there is nothing. */
export function EntityTags({ entity }: { entity: Entity }) {
  return (
    <>
      <ImportanceTag importance={entity.importance} />
      {entity.isNew ? <NewTag /> : null}
    </>
  );
}

/** Whose data the countries are: the license of the free databases asks for it. */
export function CountryCredit({
  source,
  className,
}: {
  source: CountrySource | null;
  className?: string;
}) {
  const { t } = useTranslation();
  if (source === null) return null;
  return (
    <p className={clsx('text-small text-muted', className)}>
      {t('entities.countriesBy')} <ExternalLink href={source.url}>{source.name}</ExternalLink>
    </p>
  );
}
