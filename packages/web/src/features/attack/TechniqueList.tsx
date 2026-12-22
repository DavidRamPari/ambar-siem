/**
 * The techniques of an alert or a rule and the tactics they serve, the same way on both
 * pages: the id in a chip, then the official English name linked to attack.mitre.org.
 */
import { useTranslation } from 'react-i18next';
import { TechniqueChip } from '../../components/ui/Badges';
import { ExternalLink } from '../../components/ui/ExternalLink';
import { SkeletonText } from '../../components/ui/Skeleton';
import { useAttackIndex } from '../../lib/attack';
import { techniqueUrl } from '../../lib/links';

export function TechniqueList({
  techniques,
  tactics,
}: {
  techniques: readonly string[];
  /** Tactic shortnames, as the alert or the rule gives them. */
  tactics: readonly string[];
}) {
  const { t } = useTranslation();
  const index = useAttackIndex();
  if (techniques.length === 0) {
    return <span className="text-faint">{t('alertDetail.noTechniques')}</span>;
  }
  if (index.isPending) {
    // One placeholder line per technique, so the list keeps its height when names arrive.
    return (
      <span aria-busy="true" className="flex flex-col gap-1">
        <span className="sr-only">{t('common.loading')}</span>
        {techniques.map((technique) => (
          <SkeletonText key={technique} className="w-2/3" />
        ))}
      </span>
    );
  }
  const tacticNames = tactics.map((tactic) => index.data?.tactic(tactic)?.name ?? tactic);
  return (
    <div className="flex flex-col gap-1">
      <ul className="flex flex-wrap gap-x-5 gap-y-1">
        {techniques.map((technique) => {
          const info = index.data?.technique(technique);
          return (
            <li key={technique} className="flex items-baseline gap-x-2">
              <TechniqueChip id={technique} />
              <ExternalLink href={info?.url ?? techniqueUrl(technique)}>
                {info?.name ?? technique}
              </ExternalLink>
            </li>
          );
        })}
      </ul>
      {tacticNames.length > 0 ? (
        <p className="text-small text-muted">
          {t('alertDetail.tactics')}: {tacticNames.join(', ')}
        </p>
      ) : null}
    </div>
  );
}
