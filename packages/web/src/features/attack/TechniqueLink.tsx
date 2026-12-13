import { useTranslation } from 'react-i18next';
import { TechniqueChip } from '../../components/ui/Badges';
import { ExternalLink } from '../../components/ui/ExternalLink';
import { useAttackIndex } from '../../lib/attack';
import { techniqueUrl } from '../../lib/links';
import { SkeletonText } from '../../components/ui/Skeleton';

/**
 * Technique by its official English name, with the id after it in monospace, linked to
 * attack.mitre.org. Used inside `TechniqueList`, which waits for the ATT&CK data so ids
 * never flash before the names arrive.
 */
export function TechniqueLink({ id }: { id: string }) {
  const index = useAttackIndex();
  const info = index.data?.technique(id);
  return (
    <ExternalLink href={info?.url ?? techniqueUrl(id)}>
      {info ? <span>{info.name} </span> : null}
      <span className="font-mono text-small">{id}</span>
    </ExternalLink>
  );
}

/**
 * The rule page's form (direction D): the name links to attack.mitre.org and the id
 * follows in a chip.
 */
function TechniqueNameChip({ id }: { id: string }) {
  const index = useAttackIndex();
  const info = index.data?.technique(id);
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
      <ExternalLink href={info?.url ?? techniqueUrl(id)}>{info?.name ?? id}</ExternalLink>
      {info ? <TechniqueChip id={id} /> : null}
    </span>
  );
}

/** Tactic shortnames as their official names. */
export function TacticNames({ tactics }: { tactics: readonly string[] }) {
  const index = useAttackIndex();
  return <>{tactics.map((tactic) => index.data?.tactic(tactic)?.name ?? tactic).join(', ')}</>;
}

/** Techniques and the tactics they serve, once the names are loaded. */
export function TechniqueList({
  techniques,
  tactics,
  chips = false,
}: {
  techniques: readonly string[];
  tactics: readonly string[];
  /** Show each id in a chip after the linked name, with the tactics in small text. */
  chips?: boolean;
}) {
  const { t } = useTranslation();
  const index = useAttackIndex();
  if (techniques.length === 0) return <p className="text-muted">{t('alertDetail.noTechniques')}</p>;
  if (index.isPending) {
    // One placeholder line per technique, so the list keeps its height when names arrive.
    return (
      <div aria-busy="true" className="flex flex-col gap-1">
        <span className="sr-only">{t('common.loading')}</span>
        {techniques.map((technique) => (
          <SkeletonText key={technique} className="w-2/3" />
        ))}
      </div>
    );
  }
  return (
    <div className="flex flex-col gap-1.5">
      <ul className="flex flex-col gap-1">
        {techniques.map((technique) => (
          <li key={technique}>
            {chips ? <TechniqueNameChip id={technique} /> : <TechniqueLink id={technique} />}
          </li>
        ))}
      </ul>
      {tactics.length > 0 ? (
        <p className={chips ? 'text-small text-muted' : 'text-muted'}>
          {t('alertDetail.tactics')}: <TacticNames tactics={tactics} />
        </p>
      ) : null}
    </div>
  );
}
