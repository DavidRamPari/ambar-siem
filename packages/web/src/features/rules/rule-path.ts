import type { RuleMeta } from '@centinela/shared';
import type { TFunction } from 'i18next';

/**
 * A rule's path for the list, without what every row repeats: the `rules/` folder, `sigma/`
 * (the origin has its own column) and the extension. What is left begins with the log the
 * rule reads and ends with its own name, which the full path pushed out of the column. The
 * rule's page shows the path as it is in the repository.
 */
const PREFIXES = ['rules/sigma/', 'rules/'] as const;

export function shortRulePath(path: string): string {
  const prefix = PREFIXES.find((candidate) => path.startsWith(candidate)) ?? '';
  const rest = path.slice(prefix.length);
  return rest.endsWith('.yml') ? rest.slice(0, -'.yml'.length) : rest;
}

/** The same for any rule: one that was written here has no path, only the logs that it reads. */
export function rulePlace({ origin, path, logsource }: RuleMeta): string {
  if (origin !== 'own') return shortRulePath(path);
  if (logsource === null) return 'correlation';
  const { product, category, service } = logsource;
  return [product, category, service].filter(Boolean).join('/');
}

/** Whose rule it is, after something else: the others are names, and keep their capital letter. */
export function originAfter(t: TFunction, origin: RuleMeta['origin']): string {
  const name = t(`origins.${origin}`);
  return origin === 'own' ? name.toLowerCase() : name;
}
