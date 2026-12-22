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
