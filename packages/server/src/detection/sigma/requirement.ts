/**
 * What has to be in an event for a predicate to be true: literals of the rule set's
 * `LiteralIndex`, of which at least one must match. The engine skips a rule whose requirement
 * is not met (`prefilter.ts`), so the less often it is met, the less there is to evaluate.
 */
import type { LiteralIndex } from './literal-index.js';

/** Literal ids of which at least one must match; null when no such set is known. */
export type Requirement = ReadonlySet<number> | null;

/** AND: any child's requirement is necessary; keep the one that is least likely to be met. */
export function requireAll(
  children: readonly Requirement[],
  literals: LiteralIndex | undefined,
): Requirement {
  let best: Requirement = null;
  let least = Infinity;
  for (const child of children) {
    if (child === null || literals === undefined) continue;
    const likelihood = literals.likelihood(child);
    if (likelihood < least) {
      best = child;
      least = likelihood;
    }
  }
  return best;
}

/** OR: one of the children must hold, so the union of their requirements (if all known). */
export function requireAny(children: readonly Requirement[]): Requirement {
  if (children.length === 0 || children.some((child) => child === null)) return null;
  if (children.length === 1) return children[0] ?? null;
  const union = new Set<number>();
  for (const child of children) for (const id of child ?? []) union.add(id);
  return union;
}
