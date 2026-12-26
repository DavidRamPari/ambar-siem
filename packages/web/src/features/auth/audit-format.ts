import { ENTITY_KINDS, type AuditAction, type AuditEntry } from '@centinela/shared';
import { entityPath } from '../entities/links';

type Underscored<S extends string> = S extends `${infer Head}.${infer Tail}`
  ? `${Head}_${Tail}`
  : S;

/** Translation key of an action (`alert.triage` → `alert_triage`; i18next nests on dots). */
export function actionKey<A extends AuditAction>(action: A): Underscored<A> {
  return action.replace('.', '_') as Underscored<A>;
}

/** The name of the key that a program did it with (S41), which is said beside the actor. */
export function keyOf({ actor, details: { key } }: AuditEntry): string | undefined {
  return actor !== null && typeof key === 'string' ? key : undefined;
}

/** `key=value` pairs; JSON for anything that is not a string. Rendered as text. */
export function formatDetails(entry: AuditEntry): string {
  const said = keyOf(entry) === undefined ? undefined : 'key';
  return Object.entries(entry.details)
    .filter(([key]) => key !== said)
    .map(([key, value]) => `${key}=${typeof value === 'string' ? value : JSON.stringify(value)}`)
    .join(' ');
}

/** One that is deleted has no page to go to. */
const OF_A_RULE: ReadonlySet<string> = new Set<AuditAction>([
  'rule.create',
  'rule.edit',
  'rule.update',
  'hunt.start',
  'hunt.stop',
]);

/** Alerts and rules link to their pages; other targets are plain ids. */
export function targetLink(entry: AuditEntry): string | undefined {
  if (!entry.target) return undefined;
  if (entry.action === 'alert.triage') return `/alerts/${encodeURIComponent(entry.target)}`;
  if (OF_A_RULE.has(entry.action)) {
    return `/rules/${encodeURIComponent(entry.target)}`;
  }
  if (entry.action.startsWith('exception.')) return '/exceptions';
  if (entry.action.startsWith('indicators.')) return '/threats';
  if (entry.action.startsWith('destination.')) return '/notifications';
  if (entry.action === 'entity.update') {
    const kind = ENTITY_KINDS.find((item) => item === entry.details['kind']);
    return kind && entityPath(kind, entry.target);
  }
  return undefined;
}
