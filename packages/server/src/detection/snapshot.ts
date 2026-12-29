/**
 * The detector's state as plain data (ARCHITECTURE §6.3): the correlation windows of every
 * rule plus the engine's watermark, so a restart can continue where the last run stopped.
 * A snapshot comes back from the database, so it is validated like any other input before
 * the engine trusts it.
 */
import { createHash } from 'node:crypto';
import { z } from 'zod';
import { addsUp } from './correlation/settings.js';
import type { CompiledCorrelation } from './types.js';

/**
 * Times in a saved state end up in alerts: a firing is dated by its events' `ts`, or by
 * its own time when it has none. A number no `Date` can hold, or text that is not a date,
 * would fail there, when the window fires, so it is refused here.
 */
const MAX_DATE_MS = 8_640_000_000_000_000;
export const timeSchema = z.number().min(-MAX_DATE_MS).max(MAX_DATE_MS);
const timestampSchema = z.string().refine((ts) => !Number.isNaN(Date.parse(ts)), 'not a date');

export const eventRefSchema = z.object({
  id: z.string(),
  ts: timestampSchema,
  time: timeSchema,
  host: z.string(),
  ip: z.string().optional(),
  outside: z.array(z.string()).optional(),
  user: z.string().optional(),
});

const entrySchema = z.object({
  ruleId: z.string(),
  time: timeSchema,
  value: z.string().optional(),
  /** Only when it is more than one (S75). */
  times: z.number().int().min(1).optional(),
  events: z.array(eventRefSchema),
});

const groupSchema = z.object({
  values: z.array(z.string()),
  /** Time of the newest match. */
  newest: timeSchema,
  /** The detector's clock when the group last took a match (what eviction counts from). */
  seen: timeSchema,
  entries: z.array(entrySchema),
});
export type GroupSnapshot = z.infer<typeof groupSchema>;
/** The groups of a correlation that each match decides; the others have shapes of their own. */
export const groupsSchema = z.array(groupSchema);

const correlationSnapshotSchema = z.object({
  /** Rule id. */
  id: z.string(),
  /** `correlationFingerprint` of the rule when the snapshot was taken. */
  fingerprint: z.string(),
  /**
   * In creation order (the order in which a full correlation drops groups). What each one is
   * depends on what decides the correlation, so its windows read them (`correlation/`).
   */
  groups: z.array(z.unknown()),
  /** The same of the windows of what is behind (S80), when there is any. */
  past: z.array(z.unknown()).optional(),
});
export type CorrelationSnapshot = z.infer<typeof correlationSnapshotSchema>;

export const engineSnapshotSchema = z.object({
  watermark: timeSchema.nullable(),
  /** Event time of the last sweep of expired groups; null before the first one. */
  lastSweep: timeSchema.nullable(),
  correlations: z.array(correlationSnapshotSchema),
});
export type EngineSnapshot = z.infer<typeof engineSnapshotSchema>;

/**
 * Identifies what a correlation's saved windows mean. If any of these change between two
 * runs (another timespan, another group-by, other rules), the saved state belongs to a
 * different rule and is dropped instead of restored (but see `isStateOf`).
 */
export function correlationFingerprint(rule: CompiledCorrelation): string {
  const { gt = null, gte = null, ...others } = rule.limits;
  const [valueField = null, ...moreFields] = rule.valueFields;
  const aliases = [...rule.fieldsOf].filter(
    ([, { groupBy, values }]) =>
      groupBy.join('\n') !== rule.groupBy.join('\n') ||
      values.join('\n') !== rule.valueFields.join('\n'),
  );
  // What S24 added is there only when a rule uses it, so the windows that an earlier version
  // saved are still those of the same rule.
  const adds = addsUp(rule);
  const added = [others, moreFields, rule.percentile, aliases, adds];
  const used =
    Object.keys(others).length + moreFields.length + aliases.length > 0 ||
    rule.percentile !== null ||
    adds;
  const shape = [
    rule.type,
    rule.refs,
    rule.groupBy,
    rule.timespanMs,
    gt,
    gte,
    valueField,
    ...(used ? [added] : []),
  ];
  return createHash('sha256').update(JSON.stringify(shape)).digest('hex').slice(0, 32);
}

/**
 * Whether windows that were saved with a fingerprint are those of this rule. They are with its
 * own, and also with the one that it had before it took one rule more, when the match that reaches
 * its number decides: what was counted still counts, and at worst something is missing.
 */
export function isStateOf(rule: CompiledCorrelation, fingerprint: string): boolean {
  if (correlationFingerprint(rule) === fingerprint) return true;
  if (rule.decidedBy !== 'match') return false;
  return rule.refs.some((_, added) => {
    const refs = rule.refs.filter((_ref, i) => i !== added);
    const fieldsOf = new Map([...rule.fieldsOf].filter(([id]) => refs.includes(id)));
    return refs.length > 0 && correlationFingerprint({ ...rule, refs, fieldsOf }) === fingerprint;
  });
}
