/**
 * Parse and validate the `correlation` block of a rule (ARCHITECTURE §6): the Sigma
 * correlation specification 2.1.0. What it does not support makes the rule unsupported with
 * a machine-readable reason, and so does a condition that no number can meet: a rule that
 * never says anything has to say so when it is loaded.
 */
import { UnsupportedRuleError } from '../errors.js';
import { correlationBlockSchema, describeIssue, type CorrelationBlock } from '../rules/schema.js';
import {
  CORRELATION_TYPES,
  LIMITS,
  type CorrelationSettings,
  type CorrelationType,
  type DecidedBy,
  type Limits,
} from '../types.js';

const TIMESPAN = /^(\d{1,9})([smhd])$/;
const UNIT_MS: Readonly<Record<string, number>> = {
  s: 1000,
  m: 60_000,
  h: 3_600_000,
  d: 86_400_000,
};

/**
 * How many matches a group keeps one by one, of the ones that are. It is also how many
 * different values it can tell apart, so a rule cannot ask for more of those.
 */
export const MAX_KEPT = 1000;

const NUMERIC: ReadonlySet<CorrelationType> = new Set([
  'value_sum',
  'value_avg',
  'value_median',
  'value_percentile',
]);
const TEMPORAL: ReadonlySet<CorrelationType> = new Set(['temporal', 'temporal_ordered']);
/** Their number only grows with each match, so the match that reaches it decides. */
const GROWING: ReadonlySet<CorrelationType> = new Set([
  'event_count',
  'value_count',
  'value_sum',
  'temporal',
  'temporal_ordered',
]);

/** `5m` → 300000. Integer plus `s`, `m`, `h` or `d`; zero is not a window. */
export function parseTimespan(text: string): number {
  const match = TIMESPAN.exec(text.trim());
  const amount = Number(match?.[1]);
  const unit = UNIT_MS[match?.[2] ?? ''];
  if (!match || unit === undefined || amount <= 0) {
    throw new UnsupportedRuleError('correlation:timespan', text);
  }
  return amount * unit;
}

function isCorrelationType(type: string): type is CorrelationType {
  return (CORRELATION_TYPES as readonly string[]).includes(type);
}

const wrong = (detail: string) => new UnsupportedRuleError('correlation:condition', detail);

/** Whether a number is within the limits. */
export function meets(limits: Limits, n: number): boolean {
  const { gt, gte, lt, lte, eq, neq } = limits;
  return (
    (gt === undefined || n > gt) &&
    (gte === undefined || n >= gte) &&
    (lt === undefined || n < lt) &&
    (lte === undefined || n <= lte) &&
    (eq === undefined || n === eq) &&
    (neq === undefined || n !== neq)
  );
}

/** Whether the match that decides reaches a sum, or a count of more than are kept one by one. */
export function addsUp({
  type,
  limits: { gt = -1, gte = 0 },
  decidedBy,
}: Pick<CorrelationSettings, 'type' | 'limits' | 'decidedBy'>): boolean {
  if (decidedBy !== 'match') return false;
  return type === 'value_sum' || (type === 'event_count' && Math.max(gt + 1, gte) > MAX_KEPT);
}

type Condition = NonNullable<CorrelationBlock['condition']>;

function limitsOf(condition: Condition, type: CorrelationType): Limits {
  const limits: Partial<Record<(typeof LIMITS)[number], number>> = {};
  for (const key of LIMITS) {
    const value = condition[key];
    if (value === undefined) continue;
    const number = typeof value === 'number' ? value : Number(value === '' ? NaN : value);
    const valid = NUMERIC.has(type)
      ? Number.isFinite(number)
      : Number.isInteger(number) && number >= 0;
    if (!valid) throw wrong(`${key}: ${String(value)}`);
    limits[key] = number;
  }
  return limits;
}

/**
 * Numbers that tell what a condition takes: those of its limits, their neighbours and the ones
 * between each two. Any other number is compared like one of these.
 */
function samples(limits: Limits, whole: boolean): number[] {
  const at = [...new Set(Object.values(limits))].sort((a, b) => a - b);
  const all = at.flatMap((n, i) => [n - 1, n, n + 1, (n + (at[i + 1] ?? n)) / 2]);
  return whole ? [0, ...all.filter((n) => Number.isInteger(n) && n >= 0)] : all;
}

function decidedBy(type: CorrelationType, limits: Limits): DecidedBy {
  const { gt: _gt, gte: _gte, ...upper } = limits;
  if (Object.keys(upper).length === 0) return GROWING.has(type) ? 'match' : 'window';
  if (NUMERIC.has(type)) return 'window';
  const onlyZero = !samples(limits, true).some((n) => n > 0 && meets(limits, n));
  return onlyZero ? 'silence' : 'window';
}

function fieldsOf(condition: Condition, type: CorrelationType): string[] {
  const { field } = condition;
  if (!type.startsWith('value_')) {
    if (field !== undefined) throw wrong('field');
    return [];
  }
  const fields = (Array.isArray(field) ? field : [field ?? '']).map((name) => String(name).trim());
  if (fields.length === 0 || fields.includes('')) throw wrong(`${type} needs field`);
  if (fields.length > 1 && type !== 'value_count') throw wrong(`${type} takes one field`);
  return fields;
}

function percentileOf(condition: Condition, type: CorrelationType): number | null {
  const { percentile } = condition;
  if (type !== 'value_percentile') {
    if (percentile !== undefined) throw wrong('percentile');
    return null;
  }
  const number = Number(percentile === undefined || percentile === '' ? NaN : percentile);
  if (!(number >= 0 && number <= 100)) throw wrong('value_percentile needs percentile, 0 to 100');
  return number;
}

const CONDITION_KEYS: ReadonlySet<string> = new Set([...LIMITS, 'field', 'percentile']);

function parseCondition(
  data: CorrelationBlock,
  type: CorrelationType,
): Pick<CorrelationSettings, 'limits' | 'valueFields' | 'percentile' | 'decidedBy'> {
  const condition = data.condition ?? {};
  for (const key of Object.keys(condition)) if (!CONDITION_KEYS.has(key)) throw wrong(key);
  const limits = limitsOf(condition, type);
  const values = Object.values(limits);
  const found = {
    limits,
    valueFields: fieldsOf(condition, type),
    percentile: percentileOf(condition, type),
    decidedBy: decidedBy(type, limits),
  };
  if (values.length === 0) {
    if (TEMPORAL.has(type) && data.condition === undefined) return found;
    throw wrong(`missing ${LIMITS.join(', ')}`);
  }
  if (type === 'value_count' && Math.max(...values, (limits.gt ?? 0) + 1) > MAX_KEPT) {
    throw wrong(`more than ${MAX_KEPT} different values`);
  }
  if (type === 'temporal_ordered' && found.decidedBy !== 'match') {
    throw wrong('temporal_ordered takes gt and gte');
  }
  const rules = typeof data.rules === 'string' ? [data.rules] : data.rules;
  // In a sequence a rule can be two of the steps.
  const steps = type === 'temporal' ? new Set(rules).size : rules.length;
  const possible = samples(limits, !NUMERIC.has(type)).some(
    (n) => meets(limits, n) && !(TEMPORAL.has(type) && n > steps),
  );
  if (!possible) throw wrong('no number meets it');
  return found;
}

function aliasesOf({ aliases }: CorrelationBlock): CorrelationSettings['aliases'] {
  return new Map(
    Object.entries(aliases ?? {}).map(([alias, fields]) => [
      alias,
      new Map(Object.entries(fields)),
    ]),
  );
}

/**
 * `generate` can be in the block, where pySigma and most rules have it, or beside it, where the
 * specification does. With one in each place, either of them is enough: what it says is that the
 * rules of the correlation go on alerting, and the mistake that hides alerts is the worse one.
 */
export function parseCorrelationSettings(block: unknown, beside?: unknown): CorrelationSettings {
  if (beside !== undefined && typeof beside !== 'boolean') {
    throw new UnsupportedRuleError('correlation:invalid', 'generate: true or false');
  }
  const parsed = correlationBlockSchema.safeParse(block);
  if (!parsed.success) {
    throw new UnsupportedRuleError('correlation:invalid', describeIssue(parsed.error));
  }
  const data = parsed.data;
  if (!isCorrelationType(data.type)) throw new UnsupportedRuleError('correlation:type', data.type);

  if (data.timespan !== undefined && data.timeframe !== undefined) {
    throw new UnsupportedRuleError('correlation:timespan', 'both timespan and timeframe');
  }
  const span = data.timespan ?? data.timeframe;
  if (span === undefined) throw new UnsupportedRuleError('correlation:timespan', 'missing');

  return {
    type: data.type,
    ruleRefs: typeof data.rules === 'string' ? [data.rules] : data.rules,
    groupBy: data['group-by'] ?? [],
    timespanMs: parseTimespan(span),
    ...parseCondition(data, data.type),
    aliases: aliasesOf(data),
    generate: data.generate === true || beside === true,
  };
}
