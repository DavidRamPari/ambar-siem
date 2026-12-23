/** Compiled rules shared by the rule set builder and the engine. */
import type { LogSource, RuleMeta } from '@centinela/shared';
import type { AlertRuleInfo } from '../pipeline/types.js';
import type { CompiledDetection } from './sigma/compile.js';

export interface CompiledSigmaRule {
  readonly kind: 'sigma';
  readonly meta: RuleMeta;
  readonly info: AlertRuleInfo;
  readonly logsource: LogSource;
  readonly detection: CompiledDetection;
  /** Supported correlations that reference this rule, in dependency order. */
  readonly consumers: CompiledCorrelation[];
}

export const CORRELATION_TYPES = [
  'event_count',
  'value_count',
  'value_sum',
  'value_avg',
  'value_median',
  'value_percentile',
  'temporal',
  'temporal_ordered',
] as const;
export type CorrelationType = (typeof CORRELATION_TYPES)[number];

export const LIMITS = ['gt', 'gte', 'lt', 'lte', 'eq', 'neq'] as const;
/** What the number of a correlation is compared with; all of them have to hold. */
export type Limits = Readonly<Partial<Record<(typeof LIMITS)[number], number>>>;

/**
 * What decides a correlation (ARCHITECTURE §6): the match that reaches the number, a whole
 * timespan without any, or the end of a window that began with the first one.
 */
export type DecidedBy = 'match' | 'silence' | 'window';

export interface CorrelationSettings {
  type: CorrelationType;
  /** References as written in the rule (`name` or `id`). */
  ruleRefs: string[];
  groupBy: string[];
  timespanMs: number;
  /** Empty for the temporal types that wait for every rule. */
  limits: Limits;
  /** `condition.field`: what is counted (several at once make one value) or added up. */
  valueFields: string[];
  /** `condition.percentile` of `value_percentile`. */
  percentile: number | null;
  /** For each alias, the field that it is in the events of each rule, as written. */
  aliases: ReadonlyMap<string, ReadonlyMap<string, string>>;
  decidedBy: DecidedBy;
  generate: boolean;
}

/** Where the matches of a rule have what a correlation asks for, in the order it does. */
export interface MatchFields {
  readonly groupBy: readonly string[];
  readonly values: readonly string[];
}

export interface CompiledCorrelation extends Omit<CorrelationSettings, 'ruleRefs' | 'aliases'> {
  readonly kind: 'correlation';
  readonly meta: RuleMeta;
  readonly info: AlertRuleInfo;
  /** Resolved rule ids, in the listed order (a rule may appear twice). */
  readonly refs: readonly string[];
  /** By rule id; the fields of the correlation itself for a rule without aliases. */
  readonly fieldsOf: ReadonlyMap<string, MatchFields>;
  /** Supported correlations that reference this one, in dependency order. */
  readonly consumers: CompiledCorrelation[];
  /** Position in dependency order: inner correlations come first. */
  readonly order: number;
}

export type CompiledRule = CompiledSigmaRule | CompiledCorrelation;
