/**
 * One rule over events that are stored (S21, ARCHITECTURE §5.7). It runs on an engine of its
 * own, the same as the live one, that knows only the rules this one needs: itself and, for a
 * correlation, those it refers to. So it finds over history what it would have found live,
 * whether the rule is on or off, and nothing it does touches the live windows.
 */
import type { AttackIndex, LogSource } from '@centinela/shared';
import { waitOf } from './correlation/closing.js';
import { createEngine, type DetectionEngine } from './engine.js';
import { buildRuleSet, parseRuleYaml, type RuleRecord, type RuleSet } from './rules/ruleset.js';
import { saidByDetection } from './sigma/compile.js';
import type { Said } from './sigma/modifiers.js';

/** What the events of one of the rules are like. */
export interface Wanted {
  readonly logsource: LogSource;
  /** What each of them says; null when the rule gives nothing to look for. */
  readonly said: Said | null;
}

export interface HuntPlan {
  /** An engine that has seen nothing yet. */
  readonly engine: DetectionEngine;
  /** An event that is none of these cannot matter to the rule. */
  readonly wanted: readonly Wanted[];
  /** How long before the period a correlation has to start counting. */
  readonly warmUpMs: number;
}

/** Neither the tactics of a rule nor the link to it change what it matches. */
const NO_ATTACK: AttackIndex = {
  tactics: [],
  techniques: [],
  tactic: () => undefined,
  technique: () => undefined,
  tacticsFor: () => [],
};

/** The rule and the ones it refers to, directly or not, each once. */
function withReferences(ruleSet: RuleSet, record: RuleRecord): RuleRecord[] {
  const found = new Set<RuleRecord>();
  const visit = (rule: RuleRecord | undefined) => {
    if (rule === undefined || found.has(rule)) return;
    found.add(rule);
    if (rule.compiled?.kind === 'correlation') {
      for (const ref of rule.compiled.refs) visit(ruleSet.rule(ref));
    }
  };
  visit(record);
  return [...found];
}

/** How far back what decides a correlation reaches, with those of the ones it chains on. */
function reachMs(ruleSet: RuleSet, record: RuleRecord | undefined): number {
  if (record?.compiled?.kind !== 'correlation') return 0;
  const { refs, timespanMs, decidedBy } = record.compiled;
  const own = {
    match: timespanMs,
    silence: timespanMs + waitOf(record.compiled),
    // The window, and the timespan after it when nothing comes.
    window: 2 * timespanMs + waitOf(record.compiled),
  }[decidedBy];
  return own + Math.max(0, ...refs.map((ref) => reachMs(ruleSet, ruleSet.rule(ref))));
}

function detectionOf(record: RuleRecord): Record<string, unknown> {
  const parsed = parseRuleYaml(record.source);
  if ('error' in parsed) throw new Error(`${record.meta.path}: ${parsed.error}`);
  return (parsed.doc as { detection: Record<string, unknown> }).detection;
}

/** Undefined when there is no such rule or the engine cannot run it. */
export function planHunt(ruleSet: RuleSet, id: string): HuntPlan | undefined {
  const record = ruleSet.rule(id);
  if (!record?.compiled) return undefined;
  const records = withReferences(ruleSet, record);
  const own = buildRuleSet(
    records.map(({ meta, source }) => ({
      relPath: meta.path.replace(/^rules\//, ''),
      text: source,
    })),
    { sigmaCommit: null, attack: NO_ATTACK },
  );
  return {
    engine: createEngine(own),
    wanted: own.sigma.map((rule) => ({
      logsource: rule.logsource,
      said: saidByDetection(detectionOf(own.rule(rule.meta.id) ?? record)),
    })),
    warmUpMs: reachMs(ruleSet, record),
  };
}
