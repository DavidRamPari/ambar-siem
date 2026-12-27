/**
 * The parts of a detection block, each to be evaluated on its own: what explains why a rule
 * matched an event (`why.ts`), or why a test event of the content pack did not
 * (`content/explain.ts`). They are compiled with the functions the engine uses
 * (`compileDetectionItem`), without the rule set's shared cache. The engine's own verdict
 * decides whether a rule matches; this only says how.
 */
import type { EventView } from '../event-view.js';
import { absentTest, nullApartIn, type NullApart } from './compile.js';
import { parseCondition, type ConditionNode } from './condition.js';
import { compileDetectionItem, splitDetectionKey } from './modifiers.js';

/** One `field|modifier: value(s)` of a selection, or its keywords. */
export interface RuleItem {
  /** As written in the rule, or `keywords`. */
  readonly key: string;
  /** Null for keywords, which are looked for in the whole line. */
  readonly field: string | null;
  readonly modifiers: readonly string[];
  readonly value: unknown;
  readonly test: (view: EventView) => boolean;
}

export interface RuleSelection {
  readonly name: string;
  /** One of them has to match, with every item it has. */
  readonly alternatives: ReadonlyArray<readonly RuleItem[]>;
}

export interface RuleParts {
  /** As written; several conditions are joined with `or`. */
  readonly condition: string;
  readonly tree: ConditionNode;
  readonly selections: readonly RuleSelection[];
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function itemOf(
  key: string,
  field: string | null,
  modifiers: readonly string[],
  value: unknown,
): RuleItem {
  const item = compileDetectionItem(field, modifiers, value);
  return { key, field, modifiers, value, test: (view) => item.test(view) };
}

const itemsOf = (map: Record<string, unknown>, apart: NullApart): RuleItem[] =>
  Object.entries(map).map(([key, value]) => {
    const { field, modifiers } = splitDetectionKey(key);
    const test = absentTest(key, value, apart);
    return test === undefined
      ? itemOf(key, field, modifiers, value)
      : { key, field, modifiers, value, test };
  });

const keywords = (values: unknown): RuleItem[] => [itemOf('keywords', null, [], values)];

function selectionOf(name: string, value: unknown, apart: NullApart): RuleSelection {
  if (isPlainObject(value)) return { name, alternatives: [itemsOf(value, apart)] };
  if (Array.isArray(value)) {
    const list = value as unknown[];
    const words = list.filter((entry) => !isPlainObject(entry));
    const maps = list.filter(isPlainObject).map((map) => itemsOf(map, apart));
    return { name, alternatives: words.length > 0 ? [keywords(words), ...maps] : maps };
  }
  return { name, alternatives: [keywords(value)] };
}

/** Throws `UnsupportedRuleError` where the engine would. */
export function ruleParts(detection: Record<string, unknown>): RuleParts {
  const raw = detection['condition'];
  const conditions = (Array.isArray(raw) ? (raw as unknown[]) : [raw]).filter(
    (condition): condition is string => typeof condition === 'string',
  );
  const names = Object.keys(detection).filter((key) => key !== 'condition');
  const trees = conditions.map((text) => parseCondition(text, names));
  const apart = nullApartIn(detection);
  return {
    condition: conditions.join(' or '),
    tree: trees.length === 1 && trees[0] ? trees[0] : { op: 'or', args: trees },
    selections: names.map((name) => selectionOf(name, detection[name], apart)),
  };
}

/** What a condition comes to, given what each selection did. */
export function evaluate(node: ConditionNode, results: ReadonlyMap<string, boolean>): boolean {
  switch (node.op) {
    case 'ref':
      return results.get(node.name) ?? false;
    case 'not':
      return !evaluate(node.arg, results);
    case 'and':
      return node.args.every((arg) => evaluate(arg, results));
    case 'or':
      return node.args.some((arg) => evaluate(arg, results));
  }
}
