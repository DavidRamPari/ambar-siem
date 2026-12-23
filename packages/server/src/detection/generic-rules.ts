/**
 * The rules for no product, by category (S25): how many there are, which sources have events for
 * them (`mapping.ts`), and the fields that they ask for and none of those sources has. A rule
 * that asks for one of these may never match, so `docs/rules-report.md` says which they are.
 */
import type { SourceType } from '@centinela/shared';
import { MAPPINGS } from './mapping.js';
import { parseRuleYaml, type RuleSet } from './rules/ruleset.js';
import { isPlainObject, ruleParts } from './sigma/parts.js';

export interface GenericRules {
  readonly category: string;
  readonly rules: number;
  readonly sources: readonly SourceType[];
  /** By field, the titles of the rules that ask for it. */
  readonly missing: ReadonlyMap<string, readonly string[]>;
}

/** The fields that a rule names, in lower case. What it looks for in the whole line has none. */
function fieldsOf(source: string): Set<string> {
  const parsed = parseRuleYaml(source);
  const doc = 'error' in parsed ? null : parsed.doc;
  const detection = isPlainObject(doc) ? doc['detection'] : null;
  if (!isPlainObject(detection)) return new Set();
  return new Set(
    ruleParts(detection)
      .selections.flatMap(({ alternatives }) => alternatives.flat())
      .flatMap(({ field }) => (field === null ? [] : [field.toLowerCase()])),
  );
}

export function genericRules(ruleSet: RuleSet): GenericRules[] {
  const categories = [...new Set(MAPPINGS.map(({ category }) => category))].sort();
  return categories.map((category) => {
    const mappings = MAPPINGS.filter((mapping) => mapping.category === category);
    const rules = ruleSet.rules.filter(
      ({ meta: { supported, logsource } }) =>
        supported && logsource?.product === undefined && logsource?.category === category,
    );
    const missing = new Map<string, string[]>();
    for (const { meta, source } of rules) {
      for (const field of fieldsOf(source)) {
        if (mappings.some(({ fields, same }) => fields.has(field) || same.includes(field))) {
          continue;
        }
        missing.set(field, [...(missing.get(field) ?? []), meta.title]);
      }
    }
    return {
      category,
      rules: rules.length,
      sources: mappings.map(({ source }) => source),
      missing,
    };
  });
}
