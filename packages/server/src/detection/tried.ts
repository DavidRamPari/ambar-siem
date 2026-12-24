/**
 * What a rule asks for next to what one event says (S30, ARCHITECTURE §5.12), whether it matches
 * or not: with a rule that finds nothing, the part that fails is what its author wants to know.
 */
import type { NormalizedEvent, TriedEvent, TriedItem, TriedPart } from '@centinela/shared';
import { EventView } from './event-view.js';
import { createLogsourceRouter } from './routing.js';
import { parseRuleYaml, type RuleRecord } from './rules/ruleset.js';
import type { ConditionNode } from './sigma/condition.js';
import {
  evaluate,
  isPlainObject,
  ruleParts,
  type RuleItem,
  type RuleParts,
  type RuleSelection,
} from './sigma/parts.js';

/** Of what the event says in a field, enough to see why. */
const MAX_SAID_LENGTH = 240;

function saidIn({ field }: RuleItem, view: EventView): string | null {
  const text = field === null ? view.message : view.text(field);
  if (text === undefined) return null;
  return text.length > MAX_SAID_LENGTH ? `${text.slice(0, MAX_SAID_LENGTH)}…` : text;
}

/** The selections that are under a `not`: an event that matches one is left out. */
function leftOutBy(node: ConditionNode, negated: boolean, found: Set<string>): Set<string> {
  switch (node.op) {
    case 'ref':
      if (negated) found.add(node.name);
      break;
    case 'not':
      leftOutBy(node.arg, !negated, found);
      break;
    case 'and':
    case 'or':
      for (const arg of node.args) leftOutBy(arg, negated, found);
  }
  return found;
}

function partOf(
  { name, alternatives }: RuleSelection,
  view: EventView,
  leavesOut: boolean,
): TriedPart {
  let closest: TriedItem[] = [];
  let fewest = Number.POSITIVE_INFINITY;
  for (const items of alternatives) {
    const tried = items.map((item) => ({
      key: item.key,
      matched: item.test(view),
      said: saidIn(item, view),
    }));
    const wrong = tried.filter(({ matched }) => !matched).length;
    if (wrong < fewest) {
      fewest = wrong;
      closest = tried;
    }
  }
  return { name, matched: fewest === 0, leavesOut, items: closest };
}

/** Tries events with one rule, which is not a correlation. */
export interface Trial {
  /** Whether the event is of the logs that the rule looks at. */
  readonly looksAt: (event: NormalizedEvent) => boolean;
  readonly look: (event: NormalizedEvent) => TriedEvent;
}

/** Null for a correlation, whose events are those of other rules. */
export function createTrial({ meta, source }: RuleRecord): Trial | null {
  const parsed = parseRuleYaml(source);
  const doc = 'error' in parsed ? null : parsed.doc;
  const detection = isPlainObject(doc) ? doc['detection'] : null;
  if (meta.logsource === null || !isPlainObject(detection)) return null;
  const parts: RuleParts = ruleParts(detection);
  const router = createLogsourceRouter([{ logsource: meta.logsource, rule: true }]);
  const leftOut = leftOutBy(parts.tree, false, new Set());
  const looksAt = ({ logsources }: NormalizedEvent) => router.route(logsources).length > 0;

  return {
    looksAt,
    look(event) {
      const view = new EventView(event);
      const tried = parts.selections.map((selection) =>
        partOf(selection, view, leftOut.has(selection.name)),
      );
      const results = new Map(tried.map(({ name, matched }) => [name, matched]));
      const otherLogs = !looksAt(event);
      return {
        event,
        matched: !otherLogs && evaluate(parts.tree, results),
        otherLogs,
        parts: tried,
      };
    },
  };
}

/** How close an event comes to matching: the parts and the things in them that are as asked. */
export function closeness({ parts }: TriedEvent): number {
  return parts.reduce((sum, { matched, leavesOut, items }) => {
    if (leavesOut) return sum + (matched ? -1 : 0);
    return sum + items.filter((item) => item.matched).length / Math.max(1, items.length);
  }, 0);
}
