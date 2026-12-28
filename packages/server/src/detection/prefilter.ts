/**
 * Rule prefilter. Each compiled rule carries `requires`: literal ids of which at least one
 * must match for the rule to be true (see `sigma/compile.ts`). For an event, the fields
 * those literals belong to are scanned once through the `LiteralIndex`; only rules whose
 * requirement is met, plus rules without one, are evaluated, in their usual order. The
 * prefilter only ever skips rules that cannot match: results are identical with it off
 * (tested against exhaustive evaluation).
 */
import { valueText, type EventView } from './event-view.js';
import type { LiteralField, LiteralIndex } from './sigma/literal-index.js';
import type { CompiledSigmaRule } from './types.js';

export interface RulePlan {
  readonly rules: readonly CompiledSigmaRule[];
  /** Positions in `rules` of those evaluated for every event (no literal requirement). */
  readonly always: readonly number[];
  /** By literal id: positions in `rules` of the rules that require it. */
  readonly byLiteral: ReadonlyArray<readonly number[] | undefined>;
  /** Fields owning a literal in `byLiteral`. */
  readonly scan: readonly LiteralField[];
  /** The last event (`turn`) that each rule was taken for, so that none is taken twice. */
  readonly takenIn: Uint32Array;
  turn: number;
}

export function buildRulePlan(rules: readonly CompiledSigmaRule[], index: LiteralIndex): RulePlan {
  const always: number[] = [];
  const byLiteral: number[][] = [];
  const scan = new Map<number, LiteralField>();
  rules.forEach((rule, position) => {
    const requires = rule.detection.requires;
    if (requires === null || requires.size === 0) {
      always.push(position);
      return;
    }
    for (const id of requires) {
      (byLiteral[id] ??= []).push(position);
      const owner = index.fieldOf(id);
      if (owner) scan.set(owner.slot, owner);
    }
  });
  return {
    rules,
    always,
    byLiteral,
    scan: [...scan.values()],
    takenIn: new Uint32Array(rules.length),
    turn: 0,
  };
}

/** Adds the positions of the rules that ask for one of these literals, each once. */
function take(
  { byLiteral, takenIn, turn }: RulePlan,
  literals: ReadonlySet<number>,
  positions: number[],
): void {
  for (const id of literals) {
    const owners = byLiteral[id];
    if (owners === undefined) continue;
    for (const position of owners) {
      if (takenIn[position] === turn) continue;
      takenIn[position] = turn;
      positions.push(position);
    }
  }
}

/** The rules of the plan that may match the event, in plan order. */
export function selectRules(
  plan: RulePlan,
  view: EventView,
  index: LiteralIndex,
): readonly CompiledSigmaRule[] {
  const { rules, takenIn } = plan;
  if (plan.scan.length === 0) return rules;
  plan.turn = plan.turn === 0xffffffff ? 1 : plan.turn + 1;
  if (plan.turn === 1) takenIn.fill(0);
  const positions = plan.always.slice();
  for (const { slot, field } of plan.scan) {
    const values = field === null || !view.mapped ? null : view.several(slot, field);
    if (values === null) take(plan, view.literals(index, slot, field), positions);
    else {
      // Few events are of any rule: a view for each value is made when a rule looks at it.
      for (const value of values) {
        if (value === null) continue;
        take(plan, index.match(slot, valueText(value).toLowerCase()), positions);
      }
    }
  }
  positions.sort((a, b) => a - b);
  return positions.map((position) => rules[position] as CompiledSigmaRule);
}
