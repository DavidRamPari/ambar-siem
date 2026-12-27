/** What an update of the rules changes, in words (S31). */
import { LEVELS } from '@centinela/shared';
import { EMERGING_THREATS } from './folders.js';
import type { RuleFacts } from '../rules/facts.js';
import type { Plan, RuleChange } from './update.js';

const number = new Intl.NumberFormat('en-US');

export interface Changes {
  added: RuleFacts[];
  gone: RuleFacts[];
  moved: RuleChange[];
  /** It asks an event for something else, or another kind of event. */
  logic: RuleChange[];
  level: RuleChange[];
  /** Its words, its references or its dates, and nothing that decides. */
  words: RuleChange[];
}

export function sortChanges(changes: readonly RuleChange[]): Changes {
  const sorted: Changes = { added: [], gone: [], moved: [], logic: [], level: [], words: [] };
  for (const change of changes) {
    const { before, after } = change;
    if (after === null) {
      if (before !== null) sorted.gone.push(before);
      continue;
    }
    if (before === null) {
      sorted.added.push(after);
      continue;
    }
    const moved = before.path !== after.path;
    const logic = before.logic !== after.logic;
    const level = before.level !== after.level;
    if (moved) sorted.moved.push(change);
    if (logic) sorted.logic.push(change);
    if (level) sorted.level.push(change);
    if (!moved && !logic && !level) sorted.words.push(change);
  }
  return sorted;
}

const byLevel = (rules: readonly RuleFacts[]): string =>
  LEVELS.toReversed()
    .map((level) => [level, rules.filter((rule) => rule.level === level).length] as const)
    .filter(([, count]) => count > 0)
    .map(([level, count]) => `${number.format(count)} ${level}`)
    .join(', ');

const indented = (lines: readonly string[]) => lines.map((line) => `    ${line}`);

/** `was`: the commit that is written down now, and the ids of the rules that have a guide. */
export function describeUpdate(
  plan: Plan,
  was: { commit: string | null; guides: ReadonlySet<string> },
): string {
  const { added, gone, moved, logic, level, words } = sortChanges(plan.changes);
  const threats = added.filter((rule) => rule.path.startsWith(`${EMERGING_THREATS}/`));
  const others = added.filter((rule) => !threats.includes(rule));
  const before = plan.rules.length - added.length + gone.length;
  const facts = ({ before: from, after: to }: RuleChange) => ({ from, to });
  const guides = logic.filter(({ after }) => after !== null && was.guides.has(after.id)).length;
  const { commit, date } = plan.checkout;
  return [
    `SigmaHQ ${was.commit?.slice(0, 8) ?? 'unknown'} -> ${commit.slice(0, 8)} (${date})`,
    `Rules: ${number.format(before)} -> ${number.format(plan.rules.length)}`,
    `  new: ${number.format(added.length)}${added.length > 0 ? ` (${byLevel(added)})` : ''}, ${number.format(threats.length)} of them in ${EMERGING_THREATS}/`,
    ...indented(others.map((rule) => rule.path)),
    `  gone: ${number.format(gone.length)}`,
    ...indented(gone.map((rule) => `${rule.path} (${rule.title})`)),
    `  moved: ${number.format(moved.length)}`,
    ...indented(moved.map(facts).map(({ from, to }) => `${from?.path ?? ''} -> ${to?.path ?? ''}`)),
    `  another level: ${number.format(level.length)}`,
    ...indented(
      level
        .map(facts)
        .map(({ from, to }) => `${to?.path ?? ''}: ${from?.level ?? ''} -> ${to?.level ?? ''}`),
    ),
    `  look for something else: ${number.format(logic.length)}, ${number.format(guides)} of them with a guide written before`,
    ...indented(logic.map(({ after }) => after?.path ?? '')),
    `  only other words: ${number.format(words.length)}`,
    `Rules with regression samples: ${number.format(plan.sampled.length)}`,
  ].join('\n');
}
