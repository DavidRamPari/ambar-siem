/** The order of the tasks and the actions of a case (S36), without drawing anything. */
import {
  GUIDE_PARTS,
  isSharedAccount,
  type ActionRun,
  type Alert,
  type CaseTask,
  type EntityKind,
  type GuidePart,
} from '@centinela/shared';

export interface TaskGroup {
  /** The rule whose guide they come from; null for what people wrote. */
  guide: { ruleId: string; title: string } | null;
  /** One part of what people wrote, or those of the guide that have some task. */
  parts: { part: GuidePart | null; tasks: CaseTask[] }[];
}

/**
 * What people wrote goes first, and then each guide, in the order in which it was brought. In a
 * guide, finding out goes before putting an end to it, whichever was added first.
 */
export function groupsOf(tasks: readonly CaseTask[]): TaskGroup[] {
  const own = tasks.filter(({ guide }) => guide === null);
  const guides = new Map<string, TaskGroup>();
  for (const { guide } of tasks) {
    if (guide === null || guides.has(guide.ruleId)) continue;
    const { ruleId, title } = guide;
    const parts = GUIDE_PARTS.map((part) => ({
      part,
      tasks: tasks.filter((task) => task.guide?.ruleId === ruleId && task.guide.part === part),
    }));
    guides.set(ruleId, {
      guide: { ruleId, title },
      parts: parts.filter((part) => part.tasks.length > 0),
    });
  }
  return [
    ...(own.length > 0 ? [{ guide: null, parts: [{ part: null, tasks: own }] }] : []),
    ...guides.values(),
  ];
}

/** Of those that are needed, how many are done. */
export function progressOf(tasks: readonly CaseTask[]): { done: number; total: number } {
  const needed = tasks.filter(({ state }) => state !== 'skipped');
  return { done: needed.filter(({ state }) => state === 'done').length, total: needed.length };
}

/** Those that wait for somebody go first, and the others from the last one to the first. */
export const inTurn = (runs: readonly ActionRun[]): ActionRun[] => [
  ...runs.filter(({ state }) => state === 'waiting').toReversed(),
  ...runs.filter(({ state }) => state !== 'waiting'),
];

/** The names of a kind that some alerts have, those of more alerts first. */
export function namesIn(alerts: readonly Alert[], kind: EntityKind): string[] {
  const counts = new Map<string, number>();
  for (const { host, entities } of alerts) {
    const names =
      kind === 'address'
        ? entities.ips
        : kind === 'host'
          ? [host ?? [], entities.hosts].flat()
          : entities.users.filter((name) => !isSharedAccount(name));
    for (const name of new Set(names)) counts.set(name, (counts.get(name) ?? 0) + 1);
  }
  return [...counts.keys()].toSorted((a, b) => (counts.get(b) ?? 0) - (counts.get(a) ?? 0));
}
