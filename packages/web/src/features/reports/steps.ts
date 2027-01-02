/** What happened in a case, one line for each thing (S35), without drawing anything. */
import type { Alert, CaseEntry, Level } from '@centinela/shared';
import { levelWeight } from '../../lib/levels';
import { inOrder } from '../cases/steps';

export type ReportStep =
  | { kind: 'entry'; at: string; entry: CaseEntry }
  | {
      kind: 'alerts';
      at: string;
      /** When the last of them was last seen: who got in after many tries did it then (S92). */
      until: string;
      ruleId: string;
      title: string;
      /** The highest of them. */
      level: Level;
      count: number;
      hosts: string[];
    };

/**
 * The alerts of a case and what people did, in the order in which they happened. Alerts of one
 * rule with nothing done in between are one step, at the time of the first: on paper nobody can
 * ask for the rest of a list.
 */
export function reportSteps(
  alerts: readonly Alert[],
  entries: readonly CaseEntry[],
  /** The title of an alert, in the language of the report. */
  titleOf: (alert: Alert) => string,
): ReportStep[] {
  return inOrder(alerts, entries).flatMap((step): ReportStep[] => {
    if (step.kind === 'entry') return [{ kind: 'entry', at: step.entry.at, entry: step.entry }];
    const byRule = new Map<string, Extract<ReportStep, { kind: 'alerts' }>>();
    for (const alert of step.alerts) {
      const { ruleId, level, firstSeen, lastSeen, host } = alert;
      const found = byRule.get(ruleId);
      if (found === undefined) {
        const hosts = host === null ? [] : [host];
        const title = titleOf(alert);
        byRule.set(ruleId, {
          kind: 'alerts',
          at: firstSeen,
          until: lastSeen,
          ruleId,
          title,
          level,
          count: 1,
          hosts,
        });
        continue;
      }
      found.count += 1;
      if (Date.parse(lastSeen) > Date.parse(found.until)) found.until = lastSeen;
      if (levelWeight(level) > levelWeight(found.level)) found.level = level;
      if (host !== null && !found.hosts.includes(host)) found.hosts.push(host);
    }
    return [...byRule.values()];
  });
}
