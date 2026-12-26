/** The order of what a case shows (S33), without drawing anything. */
import type { Alert, CaseEntry } from '@centinela/shared';

/** Something that a person did, or alerts that happened with nothing done in between. */
export type Step = { kind: 'alerts'; alerts: Alert[] } | { kind: 'entry'; entry: CaseEntry };

/**
 * The alerts of a case and what was done in it, in the order in which they happened. Entries
 * keep the order in which they come, also when two have the same moment.
 */
export function inOrder(alerts: readonly Alert[], entries: readonly CaseEntry[]): Step[] {
  const waiting = alerts.toSorted((a, b) => Date.parse(a.firstSeen) - Date.parse(b.firstSeen));
  const steps: Step[] = [];
  const before = (at: number) => {
    const until = waiting.findIndex(({ firstSeen }) => Date.parse(firstSeen) > at);
    const happened = waiting.splice(0, until === -1 ? waiting.length : until);
    if (happened.length > 0) steps.push({ kind: 'alerts', alerts: happened });
  };
  for (const entry of entries) {
    before(Date.parse(entry.at));
    steps.push({ kind: 'entry', entry });
  }
  before(Infinity);
  return steps;
}

/** Of alerts that come one after another, how many are seen at first. */
export const FIRST_ALERTS = 5;

export type Row =
  | { kind: 'alert'; at: string; alert: Alert }
  | { kind: 'entry'; at: string; entry: CaseEntry }
  /** `count` alerts more after the one before, of those that begin with the alert `of`. */
  | { kind: 'more'; at: string; of: string; count: number };

/** What is on the page, with all the alerts of the groups that somebody opened. */
export function rowsOf(steps: readonly Step[], opened: ReadonlySet<string>): Row[] {
  return steps.flatMap((step): Row[] => {
    if (step.kind === 'entry') return [{ kind: 'entry', at: step.entry.at, entry: step.entry }];
    const { alerts } = step;
    const of = alerts[0]?.id ?? '';
    // One more is shown rather than a button that says that there is one more.
    const all = opened.has(of) || alerts.length <= FIRST_ALERTS + 1;
    const shown = (all ? alerts : alerts.slice(0, FIRST_ALERTS)).map((alert): Row => ({
      kind: 'alert',
      at: alert.firstSeen,
      alert,
    }));
    const count = alerts.length - shown.length;
    const at = shown.at(-1)?.at ?? '';
    return count === 0 ? shown : [...shown, { kind: 'more', at, of, count }];
  });
}
