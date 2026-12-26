/**
 * When an alert counts (S55, ARCHITECTURE §7). Its events can say an old date, or one that has
 * not come: a laptop that was off for a week, a list of threats that is looked for in what was
 * stored, a wrong clock, or somebody who writes the date. By their time alone, an alert that was
 * raised a minute ago would be in no list that anybody opens, and give no points of risk. So it
 * goes by the clock of the server, `matched_at`.
 */
import type { TimeRange } from './events-read.js';
import type { SqlParams } from './sql.js';

export interface AlertsInRange {
  /** Whether an alert is in the range: it was matched in it, or its last event says so. */
  condition: string;
  /**
   * When in the range: whoever looks at the last day finds first what was matched last, and
   * whoever looks at a week of the past finds each alert where it happened.
   */
  at: string;
}

/** For `alerts` under the alias `a`. */
export function alertsIn({ from, to }: TimeRange, params: SqlParams): AlertsInRange {
  const range = `BETWEEN ${params.add(from)} AND ${params.add(to)}`;
  return {
    condition: `(a.matched_at ${range} OR a.last_seen ${range})`,
    at: `CASE WHEN a.matched_at ${range} THEN a.matched_at ELSE a.last_seen END`,
  };
}
