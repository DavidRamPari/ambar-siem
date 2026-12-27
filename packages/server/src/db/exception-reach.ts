/**
 * What an exception would have done (S26, ARCHITECTURE §5.9): the alerts of the last days that
 * there would not have been. Whoever writes one sees it before it is in force.
 */
import type { ExceptionReach, ExceptionReachBody } from '@centinela/shared';
import type { Pool } from 'pg';
import { EventView } from '../detection/event-view.js';
import { conditionsTest } from '../detection/exceptions.js';
import { eventsOfAlerts } from './events-read.js';
import { SqlParams, toCount, whereClause } from './sql.js';

/** The alerts that are looked at, the newest. */
export const MAX_REACH_ALERTS = 500;
/**
 * Alerts whose events, a hundred each at most, are in memory at the same time. An event can
 * be 72,000 characters, so five alerts are up to 100 MiB; with fifty, one request took 850.
 */
const AT_ONCE = 5;

interface AlertRow {
  id: string;
  rule_id: string;
  rule_type: string;
  group_key: string | null;
  /** How many times its rule matched. */
  count: number;
  open: boolean;
}

/**
 * What the events of an alert of a correlation have in common, out of its key
 * (`field=value,field=value`). Null when a value has inside what separates two of them, and so
 * the key can be read in more than one way.
 */
export function commonValues(
  fields: readonly string[],
  groupKey: string,
): Record<string, string> | null {
  const values: Record<string, string> = {};
  let rest = groupKey;
  for (const [i, field] of fields.entries()) {
    if (!rest.startsWith(`${field}=`)) return null;
    rest = rest.slice(field.length + 1);
    const next = fields[i + 1];
    const mark = next === undefined ? null : `,${next}=`;
    const end = mark === null ? rest.length : rest.indexOf(mark);
    if (end === -1 || (mark !== null && rest.indexOf(mark, end + 1) !== -1)) return null;
    values[field] = rest.slice(0, end);
    rest = rest.slice(end + 1);
  }
  return values;
}

/** The fields that the events of a correlation have in common. */
type GroupBy = (ruleId: string) => readonly string[] | null;

interface Known {
  alert: AlertRow;
  /** What the events that are kept of it say or, for a correlation, what they have in common. */
  views: readonly EventView[];
  /** There are none that were counted and are not kept. */
  whole: boolean;
}

/** What is known of each alert, a few at a time. One of which nothing is left is not there. */
async function* whatIsKnown(
  pool: Pool,
  alerts: readonly AlertRow[],
  groupBy: GroupBy,
): AsyncGenerator<Known> {
  for (const alert of alerts.filter((row) => row.rule_type === 'correlation')) {
    const fields = commonValues(groupBy(alert.rule_id) ?? [], alert.group_key ?? '');
    if (fields !== null) {
      yield { alert, views: [new EventView({ message: '', fields })], whole: true };
    }
  }
  const single = alerts.filter((row) => row.rule_type !== 'correlation');
  for (let i = 0; i < single.length; i += AT_ONCE) {
    const some = single.slice(i, i + AT_ONCE);
    const events = await eventsOfAlerts(
      pool,
      some.map((alert) => alert.id),
    );
    for (const alert of some) {
      const views = (events.get(alert.id) ?? []).map((event) => new EventView(event));
      // An alert holds the events of its first hundred matches. What the others said is not
      // known here.
      if (views.length > 0) yield { alert, views, whole: alert.count <= views.length };
    }
  }
}

const COLUMNS = `id, rule_id, rule_type, group_key, count, status <> 'closed' AS open`;

export interface Reach extends ExceptionReach {
  /** The open alerts that can be closed with it. */
  openIds: string[];
}

export async function exceptionReach(
  pool: Pool,
  { ruleId, conditions, alertId }: ExceptionReachBody,
  since: Date,
  groupBy: GroupBy,
): Promise<Reach> {
  const params = new SqlParams();
  const scope = [`rule_type <> 'system'`];
  if (ruleId !== null) scope.push(`lower(rule_id) = lower(${params.add(ruleId)})`);
  const inScope = [...params.values];
  const { rows: alerts } = await pool.query<AlertRow & { total: string }>(
    `SELECT ${COLUMNS}, count(*) OVER () AS total
       FROM alerts ${whereClause([...scope, `matched_at >= ${params.add(since)}`])}
      ORDER BY matched_at DESC, id DESC LIMIT ${params.add(MAX_REACH_ALERTS)}`,
    params.values,
  );

  const holds = conditionsTest(conditions);
  const partly = { alerts: 0, events: 0, kept: 0 };
  let [looked, covered] = [0, 0];
  const open = new Set<string>();
  for await (const { alert, views, whole } of whatIsKnown(pool, alerts, groupBy)) {
    looked += 1;
    if (!views.every(holds)) continue;
    if (whole) {
      covered += 1;
      if (alert.open) open.add(alert.id);
    } else {
      partly.alerts += 1;
      partly.events += alert.count;
      partly.kept += views.length;
    }
  }

  // Whoever writes it from an alert has it in front of them, of whichever day and with as many
  // events as it counts: it is enough that what is kept of it holds.
  let own: boolean | null = null;
  if (alertId !== undefined) {
    const { rows } = await pool.query<AlertRow>(
      `SELECT ${COLUMNS} FROM alerts
       ${whereClause([...scope, `id = $${inScope.length + 1}`, `status <> 'closed'`])}`,
      [...inScope, alertId],
    );
    for await (const { alert, views } of whatIsKnown(pool, rows, groupBy)) {
      own = views.every(holds);
      if (own) open.add(alert.id);
    }
  }
  return {
    alerts: toCount(alerts[0]?.total),
    looked,
    covered,
    partly,
    own,
    open: open.size,
    openIds: [...open],
  };
}
