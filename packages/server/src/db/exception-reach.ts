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
  total: string;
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

export interface Reach extends ExceptionReach {
  /** The alerts it covers that are open. */
  openIds: string[];
}

export async function exceptionReach(
  pool: Pool,
  { ruleId, conditions }: ExceptionReachBody,
  since: Date,
  /** The fields that the events of a correlation have in common. */
  groupBy: (ruleId: string) => readonly string[] | null,
): Promise<Reach> {
  const params = new SqlParams();
  const where = [`last_seen >= ${params.add(since)}`, `rule_type <> 'system'`];
  if (ruleId !== null) where.push(`lower(rule_id) = lower(${params.add(ruleId)})`);
  const { rows: alerts } = await pool.query<AlertRow>(
    `SELECT id, rule_id, rule_type, group_key, count, status <> 'closed' AS open,
            count(*) OVER () AS total
       FROM alerts ${whereClause(where)}
      ORDER BY last_seen DESC, id DESC LIMIT ${params.add(MAX_REACH_ALERTS)}`,
    params.values,
  );

  const holds = conditionsTest(conditions);
  const reach: Reach = {
    alerts: toCount(alerts[0]?.total),
    looked: 0,
    covered: 0,
    open: 0,
    openIds: [],
  };
  const look = ({ id, open }: AlertRow, views: readonly EventView[], whole = true): void => {
    if (views.length === 0) return;
    reach.looked += 1;
    if (!whole || !views.every(holds)) return;
    reach.covered += 1;
    if (open) reach.openIds.push(id);
  };

  for (const alert of alerts.filter((row) => row.rule_type === 'correlation')) {
    const values = commonValues(groupBy(alert.rule_id) ?? [], alert.group_key ?? '');
    look(alert, values === null ? [] : [new EventView({ message: '', fields: values })]);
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
      // An alert holds the events of its first hundred matches. One that counts more has
      // matches that nobody can look at here: what they said is not known, so it is not covered.
      look(alert, views, alert.count <= views.length);
    }
  }
  reach.open = reach.openIds.length;
  return reach;
}
