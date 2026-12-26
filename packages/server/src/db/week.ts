/**
 * The numbers of a week (S35, ARCHITECTURE §7.5). Alerts count by when they were raised, which
 * does not change afterwards: the same week has the same alerts whenever its report is made.
 */
import {
  DEFAULT_TENANT_ID,
  LEVELS,
  type AddedException,
  type Level,
  type LevelCounts,
  type WeekReport,
  type WeekRule,
} from '@centinela/shared';
import type { PoolClient } from 'pg';
import { countEvents } from './event-totals.js';
import { toCount } from './sql.js';

export interface Period {
  from: Date;
  /** The first moment that is not of it. */
  to: Date;
}

export const noCounts = (): LevelCounts => ({
  informational: 0,
  low: 0,
  medium: 0,
  high: 0,
  critical: 0,
});

/** Where the level of an alert is among the others. */
const LEVEL_PLACE = `array_position(ARRAY[${LEVELS.map((level) => `'${level}'`).join(', ')}], level)`;

type AlertNumbers = WeekReport['alerts'];

/** Alerts by level: of the week before, of each day of this one, and how the last are now. */
export async function alertsOfWeek(
  client: PoolClient,
  before: Date,
  days: readonly { day: string; from: Date }[],
  to: Date,
): Promise<AlertNumbers> {
  const { rows } = await client.query<{
    /** 0 is the week before, and 1 its first day. */
    place: number;
    level: Level;
    open: boolean;
    resolution: string | null;
    alerts: string;
  }>(
    `SELECT width_bucket(created_at, $1::timestamptz[]) AS place, level,
            status <> 'closed' AS open, resolution, count(*) AS alerts
       FROM alerts WHERE tenant_id = $2 AND created_at >= $3 AND created_at < $4
      GROUP BY 1, 2, 3, 4`,
    [days.map(({ from }) => from), DEFAULT_TENANT_ID, before, to],
  );
  const numbers: AlertNumbers = {
    byLevel: noCounts(),
    before: noCounts(),
    byDay: days.map(({ day }) => ({ day, byLevel: noCounts() })),
    outcome: { open: 0, openSevere: 0, truePositive: 0, falsePositive: 0, benign: 0 },
  };
  for (const { place, level, open, resolution, alerts } of rows) {
    const count = toCount(alerts);
    const day = numbers.byDay[place - 1];
    if (day === undefined) {
      numbers.before[level] += count;
      continue;
    }
    day.byLevel[level] += count;
    numbers.byLevel[level] += count;
    if (open && (level === 'high' || level === 'critical')) numbers.outcome.openSevere += count;
    // What somebody said that it is counts from then on, also while it is worked on (S54-01).
    if (resolution === 'true_positive') numbers.outcome.truePositive += count;
    else if (resolution === 'false_positive') numbers.outcome.falsePositive += count;
    else if (resolution === 'benign') numbers.outcome.benign += count;
    else numbers.outcome.open += count;
  }
  return numbers;
}

/** What raised alerts, the most severe first, and how many rules more there are. */
export async function rulesOfWeek(
  client: PoolClient,
  { from, to }: Period,
  limit: number,
): Promise<{ rules: Omit<WeekRule, 'explained'>[]; more: number }> {
  const last = (column: string) => `(array_agg(${column} ORDER BY created_at DESC, id DESC))[1]`;
  const { rows } = await client.query<{
    rule_id: string;
    title: string;
    place: number;
    alerts: string;
    hosts: string;
    false_positives: string;
    author: string | null;
    url: string | null;
    license: WeekRule['license'];
    rules: string;
  }>(
    `SELECT rule_id, ${last('rule_title')} AS title, max(${LEVEL_PLACE}) AS place,
            count(*) AS alerts, count(DISTINCT host) AS hosts,
            count(*) FILTER (WHERE resolution = 'false_positive') AS false_positives,
            ${last('author')} AS author, ${last('rule_url')} AS url, ${last('license')} AS license,
            count(*) OVER () AS rules
       FROM alerts WHERE tenant_id = $1 AND created_at >= $2 AND created_at < $3
      GROUP BY rule_id
      ORDER BY place DESC, count(*) DESC, rule_id LIMIT $4`,
    [DEFAULT_TENANT_ID, from, to, limit],
  );
  return {
    rules: rows.map((row) => ({
      ruleId: row.rule_id,
      title: row.title,
      level: LEVELS[row.place - 1] ?? 'informational',
      alerts: toCount(row.alerts),
      hosts: toCount(row.hosts),
      falsePositives: toCount(row.false_positives),
      author: row.author,
      url: row.url,
      license: row.license,
    })),
    more: toCount(rows[0]?.rules) - rows.length,
  };
}

/**
 * Hosts that were sending, and events that say they are of the week. Those that left the
 * database are not counted, so there is no number when a day of the week did.
 */
export async function watchedInWeek(
  client: PoolClient,
  { from, to }: Period,
): Promise<WeekReport['watched']> {
  const { rows } = await client.query<{ hosts: string; left: boolean }>(
    `SELECT (SELECT count(DISTINCT host) FROM ingest_streams
              WHERE tenant_id = $1 AND kind NOT IN ('upload', 'cli')
                AND first_seen_at < $3 AND last_seen_at >= $2) AS hosts,
            EXISTS (SELECT 1 FROM audit_log
                     WHERE tenant_id = $1 AND action = 'events.expire'
                       AND target >= to_char($2::timestamptz AT TIME ZONE 'UTC', 'YYYY-MM-DD')
                       AND target < to_char(($3::timestamptz + interval '1 day') AT TIME ZONE 'UTC',
                                            'YYYY-MM-DD'))
              AS left`,
    [DEFAULT_TENANT_ID, from, to],
  );
  const hosts = toCount(rows[0]?.hosts);
  if (rows[0]?.left !== false) return { hosts, events: null };
  return { hosts, events: await countEvents(client, from, to) };
}

/** The exceptions that somebody added in the week, and how many are in force now. */
export async function exceptionsOfWeek(
  client: PoolClient,
  { from, to }: Period,
  now: Date,
  limit: number,
): Promise<{
  items: (Omit<AddedException, 'rule'> & { ruleId: string | null })[];
  added: number;
  inForce: number;
}> {
  const { rows } = await client.query<{
    id: string;
    rule_id: string | null;
    reason: string;
    created_by: string;
    until: Date;
    added: string;
  }>(
    `SELECT id, rule_id, reason, created_by, until, count(*) OVER () AS added
       FROM rule_exceptions WHERE tenant_id = $1 AND created_at >= $2 AND created_at < $3
      ORDER BY created_at, id LIMIT $4`,
    [DEFAULT_TENANT_ID, from, to, limit],
  );
  const counted = await client.query<{ in_force: string }>(
    `SELECT count(*) AS in_force FROM rule_exceptions
      WHERE tenant_id = $1 AND ended_at IS NULL AND until > $2`,
    [DEFAULT_TENANT_ID, now],
  );
  return {
    items: rows.map((row) => ({
      id: row.id,
      ruleId: row.rule_id,
      reason: row.reason,
      createdBy: row.created_by,
      until: row.until.toISOString(),
    })),
    added: toCount(rows[0]?.added),
    inForce: toCount(counted.rows[0]?.in_force),
  };
}

/** What waits for somebody now, whenever it began. */
export async function waitingNow(
  client: PoolClient,
): Promise<{ unseen: LevelCounts; openCases: number; casesWithoutOwner: number }> {
  const alerts = await client.query<{ level: Level; alerts: string }>(
    `SELECT level, count(*) AS alerts FROM alerts
      WHERE tenant_id = $1 AND status = 'new' GROUP BY level`,
    [DEFAULT_TENANT_ID],
  );
  const cases = await client.query<{ open: string; without_owner: string }>(
    `SELECT count(*) AS open, count(*) FILTER (WHERE owner_id IS NULL) AS without_owner
       FROM cases WHERE tenant_id = $1 AND closed_at IS NULL`,
    [DEFAULT_TENANT_ID],
  );
  const unseen = noCounts();
  for (const { level, alerts: count } of alerts.rows) unseen[level] = toCount(count);
  return {
    unseen,
    openCases: toCount(cases.rows[0]?.open),
    casesWithoutOwner: toCount(cases.rows[0]?.without_owner),
  };
}
