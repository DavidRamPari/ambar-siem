/**
 * Numbers for `GET /api/stats/overview` (ARCHITECTURE §9). Events are counted by `ts`,
 * alerts by `last_seen` (as in the alerts list).
 */
import {
  alertStatusSchema,
  levelSchema,
  type AlertStatus,
  type Level,
  type StatsOverviewResponse,
} from '@centinela/shared';
import type { Pool } from 'pg';
import { eventTotals } from './event-totals.js';
import type { TimeRange } from './events-read.js';
import { SqlParams, toCount } from './sql.js';
import { stepOf, toSeries, type SeriesRow, type Steps } from './time-series.js';

/** Entries in each top-10 list. */
export const TOP_LIMIT = 10;

/** How many alerts each step of time has. */
async function alertsOverTime(pool: Pool, { from, to }: TimeRange, steps: Steps) {
  const params = new SqlParams();
  const { rows } = await pool.query<SeriesRow>(
    `SELECT ${stepOf('last_seen', steps, params)} AS t, count(*) AS count FROM alerts
      WHERE last_seen >= ${params.add(from)} AND last_seen <= ${params.add(to)}
      GROUP BY 1 ORDER BY 1`,
    params.values,
  );
  return toSeries(rows);
}

export async function overviewStats(
  pool: Pool,
  range: TimeRange,
  steps: Steps,
): Promise<StatsOverviewResponse> {
  const { from, to } = range;
  const [events, alertCounts, alerts, topRules] = await Promise.all([
    eventTotals(pool, range, steps, TOP_LIMIT),
    pool.query<{ level: string; status: string; count: string }>(
      `SELECT level, status, count(*) AS count
           FROM alerts WHERE last_seen >= $1 AND last_seen <= $2 GROUP BY level, status`,
      [from, to],
    ),
    alertsOverTime(pool, range, steps),
    // Title and level of the rule's most recent alert, in case the rule file changed.
    pool.query<{ rule_id: string; title: string; level: string; count: string }>(
      `SELECT rule_id,
                (array_agg(rule_title ORDER BY last_seen DESC))[1] AS title,
                (array_agg(level ORDER BY last_seen DESC))[1] AS level,
                count(*) AS count
           FROM alerts WHERE last_seen >= $1 AND last_seen <= $2
          GROUP BY rule_id ORDER BY count(*) DESC, rule_id LIMIT $3`,
      [from, to, TOP_LIMIT],
    ),
  ]);

  const byLevel: Record<Level, number> = {
    informational: 0,
    low: 0,
    medium: 0,
    high: 0,
    critical: 0,
  };
  const byStatus: Record<AlertStatus, number> = { new: 0, acknowledged: 0, closed: 0 };
  let total = 0;
  for (const row of alertCounts.rows) {
    const count = toCount(row.count);
    byLevel[levelSchema.parse(row.level)] += count;
    byStatus[alertStatusSchema.parse(row.status)] += count;
    total += count;
  }

  return {
    events: events.total,
    alerts: { total, byLevel, byStatus },
    eventsOverTime: events.overTime,
    alertsOverTime: alerts,
    topSourceIps: events.addresses.map(({ name, count }) => ({ ip: name, count })),
    topUsers: events.users.map(({ name, count }) => ({ user: name, count })),
    topRules: topRules.rows.map((r) => ({
      ruleId: r.rule_id,
      title: r.title,
      level: levelSchema.parse(r.level),
      count: toCount(r.count),
    })),
  };
}
