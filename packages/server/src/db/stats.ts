/**
 * Numbers for `GET /api/stats/overview` (ARCHITECTURE §9). Events are counted by `ts`,
 * alerts as in the alerts list (`alert-time.ts`).
 */
import {
  alertStatusSchema,
  levelSchema,
  type AlertStatus,
  type Level,
  type StatsOverviewResponse,
} from '@centinela/shared';
import type { Pool } from 'pg';
import { alertsIn } from './alert-time.js';
import { alertHistogram } from './alerts.js';
import { eventTotals } from './event-totals.js';
import type { TimeRange } from './events-read.js';
import { SqlParams, toCount } from './sql.js';
import type { Steps } from './time-series.js';

/** Entries in each top-10 list. */
export const TOP_LIMIT = 10;

export async function overviewStats(
  pool: Pool,
  range: TimeRange,
  steps: Steps,
): Promise<StatsOverviewResponse> {
  const counted = new SqlParams();
  const ruled = new SqlParams();
  const inRange = alertsIn(range, ruled);
  const last = (column: string) => `(array_agg(${column} ORDER BY ${inRange.at} DESC))[1]`;
  const [events, alertCounts, alerts, topRules] = await Promise.all([
    eventTotals(pool, range, steps, TOP_LIMIT),
    pool.query<{ level: string; status: string; count: string }>(
      `SELECT level, status, count(*) AS count
           FROM alerts a WHERE ${alertsIn(range, counted).condition} GROUP BY level, status`,
      counted.values,
    ),
    alertHistogram(pool, range, steps),
    // Title and level of the rule's most recent alert, in case the rule file changed.
    pool.query<{ rule_id: string; title: string; level: string; count: string }>(
      `SELECT rule_id, ${last('rule_title')} AS title, ${last('level')} AS level,
                count(*) AS count
           FROM alerts a WHERE ${inRange.condition}
          GROUP BY rule_id ORDER BY count(*) DESC, rule_id LIMIT ${ruled.add(TOP_LIMIT)}`,
      ruled.values,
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
    alertsOverTime: alerts.overTime,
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
