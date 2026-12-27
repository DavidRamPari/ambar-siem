/**
 * The rules that raise the most alerts (S26, ARCHITECTURE §9): how many of those were nothing,
 * and what is the same in most of them, which is what an exception would name.
 */
import { MAX_NOISE_RULES, ruleTypeSchema, type NoiseRule } from '@centinela/shared';
import type { Pool } from 'pg';
import { z } from 'zod';
import { toCount } from './sql.js';

/** What is stored about it; whether it is on, and its level, are in the rules. */
export type StoredNoise = Omit<NoiseRule, 'level' | 'enabled'>;

interface RuleRow {
  rule_id: string;
  rule_title: string;
  rule_type: string;
  alerts: string;
  matches: string;
  closed: string;
  harmless: string;
}

interface OftenRow {
  rule_id: string;
  what: string;
  value: string;
  alerts: string;
}

const whatSchema = z.enum(['host', 'user', 'ip']);

export async function readNoise(
  pool: Pool,
  since: Date,
  now: Date,
): Promise<{ alerts: number; rules: StoredNoise[] }> {
  const { rows } = await pool.query<RuleRow>(
    `SELECT rule_id, (array_agg(rule_title ORDER BY matched_at DESC, id DESC))[1] AS rule_title,
            max(rule_type) AS rule_type, count(*) AS alerts, sum(count) AS matches,
            count(*) FILTER (WHERE status = 'closed') AS closed,
            count(*) FILTER (
              WHERE status = 'closed' AND resolution IN ('false_positive', 'benign')
            ) AS harmless
       FROM alerts
      WHERE matched_at >= $1 AND rule_type <> 'system'
      GROUP BY rule_id
     HAVING count(*) > 1
      ORDER BY count(*) DESC, sum(count) DESC, rule_id
      LIMIT $2`,
    [since, MAX_NOISE_RULES],
  );
  const { rows: all } = await pool.query<{ n: string }>(
    `SELECT count(*) AS n FROM alerts WHERE matched_at >= $1 AND rule_type <> 'system'`,
    [since],
  );
  const ids = rows.map((row) => row.rule_id);

  const { rows: values } = await pool.query<OftenRow>(
    `SELECT DISTINCT ON (a.rule_id, entity.what)
            a.rule_id, entity.what, entity.value, count(*) AS alerts
       FROM alerts a
      CROSS JOIN LATERAL (
        SELECT 'host' AS what, value FROM jsonb_array_elements_text(a.entities -> 'hosts')
        UNION ALL
        SELECT 'user', value FROM jsonb_array_elements_text(a.entities -> 'users')
        UNION ALL
        SELECT 'ip', value FROM jsonb_array_elements_text(a.entities -> 'ips')
      ) AS entity
      WHERE a.matched_at >= $1 AND a.rule_id = ANY($2::text[])
      GROUP BY a.rule_id, entity.what, entity.value
      ORDER BY a.rule_id, entity.what, count(*) DESC, entity.value`,
    [since, ids],
  );

  const { rows: exceptions } = await pool.query<{ rule_id: string; n: string; left_out: string }>(
    `SELECT rule_id, count(*) AS n, sum(left_out) AS left_out FROM rule_exceptions
      WHERE rule_id = ANY($1::text[]) AND ended_at IS NULL AND until > $2
      GROUP BY rule_id`,
    [ids, now],
  );
  const exceptionsOf = new Map(exceptions.map((row) => [row.rule_id, row]));

  return {
    alerts: toCount(all[0]?.n),
    rules: rows.map((row) => {
      const alerts = toCount(row.alerts);
      const own = exceptionsOf.get(row.rule_id);
      return {
        id: row.rule_id,
        title: row.rule_title,
        type: ruleTypeSchema.parse(row.rule_type),
        alerts,
        matches: toCount(row.matches),
        closed: toCount(row.closed),
        harmless: toCount(row.harmless),
        often: values
          .filter((value) => value.rule_id === row.rule_id)
          .map(({ what, value, alerts: n }) => ({
            what: whatSchema.parse(what),
            value,
            alerts: toCount(n),
          }))
          .filter((value) => value.alerts * 2 > alerts)
          .sort((a, b) => b.alerts - a.alerts),
        exceptions: toCount(own?.n),
        leftOut: toCount(own?.left_out),
      };
    }),
  };
}
