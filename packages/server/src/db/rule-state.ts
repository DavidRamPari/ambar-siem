/**
 * What was decided here about each rule (`rule_state`, ARCHITECTURE §8): whether it is on, and
 * the level of its alerts when it is not the one its author gave it (S26). Rules not listed are
 * on and keep theirs.
 */
import { levelSchema, type Level } from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import type { Queryable } from '../auth/audit.js';

export interface RuleState {
  enabled: boolean;
  level: Level | null;
}

interface RuleStateRow {
  rule_id: string;
  enabled: boolean;
  level: string | null;
}

const fromRow = ({ enabled, level }: RuleStateRow): RuleState => ({
  enabled,
  level: level === null ? null : levelSchema.parse(level),
});

export async function loadRuleState(pool: Pool): Promise<Map<string, RuleState>> {
  const { rows } = await pool.query<RuleStateRow>('SELECT rule_id, enabled, level FROM rule_state');
  return new Map(rows.map((row) => [row.rule_id, fromRow(row)]));
}

/** Writes down what changes of a rule, and returns all that is decided about it. */
export async function saveRuleState(
  db: Queryable,
  ruleId: string,
  { enabled, level }: Partial<RuleState>,
  now: Date = new Date(),
): Promise<RuleState> {
  const { rows } = await db.query<RuleStateRow>(
    `INSERT INTO rule_state AS s (rule_id, enabled, level, updated_at)
     VALUES ($1, coalesce($2, true), $3, $5)
     ON CONFLICT (tenant_id, rule_id) DO UPDATE
        SET enabled = coalesce($2, s.enabled),
            level = CASE WHEN $4 THEN EXCLUDED.level ELSE s.level END,
            updated_at = EXCLUDED.updated_at
     RETURNING rule_id, enabled, level`,
    [ruleId, enabled ?? null, level ?? null, level !== undefined, now],
  );
  const [row] = rows;
  if (row === undefined) throw new Error('the state of a rule was not stored');
  return fromRow(row);
}

/** Forgets what was decided about a rule that is no more. */
export async function forgetRuleState(client: PoolClient, ruleId: string): Promise<void> {
  await client.query('DELETE FROM rule_state WHERE lower(rule_id) = lower($1)', [ruleId]);
}
