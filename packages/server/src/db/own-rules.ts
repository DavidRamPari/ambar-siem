/**
 * Rules written in the dashboard as they are stored (`own_rules`, ARCHITECTURE §8.10): one row
 * for each text that a rule has had. Nothing is ever changed or deleted here.
 */
import type { RuleVersion } from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import type { Queryable } from '../auth/audit.js';

/** A rule as it is now. */
export interface OwnRule {
  id: string;
  version: number;
  source: string;
  createdBy: string;
  createdAt: Date;
  /** Who wrote this version, and when. */
  writtenBy: string;
  writtenAt: Date;
}

interface OwnRuleRow {
  rule_id: string;
  version: number;
  source: string;
  created_by: string;
  created_at: Date;
  written_by: string;
  written_at: Date;
}

/**
 * Those that nobody deleted, in the order of their ids. A rule that was deleted and written again
 * was created by whoever wrote it again: its first text of all can be of somebody else, who
 * deleted theirs (S25-S30 review).
 */
export async function ownRules(pool: Pool): Promise<OwnRule[]> {
  const { rows } = await pool.query<OwnRuleRow>(
    `SELECT rule_id, version, source, created_by, created_at, written_by, written_at
       FROM (SELECT DISTINCT ON (rule_id) rule_id, version, source, written_by, written_at
               FROM own_rules ORDER BY rule_id, version DESC) AS last
       JOIN LATERAL (
              SELECT written_by AS created_by, written_at AS created_at
                FROM own_rules AS first
               WHERE first.rule_id = last.rule_id
                 AND first.version > coalesce(
                       (SELECT max(gone.version) FROM own_rules AS gone
                         WHERE gone.rule_id = last.rule_id AND gone.source IS NULL), 0)
               ORDER BY first.version LIMIT 1) AS first ON true
      WHERE source IS NOT NULL
      ORDER BY rule_id`,
  );
  return rows.map((row) => ({
    id: row.rule_id,
    version: row.version,
    source: row.source,
    createdBy: row.created_by,
    createdAt: row.created_at,
    writtenBy: row.written_by,
    writtenAt: row.written_at,
  }));
}

/** Every text that a rule has had, the last one first. */
export async function versionsOf(pool: Pool, id: string): Promise<RuleVersion[]> {
  const { rows } = await pool.query<Omit<OwnRuleRow, 'source'> & { source: string | null }>(
    `SELECT version, source, written_by, written_at FROM own_rules
      WHERE rule_id = lower($1) ORDER BY version DESC`,
    [id],
  );
  return rows.map((row) => ({
    version: row.version,
    source: row.source,
    writtenBy: row.written_by,
    writtenAt: row.written_at.toISOString(),
  }));
}

/** The last version that a rule has had, deleted or not; 0 when there was never one. */
export async function lastVersion(db: Queryable, id: string): Promise<number> {
  const { rows } = await db.query<{ version: number | null }>(
    'SELECT max(version) AS version FROM own_rules WHERE rule_id = lower($1)',
    [id],
  );
  return rows[0]?.version ?? 0;
}

/** How many characters of rules were kept since then, also of those that are deleted by now. */
export async function textKeptSince(db: Queryable, since: Date): Promise<number> {
  const { rows } = await db.query<{ length: string }>(
    'SELECT coalesce(sum(length(source)), 0) AS length FROM own_rules WHERE written_at > $1',
    [since],
  );
  return Number(rows[0]?.length ?? 0);
}

export interface NewVersion {
  id: string;
  version: number;
  /** Null deletes the rule. */
  source: string | null;
  writtenBy: string;
  writtenAt: Date;
}

/** False when somebody wrote this version before, and then nothing is stored. */
export async function writeVersion(
  client: PoolClient,
  { id, version, source, writtenBy, writtenAt }: NewVersion,
): Promise<boolean> {
  const { rowCount } = await client.query(
    `INSERT INTO own_rules (rule_id, version, source, written_by, written_at)
     VALUES (lower($1), $2, $3, $4, $5)
     ON CONFLICT (tenant_id, rule_id, version) DO NOTHING`,
    [id, version, source, writtenBy, writtenAt],
  );
  return rowCount === 1;
}
