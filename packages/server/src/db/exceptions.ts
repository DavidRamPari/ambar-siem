/** Exceptions as they are stored (`rule_exceptions`, ARCHITECTURE §8.9). */
import {
  MAX_EXCEPTIONS,
  exceptionConditionsSchema,
  type ExceptionCondition,
  type RuleException,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { v7 as uuidv7 } from 'uuid';
import type { ExceptionInForce } from '../detection/index.js';
import type { LeftOut } from '../pipeline/types.js';
import { SqlParams, toCount, whereClause } from './sql.js';

/** Without the title of its rule, which is in the rules and not here. */
export type StoredException = Omit<RuleException, 'ruleTitle'>;

/** Of those that are not in force any more, how many a list has. */
const MAX_PAST = 200;

interface ExceptionRow {
  id: string;
  rule_id: string | null;
  conditions: unknown;
  reason: string;
  created_by: string;
  created_at: Date;
  until: Date;
  ended_by: string | null;
  ended_at: Date | null;
  left_out: string;
  last_left_out: Date | null;
}

const COLUMNS = `id, rule_id, conditions, reason, created_by, created_at, until, ended_by, ended_at,
  left_out, last_left_out`;

/**
 * Undefined for one that asks for something this version does not know, as when a newer one
 * wrote it and the server went back. It leaves out nothing and is not shown.
 */
function fromRow(row: ExceptionRow, now: Date): StoredException | undefined {
  const conditions = exceptionConditionsSchema.safeParse(row.conditions);
  if (!conditions.success) return undefined;
  return {
    id: row.id,
    ruleId: row.rule_id,
    conditions: conditions.data,
    reason: row.reason,
    createdBy: row.created_by,
    createdAt: row.created_at.toISOString(),
    until: row.until.toISOString(),
    state: row.ended_at !== null ? 'ended' : row.until > now ? 'active' : 'expired',
    endedBy: row.ended_by,
    endedAt: row.ended_at?.toISOString() ?? null,
    leftOut: toCount(row.left_out),
    lastLeftOut: row.last_left_out?.toISOString() ?? null,
  };
}

/** The row that a statement has just written. */
function written(rows: readonly ExceptionRow[], now: Date): StoredException {
  const exception = rows[0] && fromRow(rows[0], now);
  if (exception === undefined) throw new Error('an exception was not stored as it was asked');
  return exception;
}

/**
 * What the engine applies: all that nobody ended. Those whose time is over are among them,
 * because an event can arrive later than that and have happened before. `unreadable` are the
 * ids of the ones that this version cannot apply.
 */
export async function exceptionsInForce(
  pool: Pool,
): Promise<{ exceptions: ExceptionInForce[]; unreadable: string[] }> {
  const { rows } = await pool.query<ExceptionRow>(
    `SELECT ${COLUMNS} FROM rule_exceptions WHERE ended_at IS NULL ORDER BY created_at, id`,
  );
  const exceptions: ExceptionInForce[] = [];
  const unreadable: string[] = [];
  for (const row of rows) {
    const conditions = exceptionConditionsSchema.safeParse(row.conditions);
    if (conditions.success) {
      const { id, rule_id: ruleId, until } = row;
      exceptions.push({ id, ruleId, conditions: conditions.data, until: until.getTime() });
    } else {
      unreadable.push(row.id);
    }
  }
  return { exceptions, unreadable };
}

export interface ExceptionFilter {
  /** Those of this rule and the ones for every rule. */
  ruleId?: string | undefined;
  state: 'active' | 'past';
}

/** In force: the first to end comes first. Past: the last to end does. */
export async function listExceptions(
  pool: Pool,
  { ruleId, state }: ExceptionFilter,
  now: Date = new Date(),
): Promise<StoredException[]> {
  const params = new SqlParams();
  const at = params.add(now);
  const active = `(ended_at IS NULL AND until > ${at})`;
  const conditions = [state === 'active' ? active : `NOT ${active}`];
  if (ruleId !== undefined) {
    conditions.push(`(rule_id IS NULL OR lower(rule_id) = lower(${params.add(ruleId)}))`);
  }
  const order = state === 'active' ? 'until, id' : 'coalesce(ended_at, until) DESC, id DESC';
  const { rows } = await pool.query<ExceptionRow>(
    `SELECT ${COLUMNS} FROM rule_exceptions ${whereClause(conditions)}
      ORDER BY ${order} LIMIT ${params.add(state === 'active' ? MAX_EXCEPTIONS : MAX_PAST)}`,
    params.values,
  );
  return rows.flatMap((row) => fromRow(row, now) ?? []);
}

export interface NewException {
  ruleId: string | null;
  conditions: readonly ExceptionCondition[];
  reason: string;
  createdBy: string;
  createdAt: Date;
  until: Date;
}

/** Whether there are as many in force as there can be. */
export async function isFull(client: PoolClient, now: Date): Promise<boolean> {
  const { rows } = await client.query<{ n: string }>(
    'SELECT count(*) AS n FROM rule_exceptions WHERE ended_at IS NULL AND until > $1',
    [now],
  );
  return toCount(rows[0]?.n) >= MAX_EXCEPTIONS;
}

export async function createException(
  client: PoolClient,
  { ruleId, conditions, reason, createdBy, createdAt, until }: NewException,
): Promise<StoredException> {
  const { rows } = await client.query<ExceptionRow>(
    `INSERT INTO rule_exceptions (id, rule_id, conditions, reason, created_by, created_at, until)
     VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING ${COLUMNS}`,
    [uuidv7(), ruleId, JSON.stringify(conditions), reason, createdBy, createdAt, until],
  );
  return written(rows, createdAt);
}

/** The exception with this id, which nobody else can change until the transaction ends. */
export async function lockException(
  client: PoolClient,
  id: string,
  now: Date,
): Promise<StoredException | undefined> {
  const { rows } = await client.query<ExceptionRow>(
    `SELECT ${COLUMNS} FROM rule_exceptions WHERE id = $1 FOR UPDATE`,
    [id],
  );
  return rows[0] && fromRow(rows[0], now);
}

export interface ExceptionChange {
  reason?: string | undefined;
  until?: Date | undefined;
  /** Who ends it now. */
  endedBy?: string | undefined;
}

export async function changeException(
  client: PoolClient,
  id: string,
  { reason, until, endedBy }: ExceptionChange,
  now: Date,
): Promise<StoredException> {
  const { rows } = await client.query<ExceptionRow>(
    `UPDATE rule_exceptions
        SET reason = coalesce($2, reason), until = coalesce($3, until),
            ended_by = coalesce($4, ended_by),
            ended_at = CASE WHEN $4::text IS NULL THEN ended_at ELSE $5 END
      WHERE id = $1 RETURNING ${COLUMNS}`,
    [id, reason ?? null, until ?? null, endedBy ?? null, now],
  );
  return written(rows, now);
}

/** Ends those of a rule that is no more, and says how many they were. */
export async function endExceptionsOf(
  client: PoolClient,
  ruleId: string,
  endedBy: string,
  now: Date,
): Promise<number> {
  const { rowCount } = await client.query(
    `UPDATE rule_exceptions SET ended_by = $2, ended_at = $3
      WHERE lower(rule_id) = lower($1) AND ended_at IS NULL`,
    [ruleId, endedBy, now],
  );
  return rowCount ?? 0;
}

/** Adds what they left out, in the transaction that writes the alerts there were meanwhile. */
export async function countLeftOut(client: PoolClient, leftOut: readonly LeftOut[]): Promise<void> {
  await client.query(
    `UPDATE rule_exceptions AS x
        SET left_out = x.left_out + r.times, last_left_out = greatest(x.last_left_out, r.last)
       FROM jsonb_to_recordset($1::jsonb) AS r("exceptionId" uuid, times bigint, last timestamptz)
      WHERE x.id = r."exceptionId"`,
    [JSON.stringify(leftOut)],
  );
}
