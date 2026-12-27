/**
 * The actions, and each time that somebody asked for one (S36, ARCHITECTURE §8.16). The address
 * of an action and its key are sealed bytes here; only the responder opens them.
 */
import {
  DEFAULT_TENANT_ID,
  RUN_ERRORS,
  actionRunSchema,
  actionSchema,
  type Action,
  type ActionApprovers,
  type ActionRun,
  type ActionTarget,
  type EntityKind,
  type RunError,
  type RunState,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { toCount } from '../db/sql.js';
import type { DeliveryFailure } from '../notify/failure.js';

type Queryable = Pool | PoolClient;

// ---------------------------------------------------------------------------
// The actions
// ---------------------------------------------------------------------------

export interface StoredAction {
  /** What everybody sees of it. */
  shown: Action;
  credentials: Buffer;
  /** Another one after each change. */
  version: number;
}

interface ActionRow {
  id: string;
  name: string;
  description: string;
  target: string;
  approvers: string;
  credentials: Buffer;
  host: string;
  enabled: boolean;
  version: number;
  created_at: Date;
  updated_at: Date;
  run_at: Date | null;
  run_state: string | null;
}

const SELECT_ACTION = `
  SELECT a.id, a.name, a.description, a.target, a.approvers, a.credentials, a.host, a.enabled,
         a.version, a.created_at, a.updated_at, r.decided_at AS run_at, r.state AS run_state
    FROM actions a
    LEFT JOIN LATERAL (
      SELECT decided_at, state FROM action_runs
       WHERE tenant_id = a.tenant_id AND action_id = a.id AND state IN ('sending', 'done', 'failed')
       ORDER BY decided_at DESC LIMIT 1
    ) r ON true
   WHERE a.tenant_id = $1`;

const actionFromRow = (row: ActionRow): StoredAction => ({
  shown: actionSchema.parse({
    id: row.id,
    name: row.name,
    description: row.description,
    target: row.target,
    approvers: row.approvers,
    enabled: row.enabled,
    host: row.host,
    lastRun: row.run_at === null ? null : { at: row.run_at.toISOString(), state: row.run_state },
    createdAt: row.created_at.toISOString(),
    updatedAt: row.updated_at.toISOString(),
  }),
  credentials: row.credentials,
  version: row.version,
});

/** All of them, by name. */
export async function listActions(db: Queryable): Promise<StoredAction[]> {
  const { rows } = await db.query<ActionRow>(`${SELECT_ACTION} ORDER BY lower(a.name)`, [
    DEFAULT_TENANT_ID,
  ]);
  return rows.map(actionFromRow);
}

export async function getAction(db: Queryable, id: string): Promise<StoredAction | undefined> {
  const { rows } = await db.query<ActionRow>(`${SELECT_ACTION} AND a.id = $2`, [
    DEFAULT_TENANT_ID,
    id,
  ]);
  return rows[0] && actionFromRow(rows[0]);
}

export async function countActions(client: PoolClient): Promise<number> {
  const { rows } = await client.query<{ count: string }>(
    'SELECT count(*) AS count FROM actions WHERE tenant_id = $1',
    [DEFAULT_TENANT_ID],
  );
  return toCount(rows[0]?.count);
}

/** Whether another one has this name, whatever its capitals. */
export async function isActionNameTaken(
  client: PoolClient,
  name: string,
  besides?: string,
): Promise<boolean> {
  const { rowCount } = await client.query(
    `SELECT 1 FROM actions
      WHERE tenant_id = $1 AND lower(name) = lower($2) AND id IS DISTINCT FROM $3`,
    [DEFAULT_TENANT_ID, name, besides ?? null],
  );
  return rowCount !== 0;
}

/** What somebody writes of an action. */
export interface WrittenAction {
  name: string;
  description: string;
  target: EntityKind;
  approvers: ActionApprovers;
  credentials: Buffer;
  host: string;
  enabled: boolean;
}

export async function insertAction(
  client: PoolClient,
  id: string,
  action: WrittenAction,
  now: Date,
): Promise<void> {
  const { name, description, target, approvers, credentials, host, enabled } = action;
  await client.query(
    `INSERT INTO actions (tenant_id, id, name, description, target, approvers, credentials, host,
                          enabled, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)`,
    [DEFAULT_TENANT_ID, id, name, description, target, approvers, credentials, host, enabled, now],
  );
}

/** Writes an action again. What was asked for before is no longer this one. */
export async function updateAction(
  client: PoolClient,
  id: string,
  action: WrittenAction,
  now: Date,
): Promise<void> {
  const { name, description, target, approvers, credentials, host, enabled } = action;
  await client.query(
    `UPDATE actions
        SET name = $3, description = $4, target = $5, approvers = $6, credentials = $7, host = $8,
            enabled = $9, updated_at = $10, version = version + 1
      WHERE tenant_id = $1 AND id = $2`,
    [DEFAULT_TENANT_ID, id, name, description, target, approvers, credentials, host, enabled, now],
  );
}

export async function deleteAction(client: PoolClient, id: string): Promise<boolean> {
  const { rowCount } = await client.query('DELETE FROM actions WHERE tenant_id = $1 AND id = $2', [
    DEFAULT_TENANT_ID,
    id,
  ]);
  return rowCount === 1;
}

// ---------------------------------------------------------------------------
// Each time that somebody asked for one
// ---------------------------------------------------------------------------

/** All that is stored of one, but for what depends on the case and on the inventory. */
export type StoredRun = Omit<ActionRun, 'named' | 'about' | 'signedIn'> & {
  caseId: string;
  actionVersion: number;
  /** The account of whoever asked. */
  askedById: string;
  body: string | null;
  attempts: number;
  /** When it is to be sent, while it is. */
  nextAttemptAt: Date | null;
};

interface RunRow {
  id: string;
  case_id: string;
  action_id: string | null;
  action_version: number;
  action: object;
  target_kind: string;
  target: string;
  reason: string;
  state: string;
  asked_at: Date;
  asked_by: string;
  asked_by_id: string;
  expires_at: Date;
  decided_at: Date | null;
  decided_by: string | null;
  note: string | null;
  body: string | null;
  attempts: number;
  next_attempt_at: Date | null;
  error_code: string | null;
  error_status: number | null;
  error_at: Date | null;
  ended_at: Date | null;
}

const RUN_COLUMNS = `r.id, r.case_id, r.action_id, r.action_version, r.action, r.target_kind,
  r.target, r.reason, r.state, r.asked_at, r.asked_by, r.asked_by_id, r.expires_at, r.decided_at,
  r.decided_by, r.note, r.body, r.attempts, r.next_attempt_at, r.error_code, r.error_status, r.error_at, r.ended_at`;

const storedRunSchema = actionRunSchema.omit({ named: true, about: true, signedIn: true });

function errorOf({ error_code, error_status: status, error_at }: RunRow): RunError | null {
  if (error_code === null || error_at === null) return null;
  const code = RUN_ERRORS.find((known) => known === error_code) ?? 'internal';
  return { code, status, at: error_at.toISOString() };
}

const runFromRow = (row: RunRow): StoredRun => ({
  ...storedRunSchema.parse({
    id: row.id,
    action: { ...row.action, id: row.action_id },
    target: { kind: row.target_kind, name: row.target },
    reason: row.reason,
    state: row.state,
    askedAt: row.asked_at.toISOString(),
    askedBy: row.asked_by,
    expiresAt: row.expires_at.toISOString(),
    decidedAt: row.decided_at?.toISOString() ?? null,
    decidedBy: row.decided_by,
    note: row.note,
    endedAt: row.ended_at?.toISOString() ?? null,
    error: errorOf(row),
  }),
  caseId: row.case_id,
  actionVersion: row.action_version,
  askedById: row.asked_by_id,
  body: row.body,
  attempts: row.attempts,
  nextAttemptAt: row.next_attempt_at,
});

/** Those of a case, the last one first. */
export async function runsOfCase(db: Queryable, caseId: string): Promise<StoredRun[]> {
  const { rows } = await db.query<RunRow>(
    `SELECT ${RUN_COLUMNS} FROM action_runs r
      WHERE r.tenant_id = $1 AND r.case_id = $2 ORDER BY r.seq DESC`,
    [DEFAULT_TENANT_ID, caseId],
  );
  return rows.map(runFromRow);
}

export interface NewRun {
  id: string;
  caseId: string;
  action: StoredAction;
  target: ActionTarget;
  reason: string;
  by: { id: string; username: string };
  now: Date;
  expiresAt: Date;
}

export async function insertRun(client: PoolClient, run: NewRun): Promise<void> {
  const { name, description, host, approvers, id: actionId } = run.action.shown;
  await client.query(
    `INSERT INTO action_runs (tenant_id, id, case_id, action_id, action_version, action,
                              target_kind, target, reason, asked_at, asked_by, asked_by_id,
                              expires_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
    [
      DEFAULT_TENANT_ID,
      run.id,
      run.caseId,
      actionId,
      run.action.version,
      JSON.stringify({ name, description, host, approvers }),
      run.target.kind,
      run.target.name,
      run.reason,
      run.now,
      run.by.username,
      run.by.id,
      run.expiresAt,
    ],
  );
}

/** One that nobody else decides on or sends until the transaction ends. */
export async function lockRun(
  client: PoolClient,
  id: string,
  { caseId, skipLocked = false }: { caseId?: string; skipLocked?: boolean } = {},
): Promise<StoredRun | undefined> {
  const { rows } = await client.query<RunRow>(
    `SELECT ${RUN_COLUMNS} FROM action_runs r
      WHERE r.tenant_id = $1 AND r.id = $2 AND ($3::uuid IS NULL OR r.case_id = $3)
        FOR UPDATE ${skipLocked ? 'SKIP LOCKED' : ''}`,
    [DEFAULT_TENANT_ID, id, caseId ?? null],
  );
  return rows[0] && runFromRow(rows[0]);
}

/** Somebody said yes: this is what is sent. */
export async function approveRun(
  client: PoolClient,
  id: string,
  { by, now, body }: { by: string; now: Date; body: string },
): Promise<void> {
  await client.query(
    `UPDATE action_runs
        SET state = 'sending', decided_at = $3, decided_by = $4, body = $5, next_attempt_at = $3
      WHERE tenant_id = $1 AND id = $2`,
    [DEFAULT_TENANT_ID, id, now, by, body],
  );
}

/** Somebody said no, or closed the case. */
export async function rejectRun(
  client: PoolClient,
  id: string,
  { by, now, note }: { by: string; now: Date; note: string | null },
): Promise<void> {
  await client.query(
    `UPDATE action_runs
        SET state = 'rejected', decided_at = $3, decided_by = $4, note = $5, ended_at = $3
      WHERE tenant_id = $1 AND id = $2`,
    [DEFAULT_TENANT_ID, id, now, by, note],
  );
}

/** What there is to do now: what nobody approved in time, and what is to be sent. */
export async function dueRuns(db: Queryable, now: Date): Promise<{ id: string; caseId: string }[]> {
  const { rows } = await db.query<{ id: string; case_id: string }>(
    `SELECT id, case_id FROM action_runs
      WHERE tenant_id = $1
        AND ((state = 'waiting' AND expires_at <= $2) OR (state = 'sending' AND next_attempt_at <= $2))
      ORDER BY seq LIMIT 100`,
    [DEFAULT_TENANT_ID, now],
  );
  return rows.map(({ id, case_id: caseId }) => ({ id, caseId }));
}

/** It is being tried once more, and nobody else tries it before `until`. */
export async function noteAttempt(client: PoolClient, id: string, until: Date): Promise<void> {
  await client.query(
    `UPDATE action_runs SET attempts = attempts + 1, next_attempt_at = $3
      WHERE tenant_id = $1 AND id = $2`,
    [DEFAULT_TENANT_ID, id, until],
  );
}

/** It did not go out, and is tried again at `nextAttemptAt`. */
export async function noteRunFailure(
  client: PoolClient,
  id: string,
  { code, status }: DeliveryFailure,
  { at, nextAttemptAt }: { at: Date; nextAttemptAt: Date },
): Promise<void> {
  await client.query(
    `UPDATE action_runs
        SET error_code = $3, error_status = $4, error_at = $5, next_attempt_at = $6
      WHERE tenant_id = $1 AND id = $2`,
    [DEFAULT_TENANT_ID, id, code, status, at, nextAttemptAt],
  );
}

/** How it ended. `failure` is why it was given up. */
export async function endRun(
  client: PoolClient,
  id: string,
  state: Extract<RunState, 'done' | 'failed' | 'expired'>,
  now: Date,
  failure: Pick<RunError, 'code' | 'status'> | null,
): Promise<void> {
  await client.query(
    `UPDATE action_runs
        SET state = $3, ended_at = $4, next_attempt_at = NULL, error_code = $5, error_status = $6,
            error_at = CASE WHEN $5::text IS NULL THEN NULL ELSE $4::timestamptz END
      WHERE tenant_id = $1 AND id = $2`,
    [DEFAULT_TENANT_ID, id, state, now, failure?.code ?? null, failure?.status ?? null],
  );
}
