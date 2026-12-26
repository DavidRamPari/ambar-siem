/**
 * The destinations, what waits for each one and what went out (S34, ARCHITECTURE §8.15).
 * Credentials are sealed bytes here; only the notifier opens them.
 */
import {
  DEFAULT_TENANT_ID,
  DELIVERY_ERRORS,
  deliveryErrorSchema,
  destinationSchema,
  type DeliveryError,
  type DeliveryErrorCode,
  type Destination,
  type DestinationKind,
  type DestinationRules,
  type MessageLanguage,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { v7 as uuidv7 } from 'uuid';
import { toCount } from '../db/sql.js';
import { contentSchema, type Content } from './content.js';
import type { DeliveryFailure } from './failure.js';

type Queryable = Pool | PoolClient;

export interface StoredDestination {
  /** What everybody sees of it. */
  shown: Destination;
  credentials: Buffer;
  /** The last day whose summary was made. */
  summaryDay: string | null;
  failures: number;
}

interface DestinationRow {
  id: string;
  kind: string;
  name: string;
  settings: unknown;
  credentials: Buffer;
  host: string;
  language: string;
  rules: unknown;
  dashboard_url: string | null;
  enabled: boolean;
  summary_day: string | null;
  last_sent_at: Date | null;
  worked_at: Date | null;
  failing_since: Date | null;
  failures: number;
  error_code: string | null;
  error_status: number | null;
  error_at: Date | null;
  next_attempt_at: Date | null;
  created_at: Date;
  updated_at: Date;
  waiting: string;
}

const COLUMNS = `d.id, d.kind, d.name, d.settings, d.credentials, d.host, d.language, d.rules,
  d.dashboard_url, d.enabled, d.summary_day::text, d.last_sent_at, d.worked_at,
  d.failing_since, d.failures,
  d.error_code, d.error_status, d.error_at, d.next_attempt_at, d.created_at, d.updated_at,
  (SELECT count(*) FROM notices n
    WHERE n.tenant_id = d.tenant_id AND n.destination_id = d.id)
  -- What a message that waits has to tell; a summary is one thing, whatever it counts.
  + (SELECT COALESCE(sum(CASE WHEN m.content->>'kind' IN ('alerts', 'cases')
                              THEN (m.content->>'total')::int ELSE 1 END), 0)
       FROM messages m
      WHERE m.tenant_id = d.tenant_id AND m.destination_id = d.id AND m.sent_at IS NULL)
  AS waiting`;

function errorOf(row: DestinationRow): DeliveryError | null {
  if (row.error_code === null || row.error_at === null) return null;
  const code = DELIVERY_ERRORS.find((known) => known === row.error_code) ?? 'internal';
  return deliveryErrorSchema.parse({
    code,
    status: row.error_status,
    at: row.error_at.toISOString(),
  });
}

/** Undefined for one that another version wrote, with rules or settings that this one has not. */
function fromRow(row: DestinationRow): StoredDestination | undefined {
  const shown = destinationSchema.safeParse({
    id: row.id,
    kind: row.kind,
    name: row.name,
    settings: row.settings,
    host: row.host,
    language: row.language,
    rules: row.rules,
    dashboardUrl: row.dashboard_url,
    enabled: row.enabled,
    waiting: toCount(row.waiting),
    lastSentAt: row.last_sent_at?.toISOString() ?? null,
    proven: row.worked_at !== null,
    failingSince: row.failing_since?.toISOString() ?? null,
    error: errorOf(row),
    nextAttemptAt: row.next_attempt_at?.toISOString() ?? null,
    createdAt: row.created_at.toISOString(),
    updatedAt: row.updated_at.toISOString(),
  });
  if (!shown.success) return undefined;
  const { credentials, summary_day: summaryDay, failures } = row;
  return { shown: shown.data, credentials, summaryDay, failures };
}

/** All of them, by name, and how many there are that this version cannot read. */
export async function listDestinations(
  db: Queryable,
): Promise<{ items: StoredDestination[]; unreadable: number }> {
  const { rows } = await db.query<DestinationRow>(
    `SELECT ${COLUMNS} FROM destinations d WHERE d.tenant_id = $1 ORDER BY lower(d.name)`,
    [DEFAULT_TENANT_ID],
  );
  const items = rows.flatMap((row) => fromRow(row) ?? []);
  return { items, unreadable: rows.length - items.length };
}

export async function getDestination(
  db: Queryable,
  id: string,
): Promise<StoredDestination | undefined> {
  const { rows } = await db.query<DestinationRow>(
    `SELECT ${COLUMNS} FROM destinations d WHERE d.tenant_id = $1 AND d.id = $2`,
    [DEFAULT_TENANT_ID, id],
  );
  return rows[0] && fromRow(rows[0]);
}

export async function countDestinations(db: Queryable): Promise<number> {
  const { rows } = await db.query<{ count: string }>(
    'SELECT count(*) AS count FROM destinations WHERE tenant_id = $1',
    [DEFAULT_TENANT_ID],
  );
  return toCount(rows[0]?.count);
}

/** Whether another one has this name, whatever its capitals. */
export async function isNameTaken(db: Queryable, name: string, besides?: string): Promise<boolean> {
  const { rowCount } = await db.query(
    `SELECT 1 FROM destinations
      WHERE tenant_id = $1 AND lower(name) = lower($2) AND id IS DISTINCT FROM $3`,
    [DEFAULT_TENANT_ID, name, besides ?? null],
  );
  return rowCount !== 0;
}

/** What somebody writes of a destination. */
export interface WrittenDestination {
  name: string;
  settings: object;
  credentials: Buffer;
  host: string;
  language: MessageLanguage;
  rules: DestinationRules;
  dashboardUrl: string | null;
  enabled: boolean;
}

export async function insertDestination(
  db: Queryable,
  {
    id,
    kind,
    summaryDay,
    now,
  }: {
    id: string;
    kind: DestinationKind;
    summaryDay: string | null;
    now: Date;
  },
  written: WrittenDestination,
): Promise<void> {
  await db.query(
    `INSERT INTO destinations (tenant_id, id, kind, name, settings, credentials, host, language,
                               rules, dashboard_url, enabled, summary_day, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13)`,
    [
      DEFAULT_TENANT_ID,
      id,
      kind,
      written.name,
      JSON.stringify(written.settings),
      written.credentials,
      written.host,
      written.language,
      JSON.stringify(written.rules),
      written.dashboardUrl,
      written.enabled,
      summaryDay,
      now,
    ],
  );
}

/**
 * Writes a destination again. It is tried at once, with whatever failed before forgotten: what
 * somebody corrected should not wait for the mistakes of before. With another address, or other
 * credentials, that it worked before says nothing.
 */
export async function updateDestination(
  db: Queryable,
  id: string,
  written: WrittenDestination,
  { now, moved }: { now: Date; moved: boolean },
): Promise<void> {
  await db.query(
    `UPDATE destinations
        SET name = $3, settings = $4, credentials = $5, host = $6, language = $7, rules = $8,
            dashboard_url = $9, enabled = $10, updated_at = $11, failures = 0,
            failing_since = NULL, error_code = NULL, error_status = NULL, error_at = NULL,
            next_attempt_at = NULL, worked_at = CASE WHEN $12 THEN NULL ELSE worked_at END
      WHERE tenant_id = $1 AND id = $2`,
    [
      DEFAULT_TENANT_ID,
      id,
      written.name,
      JSON.stringify(written.settings),
      written.credentials,
      written.host,
      written.language,
      JSON.stringify(written.rules),
      written.dashboardUrl,
      written.enabled,
      now,
      moved,
    ],
  );
}

/** What waited for a destination is not told: somebody turned it off. */
export async function forgetWaiting(db: Queryable, id: string): Promise<void> {
  await db.query('DELETE FROM notices WHERE tenant_id = $1 AND destination_id = $2', [
    DEFAULT_TENANT_ID,
    id,
  ]);
  await db.query(
    'DELETE FROM messages WHERE tenant_id = $1 AND destination_id = $2 AND sent_at IS NULL',
    [DEFAULT_TENANT_ID, id],
  );
}

export async function deleteDestination(db: Queryable, id: string): Promise<boolean> {
  const { rowCount } = await db.query('DELETE FROM destinations WHERE tenant_id = $1 AND id = $2', [
    DEFAULT_TENANT_ID,
    id,
  ]);
  return rowCount === 1;
}

export interface FailingDestination {
  id: string;
  name: string;
  /** Since when it tells nothing because it cannot. */
  since: Date;
  /** Whether it passes by itself, as a service that is busy does; a wrong password does not. */
  passing: boolean;
}

/** What can be over the next time that it is tried, in a destination that worked before. */
const PASSING: readonly DeliveryErrorCode[] = ['unreachable', 'busy', 'failing'];

/** The destinations that are on and tell nothing. */
export async function failingDestinations(db: Queryable): Promise<FailingDestination[]> {
  const { rows } = await db.query<FailingDestination>(
    `SELECT id, name, failing_since AS since,
            worked_at IS NOT NULL AND error_code = ANY($2::text[]) AS passing
       FROM destinations
      WHERE tenant_id = $1 AND enabled AND failing_since IS NOT NULL ORDER BY id`,
    [DEFAULT_TENANT_ID, PASSING],
  );
  return rows;
}

// ---------------------------------------------------------------------------
// The work of the notifier
// ---------------------------------------------------------------------------

/**
 * A destination that nobody else works on until the transaction ends, or undefined. The lock is
 * the one that lets others write notices for it: making a long summary does not hold back the
 * alerts, whose transaction writes them.
 */
export async function lockDestination(
  client: PoolClient,
  id: string,
): Promise<StoredDestination | undefined> {
  const { rows } = await client.query<DestinationRow>(
    `SELECT ${COLUMNS} FROM destinations d
      WHERE d.tenant_id = $1 AND d.id = $2 FOR NO KEY UPDATE OF d SKIP LOCKED`,
    [DEFAULT_TENANT_ID, id],
  );
  return rows[0] && fromRow(rows[0]);
}

export interface Waiting {
  /** When the first of those that can be told began to wait. */
  oldest: Date | null;
  /** The same, of those that are about a critical alert. */
  critical: Date | null;
}

/** How long what can be told now has waited. */
export async function readWaiting(
  client: PoolClient,
  id: string,
  working: boolean,
): Promise<Waiting> {
  const { rows } = await client.query<Waiting>(
    `SELECT min(n.created_at) AS oldest,
            min(n.created_at) FILTER (WHERE a.level = 'critical') AS critical
       FROM notices n LEFT JOIN alerts a ON n.subject = 'alert' AND a.id = n.subject_id
      WHERE n.tenant_id = $1 AND n.destination_id = $2 AND (NOT n.held OR $3)`,
    [DEFAULT_TENANT_ID, id, working],
  );
  return rows[0] ?? { oldest: null, critical: null };
}

/** Takes what can be told now out of the queue. */
export async function takeWaiting(
  client: PoolClient,
  id: string,
  working: boolean,
): Promise<{ alerts: string[]; caseEntries: string[] }> {
  const { rows } = await client.query<{ subject_id: string; subject: string }>(
    `DELETE FROM notices
      WHERE tenant_id = $1 AND destination_id = $2 AND (NOT held OR $3)
      RETURNING subject_id, subject`,
    [DEFAULT_TENANT_ID, id, working],
  );
  const of = (subject: string) =>
    rows.filter((row) => row.subject === subject).map((row) => row.subject_id);
  return { alerts: of('alert'), caseEntries: of('case') };
}

export async function insertMessage(
  client: PoolClient,
  destinationId: string,
  content: Content,
  now: Date,
): Promise<void> {
  await client.query(
    `INSERT INTO messages (tenant_id, id, destination_id, content, created_at)
     VALUES ($1, $2, $3, $4, $5)`,
    [DEFAULT_TENANT_ID, uuidv7(), destinationId, JSON.stringify(content), now],
  );
}

/** The day of the last summary, whose turn does not come again; null for none. */
export async function noteSummary(
  client: PoolClient,
  id: string,
  day: string | null,
): Promise<void> {
  await client.query('UPDATE destinations SET summary_day = $3 WHERE tenant_id = $1 AND id = $2', [
    DEFAULT_TENANT_ID,
    id,
    day,
  ]);
}

export interface StoredMessage {
  id: string;
  /** Null for one that another version wrote. */
  content: Content | null;
  refusals: number;
  createdAt: Date;
  sentAt: Date | null;
}

interface MessageRow {
  id: string;
  content: unknown;
  refusals: number;
  created_at: Date;
  sent_at: Date | null;
}

const messageFromRow = (row: MessageRow): StoredMessage => ({
  id: row.id,
  content: contentSchema.safeParse(row.content).data ?? null,
  refusals: row.refusals,
  createdAt: row.created_at,
  sentAt: row.sent_at,
});

/** The first message that has not gone out. */
export async function nextMessage(
  client: PoolClient,
  destinationId: string,
): Promise<StoredMessage | undefined> {
  const { rows } = await client.query<MessageRow>(
    `SELECT id, content, refusals, created_at, sent_at FROM messages
      WHERE tenant_id = $1 AND destination_id = $2 AND sent_at IS NULL ORDER BY seq LIMIT 1`,
    [DEFAULT_TENANT_ID, destinationId],
  );
  return rows[0] && messageFromRow(rows[0]);
}

/** The last messages, the newest first. */
export async function lastMessages(
  db: Queryable,
  destinationId: string,
  limit: number,
): Promise<StoredMessage[]> {
  const { rows } = await db.query<MessageRow>(
    `SELECT id, content, refusals, created_at, sent_at FROM messages
      WHERE tenant_id = $1 AND destination_id = $2 ORDER BY seq DESC LIMIT $3`,
    [DEFAULT_TENANT_ID, destinationId, limit],
  );
  return rows.map(messageFromRow);
}

/** Nobody tries this destination before `until`. */
export async function holdUntil(db: Queryable, id: string, until: Date): Promise<void> {
  await db.query('UPDATE destinations SET next_attempt_at = $3 WHERE tenant_id = $1 AND id = $2', [
    DEFAULT_TENANT_ID,
    id,
    until,
  ]);
}

/**
 * What a test found (S54): that it works, and then what waits for the next attempt does not have
 * to, or that it does not. It is not a message, so it does not count as the last one that went out.
 */
export async function noteTest(
  db: Queryable,
  id: string,
  failure: DeliveryFailure | null,
  at: Date,
): Promise<void> {
  await db.query(
    failure === null
      ? `UPDATE destinations
            SET worked_at = $3, next_attempt_at = NULL, failures = 0, failing_since = NULL,
                error_code = NULL, error_status = NULL, error_at = NULL
          WHERE tenant_id = $1 AND id = $2`
      : `UPDATE destinations
            SET failing_since = COALESCE(failing_since, $3), error_code = $4, error_status = $5,
                error_at = $3
          WHERE tenant_id = $1 AND id = $2`,
    [DEFAULT_TENANT_ID, id, at, ...(failure === null ? [] : [failure.code, failure.status])],
  );
}

export async function noteSent(
  client: PoolClient,
  destinationId: string,
  messageId: string,
  { at, nextAttemptAt }: { at: Date; nextAttemptAt: Date },
): Promise<void> {
  await client.query('UPDATE messages SET sent_at = $3 WHERE tenant_id = $1 AND id = $2', [
    DEFAULT_TENANT_ID,
    messageId,
    at,
  ]);
  await client.query(
    `UPDATE destinations
        SET last_sent_at = $3, worked_at = $3, next_attempt_at = $4, failures = 0,
            failing_since = NULL, error_code = NULL, error_status = NULL, error_at = NULL
      WHERE tenant_id = $1 AND id = $2`,
    [DEFAULT_TENANT_ID, destinationId, at, nextAttemptAt],
  );
}

export async function noteFailure(
  client: PoolClient,
  destinationId: string,
  messageId: string,
  { code, status }: DeliveryFailure,
  { at, nextAttemptAt }: { at: Date; nextAttemptAt: Date },
): Promise<void> {
  if (code === 'refused') {
    await client.query(
      'UPDATE messages SET refusals = refusals + 1 WHERE tenant_id = $1 AND id = $2',
      [DEFAULT_TENANT_ID, messageId],
    );
  }
  await client.query(
    `UPDATE destinations
        SET failures = failures + 1, failing_since = COALESCE(failing_since, $3), error_code = $4,
            error_status = $5, error_at = $3, next_attempt_at = $6
      WHERE tenant_id = $1 AND id = $2`,
    [DEFAULT_TENANT_ID, destinationId, at, code, status, nextAttemptAt],
  );
}

/** Forgets the messages that went out before `before`. */
export async function forgetSent(db: Queryable, before: Date): Promise<void> {
  await db.query('DELETE FROM messages WHERE sent_at < $1', [before]);
}
