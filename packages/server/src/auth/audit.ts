/**
 * Audit log of analyst actions (`audit_log`): sign-ins and failed sign-ins, lockouts,
 * sign-outs, alert triage, rule changes, ingest token changes and dashboard uploads.
 *
 * Rows are only inserted, never updated or deleted by the application. They are written in the
 * transaction that makes the change, so both commit together, and each one is sealed there (S41,
 * `records/links.ts`). Rows are ordered by `seq`, a database identity that increases
 * with every insert: several rows can share the same `at` millisecond (a failed sign-in and
 * the lockout it triggers), and their UUIDs carry no order within a millisecond (S6-17).
 */
import {
  DEFAULT_TENANT_ID,
  auditEntrySchema,
  type AuditAction,
  type AuditEntry,
  type Page,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { v7 as uuidv7 } from 'uuid';
import { SqlParams, whereClause } from '../db/sql.js';
import { SAYS, linkRow } from '../records/links.js';

export type Queryable = Pool | PoolClient;

export type JsonValue =
  string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

/** Where a request came from. */
export interface Origin {
  ip: string | null;
  /** The name of the key that was used, when it was a program (S41); null for a person. */
  key: string | null;
}

/** Who asks for something, and from where. */
export interface Asker {
  actor: string;
  origin: Origin;
}

export interface AuditRecord {
  /** Signed-in analyst; for a failed sign-in, the attempted user name. */
  actor: string | null;
  /** Null for what Ámbar does by itself. */
  origin: Origin | null;
  action: AuditAction;
  target?: string | null;
  details?: Record<string, JsonValue>;
}

/** With the key that it was done with, so that nobody takes a program for its owner. */
const detailsOf = ({ details = {}, origin }: AuditRecord): Record<string, JsonValue> =>
  origin?.key ? { ...details, key: origin.key } : details;

/** Attacker-chosen text (attempted user names) is cut before it is stored. */
export const MAX_AUDIT_TEXT = 256;

/** Only inside `withTransaction`, and with the change that it is about. */
export async function recordAudit(
  client: PoolClient,
  record: AuditRecord,
  at: Date = new Date(),
): Promise<void> {
  const id = uuidv7();
  const { rows } = await client.query<{ says: string }>(
    `INSERT INTO audit_log AS r (id, at, actor, action, target, ip, details)
     VALUES ($1, $2, $3, $4, $5, $6, $7)
     RETURNING ${SAYS.audit} AS says`,
    [
      id,
      at.toISOString(),
      record.actor?.slice(0, MAX_AUDIT_TEXT) ?? null,
      record.action,
      record.target?.slice(0, MAX_AUDIT_TEXT) ?? null,
      record.origin?.ip ?? null,
      JSON.stringify(detailsOf(record)),
    ],
  );
  linkRow(client, { kind: 'audit', id, says: rows[0]?.says ?? '' });
}

/** Keyset cursor of the audit log: base64url of the last row's `seq`. */
export function encodeAuditCursor(seq: string): string {
  return Buffer.from(seq, 'utf8').toString('base64url');
}

/** The `seq` in a cursor, or undefined when the server did not produce it. */
export function decodeAuditCursor(cursor: string): string | undefined {
  const seq = Buffer.from(cursor, 'base64url').toString('utf8');
  return /^[1-9]\d{0,18}$/.test(seq) ? seq : undefined;
}

export interface AuditFilter {
  actions?: readonly AuditAction[];
  /** `seq` of the last row already seen (from `decodeAuditCursor`). */
  afterSeq?: string;
  limit: number;
}

interface AuditRow {
  /** bigint, returned as text by pg. */
  seq: string;
  id: string;
  at: Date;
  actor: string | null;
  action: string;
  target: string | null;
  ip: string | null;
  details: unknown;
}

/** Newest first, in insertion order (`seq`), keyset-paginated. */
export async function listAudit(pool: Pool, filter: AuditFilter): Promise<Page<AuditEntry>> {
  const params = new SqlParams();
  // Those that the check of the records looks at (`records/check.ts`), and no other: an entry
  // written by hand with another tenant was in the page, and nothing said that it was not Ámbar's.
  const conditions: string[] = [`tenant_id = ${params.add(DEFAULT_TENANT_ID)}`];
  if (filter.actions) conditions.push(`action = ANY(${params.add(filter.actions)}::text[])`);
  if (filter.afterSeq !== undefined)
    conditions.push(`seq < ${params.add(filter.afterSeq)}::bigint`);
  const { rows } = await pool.query<AuditRow>(
    `SELECT seq, id, at, actor, action, target, host(ip) AS ip, details
       FROM audit_log
       ${whereClause(conditions)}
      ORDER BY seq DESC
      LIMIT ${params.add(filter.limit + 1)}`,
    params.values,
  );
  const page = rows.slice(0, filter.limit);
  const items = page.map((row) =>
    auditEntrySchema.parse({
      id: row.id,
      at: row.at.toISOString(),
      actor: row.actor,
      action: row.action,
      target: row.target,
      ip: row.ip,
      details: row.details,
    }),
  );
  const last = page.at(-1);
  return {
    items,
    nextCursor: rows.length > filter.limit && last ? encodeAuditCursor(last.seq) : null,
  };
}

export interface SignInsFrom {
  /** Accounts, and when the last of them came in. */
  people: number;
  lastAt: string;
}

/**
 * Who signed in from some addresses since then, so that nobody blocks the way in of their own
 * team without knowing it (S56-07). An address that nobody came from is not there.
 */
export async function signInsFrom(
  db: Queryable,
  addresses: readonly string[],
  since: Date,
): Promise<Map<string, SignInsFrom>> {
  if (addresses.length === 0) return new Map();
  const { rows } = await db.query<{ address: string; people: number; last_at: Date }>(
    `SELECT asked.address, count(DISTINCT actor)::int AS people, max(at) AS last_at
       FROM audit_log JOIN unnest($2::text[]) AS asked(address) ON ip = asked.address::inet
      WHERE tenant_id = $1 AND action = 'auth.login' AND at >= $3
      GROUP BY asked.address`,
    [DEFAULT_TENANT_ID, addresses, since],
  );
  return new Map(
    rows.map(({ address, people, last_at }) => [
      address,
      { people, lastAt: last_at.toISOString() },
    ]),
  );
}
