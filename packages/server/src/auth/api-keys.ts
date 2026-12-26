/**
 * Keys with which a program asks the API in the name of an account (S41, ARCHITECTURE §12.2).
 *
 * A key is `amb_` and 32 random bytes in base64url. Only its SHA-256 is kept, as with the tokens
 * of ingestion: it is shown once. It works while its account can sign in with the password that it
 * had when the key was made, never does more than the account can, and always ends.
 */
import { createHash, randomBytes } from 'node:crypto';
import {
  DEFAULT_TENANT_ID,
  MAX_KEYS_PER_ACCOUNT,
  ROLES,
  apiKeySchema,
  type ApiKey,
  type ApiKeyCreateBody,
  type KeyEnding,
  type Role,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { v7 as uuidv7 } from 'uuid';
import type { Queryable } from './audit.js';
import type { Session, SessionAccount } from './sessions.js';

const SECRET_PREFIX = 'amb_';
/** Of the secret that is kept to be shown (`amb_` and 8 more: 48 of 256 bits). */
const DISPLAY_PREFIX_LENGTH = 12;
/** `last_used_at` is written once a minute at most. */
const TOUCH_INTERVAL_MS = 60_000;
/** How long one that ended is still in the lists. */
const ENDED_DAYS = 30;
const MAX_LISTED = 500;
const DAY_MS = 24 * 60 * 60_000;

const hashOf = (secret: string): Buffer => createHash('sha256').update(secret, 'utf8').digest();

/** Why a key `k` of the account `a` does not work, or null. */
const ENDED = `CASE
  WHEN k.revoked_at IS NOT NULL THEN 'revoked'
  WHEN k.expires_at <= now() THEN 'expired'
  WHEN a.disabled_at IS NOT NULL THEN 'disabled'
  WHEN k.password_version <> a.password_version THEN 'password'
END`;
const KEYS = `api_keys k JOIN accounts a ON a.tenant_id = k.tenant_id AND a.id = k.account_id`;
const COLUMNS = `k.id, k.name, k.prefix, a.username, k.role, k.created_at, k.expires_at,
  k.last_used_at, ${ENDED} AS ended`;

interface KeyRow {
  id: string;
  name: string;
  prefix: string;
  username: string;
  role: string;
  created_at: Date;
  expires_at: Date;
  last_used_at: Date | null;
  ended: string | null;
}

const keyFromRow = (row: KeyRow): ApiKey =>
  apiKeySchema.parse({
    id: row.id,
    name: row.name,
    prefix: row.prefix,
    username: row.username,
    role: row.role,
    createdAt: row.created_at.toISOString(),
    expiresAt: row.expires_at.toISOString(),
    lastUsedAt: row.last_used_at?.toISOString() ?? null,
    ended: row.ended,
  });

/** Those of one account, or of everybody. */
export async function listKeys(pool: Pool, accountId: string | null): Promise<ApiKey[]> {
  const { rows } = await pool.query<KeyRow>(
    `SELECT ${COLUMNS} FROM ${KEYS}
      WHERE k.tenant_id = $1 AND ($2::uuid IS NULL OR k.account_id = $2)
        AND coalesce(k.revoked_at, k.expires_at) > now() - $3 * interval '1 day'
      ORDER BY k.created_at DESC, k.id DESC LIMIT $4`,
    [DEFAULT_TENANT_ID, accountId, ENDED_DAYS, MAX_LISTED],
  );
  return rows.map(keyFromRow);
}

/** Null when the account has as many as it can. */
export async function createKey(
  client: PoolClient,
  account: { id: string; passwordVersion: number },
  { name, role, days }: Omit<ApiKeyCreateBody, 'password'>,
): Promise<{ key: ApiKey; secret: string } | null> {
  // Whoever makes two at once waits for the first one.
  await client.query('SELECT FROM accounts WHERE tenant_id = $1 AND id = $2 FOR UPDATE', [
    DEFAULT_TENANT_ID,
    account.id,
  ]);
  const { rows: working } = await client.query(
    `SELECT FROM ${KEYS} WHERE k.tenant_id = $1 AND k.account_id = $2 AND ${ENDED} IS NULL`,
    [DEFAULT_TENANT_ID, account.id],
  );
  if (working.length >= MAX_KEYS_PER_ACCOUNT) return null;
  const secret = SECRET_PREFIX + randomBytes(32).toString('base64url');
  const id = uuidv7();
  const now = new Date();
  await client.query(
    `INSERT INTO api_keys (tenant_id, id, account_id, name, key_hash, prefix, role,
                           password_version, created_at, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
    [
      DEFAULT_TENANT_ID,
      id,
      account.id,
      name,
      hashOf(secret),
      secret.slice(0, DISPLAY_PREFIX_LENGTH),
      role,
      account.passwordVersion,
      now,
      new Date(now.getTime() + days * DAY_MS),
    ],
  );
  const key = await readKey(client, id);
  if (key === undefined) throw new Error('the key was not stored');
  return { key, secret };
}

async function readKey(client: PoolClient, id: string): Promise<ApiKey | undefined> {
  const { rows } = await client.query<KeyRow>(
    `SELECT ${COLUMNS} FROM ${KEYS} WHERE k.tenant_id = $1 AND k.id = $2`,
    [DEFAULT_TENANT_ID, id],
  );
  return rows[0] && keyFromRow(rows[0]);
}

/**
 * Ends a key, of `accountId` or of anybody. `changed` says whether it was working until now, and
 * `idHash` which streams are its own. Undefined when there is none.
 */
export async function revokeKey(
  client: PoolClient,
  id: string,
  accountId: string | null,
): Promise<{ key: ApiKey; changed: boolean; idHash: Buffer } | undefined> {
  const { rows } = await client.query<{ key_hash: Buffer; ended: string | null }>(
    `SELECT k.key_hash, ${ENDED} AS ended FROM ${KEYS}
      WHERE k.tenant_id = $1 AND k.id = $2 AND ($3::uuid IS NULL OR k.account_id = $3)
        FOR UPDATE OF k`,
    [DEFAULT_TENANT_ID, id, accountId],
  );
  const [found] = rows;
  if (found === undefined) return undefined;
  const changed = found.ended === null;
  if (changed) {
    await client.query('UPDATE api_keys SET revoked_at = now() WHERE tenant_id = $1 AND id = $2', [
      DEFAULT_TENANT_ID,
      id,
    ]);
  }
  const key = await readKey(client, id);
  return key && { key, changed, idHash: found.key_hash };
}

/** Ends those of an account that work. */
export async function endKeys(client: Queryable, accountId: string): Promise<void> {
  await client.query(
    `UPDATE api_keys SET revoked_at = now()
      WHERE tenant_id = $1 AND account_id = $2 AND revoked_at IS NULL AND expires_at > now()`,
    [DEFAULT_TENANT_ID, accountId],
  );
}

/** Which of these work now, by the hash of each one. */
export async function workingAmong(pool: Pool, idHashes: readonly Buffer[]): Promise<Buffer[]> {
  const { rows } = await pool.query<{ key_hash: Buffer }>(
    `SELECT k.key_hash FROM ${KEYS} WHERE k.key_hash = ANY($1::bytea[]) AND ${ENDED} IS NULL`,
    [idHashes],
  );
  return rows.map(({ key_hash }) => key_hash);
}

/** The key of a request: what it says of itself, and what its account can do with it. */
export interface KeyInUse {
  id: string;
  name: string;
  session: Session;
}

/** The key that an `Authorization` header has. Any other header is for somebody else. */
export function keyIn(header: string | undefined): string | undefined {
  return /^Bearer (amb_\S{1,200})$/i.exec(header ?? '')?.[1];
}

/** The one with this secret; why it does not work, when it did; or undefined. */
export async function findKey(
  pool: Pool,
  secret: string,
): Promise<KeyInUse | KeyEnding | undefined> {
  if (!/^amb_[A-Za-z0-9_-]{43}$/.test(secret)) return undefined;
  const idHash = hashOf(secret);
  const { rows } = await pool.query<{
    id: string;
    name: string;
    key_role: Role;
    ended: KeyEnding | null;
    created_at: Date;
    expires_at: Date;
    account: SessionAccount;
  }>(
    `WITH found AS (
       SELECT k.tenant_id, k.id, k.name, k.role AS key_role, ${ENDED} AS ended, k.last_used_at,
              k.created_at, k.expires_at,
              jsonb_build_object('id', a.id, 'username', a.username, 'name', a.name,
                'role', a.role, 'origin', a.origin, 'secondFactor', a.second_factor IS NOT NULL,
                'temporaryPassword', a.temporary_until IS NOT NULL) AS account
         FROM ${KEYS} WHERE k.key_hash = $1
     ), touched AS (
       UPDATE api_keys k SET last_used_at = now()
         FROM found
        WHERE k.tenant_id = found.tenant_id AND k.id = found.id AND found.ended IS NULL
          AND (found.last_used_at IS NULL
               OR found.last_used_at < now() - $2::double precision * interval '1 millisecond')
     )
     SELECT id, name, key_role, ended, created_at, expires_at, account FROM found`,
    [idHash, TOUCH_INTERVAL_MS],
  );
  const [row] = rows;
  if (row === undefined) return undefined;
  if (row.ended !== null) return row.ended;
  const { id, name, key_role: role, account } = row;
  return {
    id,
    name,
    session: {
      idHash,
      account: { ...account, role: lesser(account.role, role) },
      createdAt: row.created_at,
      expiresAt: row.expires_at,
    },
  };
}

const lesser = (a: Role, b: Role): Role => (ROLES.indexOf(a) < ROLES.indexOf(b) ? a : b);
