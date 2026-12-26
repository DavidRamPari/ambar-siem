/**
 * The passkeys of the accounts (S40, ARCHITECTURE §8.21): the public half of each one, with which
 * nobody signs in. One is good while its account can sign in with the password that it had when
 * the passkey was made, like a session and a key.
 */
import {
  DEFAULT_TENANT_ID,
  MAX_PASSKEYS_PER_ACCOUNT,
  passkeyAlgorithmSchema,
  passkeySchema,
  type AccountConflict,
  type Passkey,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { v7 as uuidv7 } from 'uuid';
import type { Queryable } from './audit.js';
import type { NewPasskey } from './webauthn.js';

const PASSKEYS = `passkeys p JOIN accounts a ON a.tenant_id = p.tenant_id AND a.id = p.account_id
  AND a.password_version = p.password_version`;

interface PasskeyRow {
  id: string;
  name: string;
  origin: string;
  synced: boolean;
  created_at: Date;
  last_used_at: Date | null;
}

const passkeyFromRow = (row: PasskeyRow): Passkey =>
  passkeySchema.parse({
    id: row.id,
    name: row.name,
    origin: row.origin,
    synced: row.synced,
    createdAt: row.created_at.toISOString(),
    lastUsedAt: row.last_used_at?.toISOString() ?? null,
  });

/** Those of an account, the newest first. */
export async function listPasskeys(db: Queryable, accountId: string): Promise<Passkey[]> {
  const { rows } = await db.query<PasskeyRow>(
    `SELECT p.id, p.name, p.origin, p.synced, p.created_at, p.last_used_at FROM ${PASSKEYS}
      WHERE p.tenant_id = $1 AND p.account_id = $2
      ORDER BY p.created_at DESC, p.id DESC`,
    [DEFAULT_TENANT_ID, accountId],
  );
  return rows.map(passkeyFromRow);
}

/** How the browser calls those of an account. */
export async function credentialsOf(db: Queryable, accountId: string): Promise<Buffer[]> {
  const { rows } = await db.query<{ credential_id: Buffer }>(
    `SELECT p.credential_id FROM ${PASSKEYS} WHERE p.tenant_id = $1 AND p.account_id = $2`,
    [DEFAULT_TENANT_ID, accountId],
  );
  return rows.map((row) => row.credential_id);
}

/** Whether the sign-in page has to offer it: nobody in this installation may have one. */
export async function hasPasskeys(db: Queryable): Promise<boolean> {
  const { rows } = await db.query<{ found: boolean }>(
    'SELECT EXISTS (SELECT 1 FROM passkeys WHERE tenant_id = $1) AS found',
    [DEFAULT_TENANT_ID],
  );
  return rows[0]?.found === true;
}

export async function createPasskey(
  client: PoolClient,
  account: { id: string; passwordVersion: number },
  name: string,
  made: NewPasskey,
): Promise<
  | { ok: true; passkey: Passkey }
  | { ok: false; reason: Extract<AccountConflict, 'too-many-passkeys' | 'passkey-taken'> }
> {
  // Whoever makes two at once waits for the first one.
  await client.query('SELECT FROM accounts WHERE tenant_id = $1 AND id = $2 FOR UPDATE', [
    DEFAULT_TENANT_ID,
    account.id,
  ]);
  if ((await listPasskeys(client, account.id)).length >= MAX_PASSKEYS_PER_ACCOUNT) {
    return { ok: false, reason: 'too-many-passkeys' };
  }
  const { rows } = await client.query<PasskeyRow>(
    `INSERT INTO passkeys (tenant_id, id, account_id, name, credential_id, public_key, algorithm,
                           origin, sign_count, synced, password_version)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
     ON CONFLICT (credential_id) DO NOTHING
     RETURNING id, name, origin, synced, created_at, last_used_at`,
    [
      DEFAULT_TENANT_ID,
      uuidv7(),
      account.id,
      name,
      made.credentialId,
      made.publicKey,
      made.algorithm,
      made.origin,
      made.signCount,
      made.synced,
      account.passwordVersion,
    ],
  );
  const [row] = rows;
  return row === undefined
    ? { ok: false, reason: 'passkey-taken' }
    : { ok: true, passkey: passkeyFromRow(row) };
}

/** Its name, or undefined when the account has none with this id. */
export async function removePasskey(
  client: Queryable,
  id: string,
  accountId: string,
): Promise<string | undefined> {
  const { rows } = await client.query<{ name: string }>(
    `DELETE FROM passkeys WHERE tenant_id = $1 AND id = $2 AND account_id = $3 RETURNING name`,
    [DEFAULT_TENANT_ID, id, accountId],
  );
  return rows[0]?.name;
}

/** Removes all of those of an account. */
export async function removePasskeys(client: Queryable, accountId: string): Promise<void> {
  await client.query('DELETE FROM passkeys WHERE tenant_id = $1 AND account_id = $2', [
    DEFAULT_TENANT_ID,
    accountId,
  ]);
}

/** One that somebody signs in with, and what opens. */
export interface PasskeyInUse extends Pick<
  NewPasskey,
  'publicKey' | 'algorithm' | 'origin' | 'signCount'
> {
  id: string;
  name: string;
  account: { id: string; username: string; passwordVersion: number; disabled: boolean };
}

export async function findPasskey(
  pool: Pool,
  credentialId: Buffer,
): Promise<PasskeyInUse | undefined> {
  const { rows } = await pool.query<{
    id: string;
    name: string;
    public_key: Buffer;
    algorithm: number;
    origin: string;
    sign_count: string;
    account_id: string;
    username: string;
    password_version: number;
    disabled: boolean;
  }>(
    `SELECT p.id, p.name, p.public_key, p.algorithm, p.origin, p.sign_count, a.id AS account_id,
            a.username, a.password_version, a.disabled_at IS NOT NULL AS disabled
       FROM ${PASSKEYS} WHERE p.credential_id = $1`,
    [credentialId],
  );
  const [row] = rows;
  return (
    row && {
      id: row.id,
      name: row.name,
      publicKey: row.public_key,
      algorithm: passkeyAlgorithmSchema.parse(row.algorithm),
      origin: row.origin,
      signCount: Number(row.sign_count),
      account: {
        id: row.account_id,
        username: row.username,
        passwordVersion: row.password_version,
        disabled: row.disabled,
      },
    }
  );
}

/**
 * Writes down that it was used. False when it is not there any more, or when somebody else signed
 * in with the same count at the same moment.
 */
export async function recordPasskeyUse(
  db: Queryable,
  id: string,
  signCount: number,
): Promise<boolean> {
  const { rowCount } = await db.query(
    `UPDATE passkeys SET sign_count = $3, last_used_at = now()
      WHERE tenant_id = $1 AND id = $2 AND (sign_count < $3 OR (sign_count = 0 AND $3 = 0))`,
    [DEFAULT_TENANT_ID, id, signCount],
  );
  return rowCount === 1;
}
