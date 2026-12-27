/**
 * Which account opens with whom of the provider (S40, ARCHITECTURE §8.22). Each person connects
 * their own, so an address that the provider gives to somebody else opens nothing.
 */
import { DEFAULT_TENANT_ID, type OwnProvider } from '@centinela/shared';
import type { Pool } from 'pg';
import type { Queryable } from './audit.js';
import type { Identity } from './provider.js';

const IDENTITIES = `account_identities i JOIN accounts a ON a.tenant_id = i.tenant_id
  AND a.id = i.account_id AND a.password_version = i.password_version`;

/** With whom an account opens, or null. */
export async function linkedTo(
  db: Queryable,
  accountId: string,
  issuer: string,
): Promise<NonNullable<OwnProvider['provider']>['linked']> {
  const { rows } = await db.query<{
    shown_as: string;
    created_at: Date;
    last_used_at: Date | null;
  }>(
    `SELECT i.shown_as, i.created_at, i.last_used_at FROM ${IDENTITIES}
      WHERE i.tenant_id = $1 AND i.account_id = $2 AND i.issuer = $3`,
    [DEFAULT_TENANT_ID, accountId, issuer],
  );
  const [row] = rows;
  if (row === undefined) return null;
  return {
    shownAs: row.shown_as,
    since: row.created_at.toISOString(),
    lastUsedAt: row.last_used_at?.toISOString() ?? null,
  };
}

/** Connects an account, in the place of whom it was with. False when another one has that person. */
export async function linkIdentity(
  client: Queryable,
  account: { id: string; passwordVersion: number },
  { issuer, subject, shownAs }: Identity,
): Promise<boolean> {
  // One account at a time for each person: of two that come at once, the second one has to see
  // what the first one did, and be told that it is of another account.
  await client.query(`SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, [
    JSON.stringify(['centinela.identity', issuer, subject]),
  ]);
  // One that ended with a change of password is of nobody.
  await client.query(
    `DELETE FROM account_identities i USING accounts a
      WHERE i.tenant_id = $1 AND i.issuer = $2 AND i.subject = $3
        AND a.tenant_id = i.tenant_id AND a.id = i.account_id
        AND a.password_version <> i.password_version`,
    [DEFAULT_TENANT_ID, issuer, subject],
  );
  const { rowCount } = await client.query(
    `INSERT INTO account_identities
       (tenant_id, account_id, issuer, subject, shown_as, password_version)
     SELECT $1, $2, $3, $4, $5, $6
      WHERE NOT EXISTS (SELECT 1 FROM account_identities
                         WHERE tenant_id = $1 AND issuer = $3 AND subject = $4 AND account_id <> $2)
     ON CONFLICT (tenant_id, account_id) DO UPDATE
       SET issuer = EXCLUDED.issuer, subject = EXCLUDED.subject, shown_as = EXCLUDED.shown_as,
           password_version = EXCLUDED.password_version, created_at = now(), last_used_at = NULL`,
    [DEFAULT_TENANT_ID, account.id, issuer, subject, shownAs, account.passwordVersion],
  );
  return rowCount === 1;
}

/** Whom it was with, or undefined when it was with nobody. */
export async function unlinkIdentity(
  client: Queryable,
  accountId: string,
): Promise<string | undefined> {
  const { rows } = await client.query<{ shown_as: string }>(
    `DELETE FROM account_identities WHERE tenant_id = $1 AND account_id = $2 RETURNING shown_as`,
    [DEFAULT_TENANT_ID, accountId],
  );
  return rows[0]?.shown_as;
}

/** The id of the account that opens with somebody of the provider, disabled or not. */
export async function accountOf(
  pool: Pool,
  { issuer, subject }: Pick<Identity, 'issuer' | 'subject'>,
): Promise<string | undefined> {
  const { rows } = await pool.query<{ id: string }>(
    `SELECT a.id FROM ${IDENTITIES}
      WHERE i.tenant_id = $1 AND i.issuer = $2 AND i.subject = $3`,
    [DEFAULT_TENANT_ID, issuer, subject],
  );
  return rows[0]?.id;
}

/** Writes down that it was used, and how the provider calls that person now. */
export async function recordIdentityUse(
  client: Queryable,
  accountId: string,
  shownAs: string,
): Promise<void> {
  await client.query(
    `UPDATE account_identities SET last_used_at = now(), shown_as = $3
      WHERE tenant_id = $1 AND account_id = $2`,
    [DEFAULT_TENANT_ID, accountId, shownAs],
  );
}
