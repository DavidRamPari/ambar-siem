/**
 * Server-side sessions in PostgreSQL (`sessions`).
 *
 * The cookie carries a random 256-bit token. The table stores only HMAC-SHA256 of the token,
 * keyed with SESSION_SECRET, so neither a database dump nor a SQL injection elsewhere yields
 * usable cookies, and rows cannot be forged without the secret. A session belongs to an account
 * and is good only while the account can sign in with the password of then: another password,
 * or the account disabled, ends it at once (S32). It also ends after `idleMs` without requests
 * or at `expiresAt`, whichever comes first; sign-out deletes the row.
 *
 * What the account may do is read with each request, so another role takes effect at once.
 */
import { createHmac, randomBytes } from 'node:crypto';
import { DEFAULT_TENANT_ID, type AccountOrigin, type Role } from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { withTransaction } from '../db/sql.js';

/** base64url of 32 random bytes. */
const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
/** `last_seen_at` is written at most once a minute per session, not on every request. */
const TOUCH_INTERVAL_MS = 60_000;
const MAX_USER_AGENT_LENGTH = 512;

/** Who is signed in, as the account is now. */
export interface SessionAccount {
  id: string;
  username: string;
  name: string;
  role: Role;
  origin: AccountOrigin;
  secondFactor: boolean;
  /** It signed in with a temporary password and has not chosen one. */
  temporaryPassword: boolean;
}

export interface Session {
  idHash: Buffer;
  account: SessionAccount;
  createdAt: Date;
  expiresAt: Date;
}

export interface NewSession {
  accountId: string;
  /** The password that was checked: with another one meanwhile there is no session. */
  passwordVersion: number;
  ip: string | null;
  userAgent: string | null;
}

/** What is written in the same transaction, so that neither is there without the other. */
export type WithIt<T> = (client: PoolClient, what: T) => Promise<void>;

export interface SessionStore {
  /**
   * Create a session; the token goes into the cookie and is never stored. Undefined when the
   * account was disabled, or got another password, since it was checked.
   */
  create(
    input: NewSession,
    withIt?: WithIt<Session>,
  ): Promise<{ token: string; session: Session } | undefined>;
  /** The live session for a cookie token. `touch` records the request (idle timeout). */
  find(token: string, options?: { touch?: boolean }): Promise<Session | undefined>;
  /** Delete the session of a cookie token (sign-out); unknown tokens are ignored. */
  delete(token: string, withIt?: (client: PoolClient) => Promise<void>): Promise<void>;
  /** Delete expired and idle sessions; returns how many were removed. */
  purgeExpired(): Promise<number>;
  /** The stored key of a cookie token. */
  idHash(token: string): Buffer;
}

export interface SessionStoreOptions {
  pool: Pool;
  secret: string;
  idleMs: number;
  maxAgeMs: number;
}

export function isSessionToken(value: string): boolean {
  return TOKEN_PATTERN.test(value);
}

interface SessionRow {
  id: string;
  username: string;
  name: string;
  role: Role;
  origin: AccountOrigin;
  second_factor: boolean;
  temporary_password: boolean;
  created_at: Date;
  expires_at: Date;
}

/** The columns of `accounts a` that a session carries. */
const ACCOUNT = `a.id, a.username, a.name, a.role, a.origin,
  a.second_factor IS NOT NULL AS second_factor, a.temporary_until IS NOT NULL AS temporary_password`;

function sessionFromRow(idHash: Buffer, row: SessionRow): Session {
  return {
    idHash,
    account: {
      id: row.id,
      username: row.username,
      name: row.name,
      role: row.role,
      origin: row.origin,
      secondFactor: row.second_factor,
      temporaryPassword: row.temporary_password,
    },
    createdAt: row.created_at,
    expiresAt: row.expires_at,
  };
}

export function createSessionStore({
  pool,
  secret,
  idleMs,
  maxAgeMs,
}: SessionStoreOptions): SessionStore {
  const idHash = (token: string) =>
    createHmac('sha256', secret).update(`session:${token}`, 'utf8').digest();

  async function purgeExpired(): Promise<number> {
    const { rowCount } = await pool.query(
      `DELETE FROM sessions
        WHERE expires_at <= now() OR last_seen_at <= now() - $1::double precision * interval '1 millisecond'`,
      [idleMs],
    );
    return rowCount ?? 0;
  }

  return {
    idHash,
    purgeExpired,

    async create({ accountId, passwordVersion, ip, userAgent }, withIt) {
      await purgeExpired();
      const token = randomBytes(32).toString('base64url');
      const hash = idHash(token);
      return withTransaction(pool, async (client) => {
        const { rows } = await client.query<SessionRow>(
          `WITH made AS (
             INSERT INTO sessions
               (id_hash, tenant_id, account_id, password_version, expires_at, ip, user_agent)
             SELECT $1, tenant_id, id, password_version,
                    now() + $5::double precision * interval '1 millisecond', $6, $7
               FROM accounts
              WHERE tenant_id = $2 AND id = $3 AND password_version = $4 AND disabled_at IS NULL
             RETURNING tenant_id, account_id, created_at, expires_at
           )
           SELECT ${ACCOUNT}, made.created_at, made.expires_at
             FROM made JOIN accounts a ON a.tenant_id = made.tenant_id AND a.id = made.account_id`,
          [
            hash,
            DEFAULT_TENANT_ID,
            accountId,
            passwordVersion,
            maxAgeMs,
            ip,
            userAgent?.slice(0, MAX_USER_AGENT_LENGTH) ?? null,
          ],
        );
        const row = rows[0];
        if (row === undefined) return undefined;
        const session = sessionFromRow(hash, row);
        await withIt?.(client, session);
        return { token, session };
      });
    },

    async find(token, { touch = true } = {}) {
      if (!isSessionToken(token)) return undefined;
      const hash = idHash(token);
      // One round trip: read the live session and, when asked and due, record the request.
      const { rows } = await pool.query<SessionRow>(
        `WITH live AS (
           SELECT s.id_hash, s.last_seen_at, ${ACCOUNT}, s.created_at, s.expires_at
             FROM sessions s
             JOIN accounts a ON a.tenant_id = s.tenant_id AND a.id = s.account_id
            WHERE s.id_hash = $1
              AND s.expires_at > now()
              AND s.last_seen_at > now() - $2::double precision * interval '1 millisecond'
              AND s.password_version = a.password_version
              AND a.disabled_at IS NULL
         ), touched AS (
           UPDATE sessions s SET last_seen_at = now()
             FROM live
            WHERE $3::boolean
              AND s.id_hash = live.id_hash
              AND live.last_seen_at < now() - $4::double precision * interval '1 millisecond'
         )
         SELECT id, username, name, role, origin, second_factor, temporary_password,
                created_at, expires_at
           FROM live`,
        [hash, idleMs, touch, TOUCH_INTERVAL_MS],
      );
      const row = rows[0];
      return row && sessionFromRow(hash, row);
    },

    async delete(token, withIt) {
      if (!isSessionToken(token)) return;
      await withTransaction(pool, async (client) => {
        await client.query('DELETE FROM sessions WHERE id_hash = $1', [idHash(token)]);
        await withIt?.(client);
      });
    },
  };
}
