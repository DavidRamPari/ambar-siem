/**
 * The accounts of the people who use the dashboard (S32, ARCHITECTURE §12.1), in `accounts`.
 *
 * One of them can be of the configuration: ADMIN_USERNAME with ADMIN_PASSWORD_HASH. It has a
 * row so that its sessions and its second factor are like those of the others, and it is always
 * an administrator that nobody can disable. Its password is never written here, only a mark that
 * says when it is another one. Where there is none, the first administrator is created in the
 * dashboard (S43). Either way there is always an administrator who can enter.
 *
 * An account is disabled and never deleted: the audit log names whoever did something.
 */
import {
  DEFAULT_TENANT_ID,
  MAX_ACCOUNTS,
  accountSchema,
  type Account,
  type AccountConflict,
  type AccountOrigin,
  type Role,
} from '@centinela/shared';
import type { Pool } from 'pg';
import { v7 as uuidv7 } from 'uuid';
import { endKeys } from './api-keys.js';
import type { Queryable } from './audit.js';
import { closeOtherWaysIn } from './ways-in.js';

/** What a temporary password is good for: the first sign-in, within a week. */
export const TEMPORARY_PASSWORD_MS = 7 * 24 * 60 * 60 * 1000;
/**
 * In the place of a hash, for an account that no password opens: the one of the configuration
 * once it is not there any more. An administrator can give it a password again.
 */
const NO_PASSWORD = '!';
/** The longest that wrong codes keep an account from trying another one. */
const MAX_CODE_LOCK_MS = 24 * 60 * 60 * 1000;

interface AccountRow {
  id: string;
  username: string;
  name: string;
  role: string;
  origin: string;
  second_factor: boolean;
  temporary_until: Date | null;
  created_at: Date;
  created_by: string | null;
  last_sign_in_at: Date | null;
  disabled_at: Date | null;
}

const COLUMNS = `id, username, name, role, origin, second_factor IS NOT NULL AS second_factor,
  temporary_until, created_at, created_by, last_sign_in_at, disabled_at`;

function accountFromRow(row: AccountRow): Account {
  return accountSchema.parse({
    id: row.id,
    username: row.username,
    name: row.name,
    role: row.role,
    origin: row.origin,
    secondFactor: row.second_factor,
    temporaryUntil: row.temporary_until?.toISOString() ?? null,
    createdAt: row.created_at.toISOString(),
    createdBy: row.created_by,
    lastSignInAt: row.last_sign_in_at?.toISOString() ?? null,
    disabledAt: row.disabled_at?.toISOString() ?? null,
  });
}

/**
 * Leaves the account of the configuration as the configuration says. With another password or
 * another name, its sessions are over. False when an account of the dashboard has that name.
 *
 * The mark of its password is made with SESSION_SECRET. `markBefore` is the one that the secret
 * of before made of the password of now (S41-06): where the account has it, the password is the
 * same one, and neither its keys nor its passkeys end because of another secret.
 */
export async function writeConfigurationAccount(
  db: Queryable,
  { username, mark, markBefore }: { username: string; mark: Buffer; markBefore?: Buffer | null },
): Promise<boolean> {
  if (markBefore) {
    await db.query(
      `UPDATE accounts SET configuration_mark = $2
        WHERE tenant_id = $1 AND origin = 'configuration' AND configuration_mark = $3`,
      [DEFAULT_TENANT_ID, mark, markBefore],
    );
  }
  // The one that left the configuration and comes back is the same account.
  await db.query(
    `UPDATE accounts
        SET origin = 'configuration', role = 'admin', password_hash = NULL, temporary_until = NULL,
            configuration_mark = $3, password_version = password_version + 1,
            disabled_at = NULL, disabled_by = NULL
      WHERE tenant_id = $1 AND lower(username) = lower($2)
        AND origin = 'dashboard' AND password_hash = $4
        AND NOT EXISTS (SELECT 1 FROM accounts
                         WHERE tenant_id = $1 AND origin = 'configuration')`,
    [DEFAULT_TENANT_ID, username, mark, NO_PASSWORD],
  );
  const { rows } = await db.query<{ taken: boolean }>(
    `SELECT EXISTS (SELECT 1 FROM accounts
       WHERE tenant_id = $1 AND origin = 'dashboard' AND lower(username) = lower($2)) AS taken`,
    [DEFAULT_TENANT_ID, username],
  );
  if (rows[0]?.taken) return false;
  await db.query(
    `INSERT INTO accounts (tenant_id, id, username, role, origin, configuration_mark)
     VALUES ($1, $2, $3, 'admin', 'configuration', $4)
     ON CONFLICT (tenant_id) WHERE origin = 'configuration' DO UPDATE
       SET username = EXCLUDED.username,
           configuration_mark = EXCLUDED.configuration_mark,
           password_version = accounts.password_version + 1,
           code_failures = 0, code_locked_until = NULL
     WHERE accounts.username <> EXCLUDED.username
        OR accounts.configuration_mark <> EXCLUDED.configuration_mark`,
    [DEFAULT_TENANT_ID, uuidv7(), username, mark],
  );
  return true;
}

/**
 * There is no account in the configuration any more (S43). The one that there was stays for what
 * the audit log and the cases say of it, disabled and without a password.
 */
export async function retireConfigurationAccount(db: Queryable): Promise<void> {
  await db.query(
    `WITH retired AS (
       UPDATE accounts
          SET origin = 'dashboard', password_hash = $2, configuration_mark = NULL,
              password_version = password_version + 1, disabled_at = now()
        WHERE tenant_id = $1 AND origin = 'configuration'
        RETURNING id)
     DELETE FROM sessions USING retired
      WHERE sessions.tenant_id = $1 AND sessions.account_id = retired.id`,
    [DEFAULT_TENANT_ID, NO_PASSWORD],
  );
}

/** Whether somebody can enter as an administrator, besides `except`. */
export async function hasAdministrator(db: Queryable, except?: string): Promise<boolean> {
  const { rows } = await db.query<{ found: boolean }>(
    `SELECT EXISTS (SELECT 1 FROM accounts
       WHERE tenant_id = $1 AND role = 'admin' AND disabled_at IS NULL
         AND ($2::uuid IS NULL OR id <> $2)) AS found`,
    [DEFAULT_TENANT_ID, except ?? null],
  );
  return rows[0]?.found === true;
}

/** Who is an administrator, and how many accounts there are, change one at a time. */
async function holdAccounts(client: Queryable): Promise<void> {
  await client.query(`SELECT pg_advisory_xact_lock(hashtext('centinela.accounts'))`);
}

/** What signing in needs of an account. It never leaves the server. */
export interface SignInAccount {
  id: string;
  username: string;
  origin: AccountOrigin;
  /** Null for the account of the configuration, and for one that no password opens. */
  passwordHash: string | null;
  passwordVersion: number;
  temporaryUntil: Date | null;
  /** The sealed secret of its codes; null without a second factor. */
  secondFactor: Buffer | null;
  disabled: boolean;
}

/** What the name of an account is made of, in the dashboard and in the configuration. */
const USERNAME = /^[\x21-\x7e]+$/;

/**
 * The account that signs in as `username`, whatever its capitals. A name with anything else than
 * what a name can have is of nobody: PostgreSQL takes some letters from outside of ASCII for
 * capitals of those inside (`İ` for `i`), and what counts the failures of a name does not
 * (`lockout.ts`), so a name written with one was the same account with a count of its own.
 */
export async function accountForSignIn(
  db: Queryable,
  username: string,
): Promise<SignInAccount | undefined> {
  if (!USERNAME.test(username)) return undefined;
  return signInAccount(db, 'lower(username) = lower($2)', username);
}

/** The same, for whoever is signed in already. */
export async function accountById(db: Queryable, id: string): Promise<SignInAccount | undefined> {
  return signInAccount(db, 'id = $2', id);
}

async function signInAccount(
  db: Queryable,
  condition: 'lower(username) = lower($2)' | 'id = $2',
  value: string,
): Promise<SignInAccount | undefined> {
  const { rows } = await db.query<{
    id: string;
    username: string;
    origin: AccountOrigin;
    password_hash: string | null;
    password_version: number;
    temporary_until: Date | null;
    second_factor: Buffer | null;
    disabled_at: Date | null;
  }>(
    `SELECT id, username, origin, password_hash, password_version, temporary_until, second_factor,
            disabled_at
       FROM accounts WHERE tenant_id = $1 AND ${condition}`,
    [DEFAULT_TENANT_ID, value],
  );
  const row = rows[0];
  if (row === undefined) return undefined;
  return {
    id: row.id,
    username: row.username,
    origin: row.origin,
    passwordHash: row.password_hash === NO_PASSWORD ? null : row.password_hash,
    passwordVersion: row.password_version,
    temporaryUntil: row.temporary_until,
    secondFactor: row.second_factor,
    disabled: row.disabled_at !== null,
  };
}

/** Those that can sign in first, each part by name. */
export async function listAccounts(pool: Pool): Promise<Account[]> {
  const { rows } = await pool.query<AccountRow>(
    `SELECT ${COLUMNS} FROM accounts WHERE tenant_id = $1
      ORDER BY disabled_at IS NOT NULL, lower(username)`,
    [DEFAULT_TENANT_ID],
  );
  return rows.map(accountFromRow);
}

export type NewAccountResult =
  { ok: true; account: Account } | { ok: false; reason: AccountConflict };
export type AccountResult = NewAccountResult | { ok: false; reason: 'not-found' };

interface NewAccount {
  username: string;
  name: string;
  role: Role;
  passwordHash: string;
  /** Null for the first one, which nobody of the dashboard created. */
  createdBy: string | null;
}

/** A new account, with a temporary password. Inside the transaction of the caller. */
export async function createAccount(
  client: Queryable,
  input: NewAccount,
): Promise<NewAccountResult> {
  await holdAccounts(client);
  return insertAccount(client, input, TEMPORARY_PASSWORD_MS);
}

/**
 * The first administrator, who chose the password (S43). Null when there is one already, also
 * when somebody else created it at the same moment.
 */
export async function createFirstAdministrator(
  client: Queryable,
  input: Pick<NewAccount, 'username' | 'name' | 'passwordHash'>,
): Promise<NewAccountResult | null> {
  await holdAccounts(client);
  if (await hasAdministrator(client)) return null;
  return insertAccount(client, { ...input, role: 'admin', createdBy: null }, null);
}

async function insertAccount(
  client: Queryable,
  input: NewAccount,
  /** For how long the password is good, when it is a temporary one. */
  temporaryMs: number | null,
): Promise<NewAccountResult> {
  const { rows: counted } = await client.query<{ count: number }>(
    'SELECT count(*)::int AS count FROM accounts WHERE tenant_id = $1',
    [DEFAULT_TENANT_ID],
  );
  if ((counted[0]?.count ?? 0) >= MAX_ACCOUNTS) return { ok: false, reason: 'too-many' };
  const { rows } = await client.query<AccountRow>(
    `INSERT INTO accounts (tenant_id, id, username, name, role, origin, password_hash,
                           temporary_until, created_by)
     VALUES ($1, $2, $3, $4, $5, 'dashboard', $6,
             now() + $7::double precision * interval '1 millisecond', $8)
     ON CONFLICT (tenant_id, lower(username)) DO NOTHING
     RETURNING ${COLUMNS}`,
    [
      DEFAULT_TENANT_ID,
      uuidv7(),
      input.username,
      input.name,
      input.role,
      input.passwordHash,
      temporaryMs,
      input.createdBy,
    ],
  );
  const row = rows[0];
  return row ? { ok: true, account: accountFromRow(row) } : { ok: false, reason: 'username-taken' };
}

/** The account as it is, held until the transaction ends. */
async function heldAccount(client: Queryable, id: string): Promise<Account | undefined> {
  const { rows } = await client.query<AccountRow>(
    `SELECT ${COLUMNS} FROM accounts WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
    [DEFAULT_TENANT_ID, id],
  );
  return rows[0] === undefined ? undefined : accountFromRow(rows[0]);
}

export type AccountUpdateResult =
  | { ok: true; before: Account; account: Account }
  | { ok: false; reason: AccountConflict | 'not-found' };

/**
 * Another name, another role, disabled or enabled again. Nobody takes away their own role nor
 * disables themselves, and the account of the configuration only takes another name. When two
 * administrators disable each other at the same moment, only the first one does.
 */
export async function updateAccount(
  client: Queryable,
  id: string,
  change: {
    name?: string | undefined;
    role?: Role | undefined;
    disabled?: boolean | undefined;
  },
  by: { id: string; username: string },
): Promise<AccountUpdateResult> {
  if (change.role !== undefined || change.disabled !== undefined) await holdAccounts(client);
  const before = await heldAccount(client, id);
  if (before === undefined) return { ok: false, reason: 'not-found' };
  const role = change.role ?? before.role;
  const disabled = change.disabled ?? before.disabledAt !== null;
  if (role !== before.role || disabled !== (before.disabledAt !== null)) {
    if (before.origin === 'configuration') return { ok: false, reason: 'configuration' };
    if (id === by.id) return { ok: false, reason: 'own-account' };
    if ((role !== 'admin' || disabled) && !(await hasAdministrator(client, id))) {
      return { ok: false, reason: 'last-administrator' };
    }
  }
  const { rows } = await client.query<AccountRow>(
    `UPDATE accounts
        SET name = $3, role = $4,
            disabled_at = CASE WHEN $5::boolean THEN coalesce(disabled_at, now()) END,
            disabled_by = CASE WHEN $5::boolean THEN coalesce(disabled_by, $6) END
      WHERE tenant_id = $1 AND id = $2
      RETURNING ${COLUMNS}`,
    [DEFAULT_TENANT_ID, id, change.name ?? before.name, role, disabled, by.username],
  );
  const row = rows[0];
  if (row === undefined) throw new Error('account update returned no row');
  if (disabled) {
    await endSessions(client, id);
    // For good: enabling the account again does not bring them back.
    await endKeys(client, id);
    await closeOtherWaysIn(client, id);
  }
  return { ok: true, before, account: accountFromRow(row) };
}

/**
 * Another password: its sessions are over, and so are the wrong codes, since whoever tried them
 * knew the one of before. A temporary one is for the first sign-in; the account of the
 * configuration takes none, because its own is in the configuration.
 */
export async function writePassword(
  client: Queryable,
  id: string,
  { passwordHash, temporary }: { passwordHash: string; temporary: boolean },
): Promise<AccountResult> {
  const before = await heldAccount(client, id);
  if (before === undefined) return { ok: false, reason: 'not-found' };
  if (before.origin === 'configuration') return { ok: false, reason: 'configuration' };
  const { rows } = await client.query<AccountRow>(
    `UPDATE accounts
        SET password_hash = $3, password_version = password_version + 1,
            code_failures = 0, code_locked_until = NULL,
            temporary_until = CASE WHEN $4::boolean
              THEN now() + $5::double precision * interval '1 millisecond' END
      WHERE tenant_id = $1 AND id = $2
      RETURNING ${COLUMNS}`,
    [DEFAULT_TENANT_ID, id, passwordHash, temporary, TEMPORARY_PASSWORD_MS],
  );
  const row = rows[0];
  if (row === undefined) throw new Error('password update returned no row');
  await endSessions(client, id);
  await closeOtherWaysIn(client, id);
  return { ok: true, account: accountFromRow(row) };
}

/** Ends the sessions of an account, but for `except`. */
export async function endSessions(client: Queryable, id: string, except?: Buffer): Promise<void> {
  await client.query(
    `DELETE FROM sessions
      WHERE tenant_id = $1 AND account_id = $2 AND ($3::bytea IS NULL OR id_hash <> $3)`,
    [DEFAULT_TENANT_ID, id, except ?? null],
  );
}

/** Turns the second factor on, or changes it, with the codes that take its place. */
export async function writeSecondFactor(
  client: Queryable,
  id: string,
  { sealed, step, codes }: { sealed: Buffer; step: number; codes: readonly Buffer[] },
): Promise<void> {
  await client.query(
    `UPDATE accounts SET second_factor = $3, second_factor_step = $4, code_failures = 0,
            code_locked_until = NULL
      WHERE tenant_id = $1 AND id = $2`,
    [DEFAULT_TENANT_ID, id, sealed, step],
  );
  await writeRecoveryCodes(client, id, codes);
}

/** Turns it off; its recovery codes go too. The account as it was, or undefined. */
export async function removeSecondFactor(
  client: Queryable,
  id: string,
): Promise<Account | undefined> {
  const before = await heldAccount(client, id);
  if (before === undefined) return undefined;
  await client.query(
    `UPDATE accounts SET second_factor = NULL, second_factor_step = NULL, code_failures = 0,
            code_locked_until = NULL
      WHERE tenant_id = $1 AND id = $2`,
    [DEFAULT_TENANT_ID, id],
  );
  await writeRecoveryCodes(client, id, []);
  return before;
}

/** Other recovery codes: those of before are no longer good. */
export async function writeRecoveryCodes(
  client: Queryable,
  id: string,
  codes: readonly Buffer[],
): Promise<void> {
  await client.query(
    'DELETE FROM account_recovery_codes WHERE tenant_id = $1 AND account_id = $2',
    [DEFAULT_TENANT_ID, id],
  );
  await client.query(
    `INSERT INTO account_recovery_codes (tenant_id, account_id, code_hash)
     SELECT $1, $2, unnest($3::bytea[])`,
    [DEFAULT_TENANT_ID, id, codes],
  );
}

export async function countRecoveryCodes(db: Queryable, id: string): Promise<number> {
  const { rows } = await db.query<{ count: number }>(
    `SELECT count(*)::int AS count FROM account_recovery_codes
      WHERE tenant_id = $1 AND account_id = $2`,
    [DEFAULT_TENANT_ID, id],
  );
  return rows[0]?.count ?? 0;
}

/** Spends a recovery code. False when the account has no such code, or no longer. */
export async function takeRecoveryCode(db: Queryable, id: string, hash: Buffer): Promise<boolean> {
  const { rowCount } = await db.query(
    `DELETE FROM account_recovery_codes
      WHERE tenant_id = $1 AND account_id = $2 AND code_hash = $3`,
    [DEFAULT_TENANT_ID, id, hash],
  );
  return rowCount === 1;
}

/**
 * Spends the code of `step`. False when that one, or a later one, was used already.
 *
 * A right one gives back its own try, and takes one wrong try off the count (S56-01). If it
 * forgave all of them, whoever knows the password would have four more after each time that the
 * owner enters, and nobody would see it.
 */
export async function takeStep(db: Queryable, id: string, step: number): Promise<boolean> {
  const { rowCount } = await db.query(
    `UPDATE accounts SET second_factor_step = $3, code_failures = greatest(code_failures - 2, 0),
            code_locked_until = NULL
      WHERE tenant_id = $1 AND id = $2 AND second_factor_step < $3`,
    [DEFAULT_TENANT_ID, id, step],
  );
  return rowCount === 1;
}

/**
 * Spends a try of the account at a code, which counts as a wrong one until `takeStep` says that
 * it was right: that way as many sent at once are no more tries than one after another. Whoever
 * types them knows the password, so they are counted for the account and not for the address:
 * after each `max` in a row it has to wait, twice as long each time.
 *
 * Null when the code can be compared, or for how many milliseconds none can.
 */
export async function spendCodeTry(
  db: Queryable,
  id: string,
  { max, lockMs }: { max: number; lockMs: number },
): Promise<number | null> {
  const { rowCount } = await db.query(
    `UPDATE accounts
        SET code_failures = code_failures + 1,
            code_locked_until = CASE WHEN (code_failures + 1) % $3 = 0
              THEN now() + least($4::double precision
                * power(2, least((code_failures + 1) / $3 - 1, 20)), $5::double precision)
                * interval '1 millisecond'
              ELSE code_locked_until END
      WHERE tenant_id = $1 AND id = $2
        AND (code_locked_until IS NULL OR code_locked_until <= now())`,
    [DEFAULT_TENANT_ID, id, max, lockMs, MAX_CODE_LOCK_MS],
  );
  if (rowCount === 1) return null;
  const { rows } = await db.query<{ ms: number | null }>(
    `SELECT extract(epoch FROM code_locked_until - now())::float8 * 1000 AS ms
       FROM accounts WHERE tenant_id = $1 AND id = $2`,
    [DEFAULT_TENANT_ID, id],
  );
  return Math.max(0, rows[0]?.ms ?? 0);
}

/** What each person is called, those whose account is disabled too. */
export async function namesOfPeople(db: Queryable): Promise<string[]> {
  const { rows } = await db.query<{ name: string }>(
    `SELECT DISTINCT name FROM accounts WHERE tenant_id = $1 AND name <> '' ORDER BY name`,
    [DEFAULT_TENANT_ID],
  );
  return rows.map(({ name }) => name);
}

export async function recordSignIn(db: Queryable, id: string): Promise<void> {
  await db.query('UPDATE accounts SET last_sign_in_at = now() WHERE tenant_id = $1 AND id = $2', [
    DEFAULT_TENANT_ID,
    id,
  ]);
}
