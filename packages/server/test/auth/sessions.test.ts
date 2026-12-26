import argon2 from 'argon2';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { accountForSignIn, updateAccount, writePassword } from '../../src/auth/accounts.js';
import { configurationAccountWriter, sessionStoreFor } from '../../src/auth/index.js';
import { createSessionStore, isSessionToken } from '../../src/auth/sessions.js';
import { ConfigError, loadConfig } from '../../src/config.js';
import { TEST_PASSWORD_HASH, TEST_USERNAME, createTestAccount } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const cheapHash = (password: string) =>
  argon2.hash(password, {
    type: argon2.argon2id,
    memoryCost: 1024,
    timeCost: 1,
    parallelism: 1,
  });

describe('session store', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
    await createTestAccount(db.pool, { username: 'ana', role: 'analyst' });
  });
  afterAll(() => db.cleanup());

  const store = (secret = 'secret-a') =>
    createSessionStore({ pool: db.pool, secret, idleMs: 60 * 60_000, maxAgeMs: 2 * 60 * 60_000 });

  /** A session of `username`, as whoever signs in gets it. */
  async function start(sessions = store(), username = 'ana', userAgent: string | null = null) {
    const account = await accountForSignIn(db.pool, username);
    if (!account) throw new Error(`no account ${username}`);
    const { id: accountId, passwordVersion } = account;
    const started = await sessions.create({
      accountId,
      passwordVersion,
      ip: null,
      userAgent,
      signedInWith: 'password',
    });
    if (!started) throw new Error(`no session for ${username}`);
    return started;
  }

  it('creates random tokens and finds them only with the same secret', async () => {
    const { token, session } = await start(store(), 'ana', 'x'.repeat(600));
    expect(isSessionToken(token)).toBe(true);
    expect(session.expiresAt.getTime() - session.createdAt.getTime()).toBe(2 * 60 * 60_000);
    expect(await store().find(token)).toMatchObject({
      account: { username: 'ana', role: 'analyst', secondFactor: false, temporaryPassword: false },
    });
    expect(await store('secret-b').find(token)).toBeUndefined();
    const { rows } = await db.pool.query<{ user_agent: string }>('SELECT user_agent FROM sessions');
    expect(rows[0]?.user_agent).toHaveLength(512);
  });

  it('gives the role that the account has now, not the one it signed in with', async () => {
    const id = await createTestAccount(db.pool, { username: 'rosa', role: 'viewer' });
    const { token } = await start(store(), 'rosa');
    await updateAccount(db.pool, id, { role: 'admin' }, { id: 'other', username: 'boss' });
    expect((await store().find(token))?.account.role).toBe('admin');
  });

  it('ends the sessions of an account when it is disabled or gets another password', async () => {
    const id = await createTestAccount(db.pool, { username: 'luis', role: 'analyst' });
    const by = { id: 'other', username: 'boss' };
    const other = await start();
    const first = await start(store(), 'luis');
    await writePassword(db.pool, id, { passwordHash: TEST_PASSWORD_HASH, temporary: false });
    expect(await store().find(first.token)).toBeUndefined();

    const second = await start(store(), 'luis');
    await updateAccount(db.pool, id, { disabled: true }, by);
    expect(await store().find(second.token)).toBeUndefined();
    // Being enabled again does not bring them back.
    await updateAccount(db.pool, id, { disabled: false }, by);
    expect(await store().find(second.token)).toBeUndefined();
    expect(await store().find(other.token)).toBeDefined();
  });

  it('makes no session for a password that changed while it was checked', async () => {
    const id = await createTestAccount(db.pool, { username: 'eva', role: 'analyst' });
    const checked = await accountForSignIn(db.pool, 'eva');
    await writePassword(db.pool, id, { passwordHash: TEST_PASSWORD_HASH, temporary: false });
    const late = { accountId: id, passwordVersion: checked?.passwordVersion ?? 0 };
    const browser = { ip: null, userAgent: null, signedInWith: 'password' as const };
    expect(await store().create({ ...late, ...browser })).toBeUndefined();
  });

  describe('the account of the configuration', () => {
    const configWith = (env: Record<string, string>) =>
      loadConfig({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        ADMIN_USERNAME: TEST_USERNAME,
        ADMIN_PASSWORD_HASH: TEST_PASSWORD_HASH,
        ...env,
      });
    /** What the server does when it starts with `env`. */
    async function restart(env: Record<string, string> = {}) {
      const config = configWith(env);
      await configurationAccountWriter(config, db.pool)();
      return sessionStoreFor(config, db.pool);
    }

    it('keeps its sessions over a restart and loses them with another password', async () => {
      // Regression: a session stolen before a password change kept working until its maximum age.
      const { token } = await start(await restart(), TEST_USERNAME);
      expect(await (await restart()).find(token)).toMatchObject({
        account: { username: TEST_USERNAME, role: 'admin', origin: 'configuration' },
      });
      const ADMIN_PASSWORD_HASH = await cheapHash('a-new-password-for-centinela');
      expect(await (await restart({ ADMIN_PASSWORD_HASH })).find(token)).toBeUndefined();
      // And they do not come back with the old one.
      expect(await (await restart()).find(token)).toBeUndefined();
    });

    it('loses them with another name, and is still one account', async () => {
      const { token } = await start(await restart(), TEST_USERNAME);
      expect(await (await restart({ ADMIN_USERNAME: 'root' })).find(token)).toBeUndefined();
      const { rows } = await db.pool.query<{ username: string }>(
        `SELECT username FROM accounts WHERE origin = 'configuration'`,
      );
      expect(rows).toEqual([{ username: 'root' }]);
      await restart();
    });

    it('does not take the name of an account of the dashboard', async () => {
      await expect(restart({ ADMIN_USERNAME: 'ANA' })).rejects.toThrow(ConfigError);
      await expect(restart({ ADMIN_USERNAME: 'ANA' })).rejects.toThrow(/ADMIN_USERNAME/);
      expect((await accountForSignIn(db.pool, 'ana'))?.origin).toBe('dashboard');
    });
  });

  it('deletes sessions and purges expired and idle ones', async () => {
    const live = await start();
    const expired = await start();
    const idle = await start();
    await db.pool.query(`UPDATE sessions SET expires_at = now() WHERE id_hash = $1`, [
      expired.session.idHash,
    ]);
    await db.pool.query(
      `UPDATE sessions SET last_seen_at = now() - interval '2 hours' WHERE id_hash = $1`,
      [idle.session.idHash],
    );
    expect(await store().purgeExpired()).toBe(2);
    expect(await store().find(live.token)).toBeDefined();
    await store().delete(live.token);
    expect(await store().find(live.token)).toBeUndefined();
    // Malformed tokens never reach the database.
    await store().delete('not a token');
    expect(await store().find("' OR 1=1 --")).toBeUndefined();
  });
});
