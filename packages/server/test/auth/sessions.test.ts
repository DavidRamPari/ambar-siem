import argon2 from 'argon2';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { sessionStoreFor } from '../../src/auth/index.js';
import { createSessionStore, isSessionToken } from '../../src/auth/sessions.js';
import { loadConfig } from '../../src/config.js';
import { TEST_PASSWORD_HASH, TEST_USERNAME } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

describe('session store', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  const store = (secret = 'secret-a') =>
    createSessionStore({ pool: db.pool, secret, idleMs: 60 * 60_000, maxAgeMs: 2 * 60 * 60_000 });

  it('creates random tokens and finds them only with the same secret', async () => {
    const { token, session } = await store().create({
      username: 'analyst',
      ip: '192.0.2.7',
      userAgent: 'x'.repeat(600),
    });
    expect(isSessionToken(token)).toBe(true);
    expect(session.expiresAt.getTime() - session.createdAt.getTime()).toBe(2 * 60 * 60_000);
    expect(await store().find(token)).toMatchObject({ username: 'analyst' });
    expect(await store('secret-b').find(token)).toBeUndefined();
    const { rows } = await db.pool.query<{ user_agent: string }>(
      'SELECT user_agent FROM admin_sessions',
    );
    expect(rows[0]?.user_agent).toHaveLength(512);
  });

  it('ends every session when the admin password changes', async () => {
    // Regression: the store used to be keyed with SESSION_SECRET alone, so a session stolen
    // before a password change kept working until its maximum age.
    const configWith = (passwordHash: string) =>
      loadConfig({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        ADMIN_USERNAME: TEST_USERNAME,
        ADMIN_PASSWORD_HASH: passwordHash,
      });
    const before = configWith(TEST_PASSWORD_HASH);
    const { token } = await sessionStoreFor(before, db.pool).create({
      username: TEST_USERNAME,
      ip: null,
      userAgent: null,
    });
    expect(await sessionStoreFor(before, db.pool).find(token)).toMatchObject({
      username: TEST_USERNAME,
    });

    const newHash = await argon2.hash('a-new-password-for-centinela', {
      type: argon2.argon2id,
      memoryCost: 1024,
      timeCost: 1,
      parallelism: 1,
    });
    const after = configWith(newHash);
    expect(after.sessionSecret).toBe(before.sessionSecret);
    expect(await sessionStoreFor(after, db.pool).find(token)).toBeUndefined();
    // The same password hash keeps the session (a restart alone signs nobody out).
    expect(
      await sessionStoreFor(configWith(TEST_PASSWORD_HASH), db.pool).find(token),
    ).toBeDefined();
  });

  it('deletes sessions and purges expired and idle ones', async () => {
    const live = await store().create({ username: 'analyst', ip: null, userAgent: null });
    const expired = await store().create({ username: 'analyst', ip: null, userAgent: null });
    const idle = await store().create({ username: 'analyst', ip: null, userAgent: null });
    await db.pool.query(`UPDATE admin_sessions SET expires_at = now() WHERE id_hash = $1`, [
      expired.session.idHash,
    ]);
    await db.pool.query(
      `UPDATE admin_sessions SET last_seen_at = now() - interval '2 hours' WHERE id_hash = $1`,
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
