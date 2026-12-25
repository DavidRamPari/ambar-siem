/** Whoever has an IPv6 network does not get a count for each of its addresses (S41, S11-R06). */
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestApp } from '../helpers/app.js';
import { TEST_PASSWORD, TEST_USERNAME } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

describe('the count of a client', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  const open = (env: Record<string, string> = {}) =>
    createTestApp({ pool: db.pool, signedIn: false, env: { TRUST_PROXY: 'loopback', ...env } }).app;
  const signIn = (app: ReturnType<typeof open>, ip: string, password: string) =>
    request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', ip)
      .send({ username: TEST_USERNAME, password });

  it('is one for all the addresses of an IPv6 network, when they guess a password', async () => {
    const app = open();
    for (let i = 1; i <= 4; i += 1) {
      await signIn(app, `2001:db8:0:${i}::${i}`, `wrong-${i}`).expect(401);
    }
    await signIn(app, '2001:db8:0:ff:a:b:c:d', 'wrong-5').expect(429);
    // Also with the right one, from any of them.
    await signIn(app, '2001:db8:0:7::7', TEST_PASSWORD).expect(429);
    await signIn(app, '2001:db8:0:100::1', TEST_PASSWORD).expect(200);
    // The audit log says the address, and not the network.
    const { rows } = await db.pool.query<{ ip: string }>(
      `SELECT host(ip) AS ip FROM audit_log WHERE action = 'auth.lockout'`,
    );
    expect(rows).toEqual([{ ip: '2001:db8:0:ff:a:b:c:d' }]);
  });

  it('is one for each IPv4 address, also written as IPv6', async () => {
    const app = open({ LOGIN_MAX_FAILURES: '2' });
    await signIn(app, '192.0.2.1', 'wrong').expect(401);
    await signIn(app, '192.0.2.2', 'wrong').expect(401);
    await signIn(app, '::ffff:192.0.2.1', 'wrong').expect(429);
    await signIn(app, '192.0.2.2', TEST_PASSWORD).expect(200);
  });

  it('is the same when they guess the token of a machine', async () => {
    const app = open({ RATE_LIMIT_AUTH_PER_MINUTE: '3' });
    const send = (ip: string) =>
      request(app)
        .post('/api/ingest?source=linux_auth')
        .set('X-Forwarded-For', ip)
        .set('Authorization', 'Bearer not-a-token')
        .type('text/plain')
        .send('');
    for (let i = 1; i <= 3; i += 1) await send(`2001:db8:5:${i}::1`).expect(401);
    await send('2001:db8:5:9::1').expect(429);
    await send('2001:db8:5:100::1').expect(401);
  });
});
