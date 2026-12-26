/** Where one's own account is signed in, and ending it from another place (S40, ARCHITECTURE §9). */
import { get as httpGet, type IncomingMessage } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  auditPageSchema,
  ownSessionListSchema,
  sessionsEndedSchema,
  type OwnSession,
} from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestApp } from '../helpers/app.js';
import {
  createSignedInSession,
  createTestAccount,
  signIn,
  type SignedIn,
} from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

describe('the sessions of one’s own account', () => {
  let db: TestDatabase;
  let testApp: ReturnType<typeof createTestApp>;
  let app: typeof testApp.app;
  let admin: SignedIn;

  beforeAll(async () => {
    db = await createTestDatabase();
    testApp = createTestApp({
      pool: db.pool,
      signedIn: false,
      env: { TRUST_PROXY: 'loopback', RATE_LIMIT_AUTH_PER_MINUTE: '1000' },
    });
    app = testApp.app;
    admin = await createSignedInSession(testApp.deps.config, db.pool);
  });
  afterAll(() => db.cleanup());

  const list = async (by: SignedIn): Promise<OwnSession[]> =>
    ownSessionListSchema.parse(
      (await request(app).get('/api/auth/sessions').set(by.headers).expect(200)).body,
    ).items;
  const post = (path: string, by: SignedIn) =>
    request(app).post(`/api/auth/sessions/${path}`).set(by.headers);
  const enter = async (username: string): Promise<SignedIn> => signIn(app, { username });

  it('are listed, the one that asks first, and nobody sees those of others', async () => {
    await createTestAccount(db.pool, { username: 'ana', role: 'viewer' });
    const phone = await enter('ana');
    const laptop = await enter('ana');
    const [first, second, ...rest] = await list(phone);
    expect(rest).toEqual([]);
    expect(first).toMatchObject({ current: true, signedInWith: 'password' });
    expect(second).toMatchObject({ current: false });
    expect(first?.id).not.toBe(second?.id);
    expect((await list(laptop))[0]?.id).toBe(second?.id);
    expect(first?.ip).toMatch(/^127\.0\.0\.1$/);
    expect(JSON.stringify(await list(phone))).not.toContain(phone.token);
    expect((await list(admin)).map(({ id }) => id)).not.toContain(first?.id);
  });

  it('end one by one, with their live alerts, and only one’s own', async () => {
    await createTestAccount(db.pool, { username: 'eva', role: 'analyst' });
    const here = await enter('eva');
    const there = await enter('eva');
    const [, forgotten] = await list(here);
    const id = forgotten?.id ?? '';

    const server = app.listen(0, '127.0.0.1');
    try {
      await new Promise((resolve) => server.once('listening', resolve));
      const { port } = server.address() as AddressInfo;
      const stream = await new Promise<IncomingMessage>((resolve, reject) => {
        httpGet(
          { host: '127.0.0.1', port, path: '/api/stream', headers: { Cookie: there.cookie } },
          resolve,
        ).on('error', reject);
      });
      expect(stream.statusCode).toBe(200);
      const ended = new Promise((resolve) => stream.once('close', resolve));
      stream.resume();

      await post(`${id}/end`, admin).expect(404);
      await request(app)
        .post(`/api/auth/sessions/${id}/end`)
        .set('Cookie', here.cookie)
        .expect(403);
      await request(app).get('/api/alerts').set(there.headers).expect(200);
      await post(`${id}/end`, here).expect(204);
      await ended;
    } finally {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
    await request(app).get('/api/alerts').set(there.headers).expect(401);
    await request(app).get('/api/alerts').set(here.headers).expect(200);
    await post(`${id}/end`, here).expect(404);
    await post('not-an-id/end', here).expect(400);
  });

  it('end all at once but for this one, and it is written down', async () => {
    await createTestAccount(db.pool, { username: 'luis', role: 'analyst' });
    const here = await enter('luis');
    const others = [await enter('luis'), await enter('luis')];
    const endOthers = async () =>
      sessionsEndedSchema.parse((await post('end-others', here).expect(200)).body).ended;
    expect(await endOthers()).toBe(2);
    for (const other of others) {
      await request(app).get('/api/alerts').set(other.headers).expect(401);
    }
    expect(await list(here)).toHaveLength(1);
    expect(await endOthers()).toBe(0);
    const res = await request(app)
      .get('/api/audit?action=auth.sessions_end')
      .set(admin.headers)
      .expect(200);
    const entries = auditPageSchema.parse(res.body).items.filter(({ actor }) => actor === 'luis');
    expect(entries.map(({ details }) => details)).toEqual([{ sessions: 2 }]);
  });
});
