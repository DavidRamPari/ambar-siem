/** The accounts of the people who use the dashboard (S32), through the API. */
import type { AddressInfo } from 'node:net';
import {
  MAX_ACCOUNTS,
  accountListSchema,
  accountSchema,
  accountWithPasswordSchema,
  auditPageSchema,
  problemSchema,
  sessionInfoSchema,
  type Account,
} from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestApp } from '../helpers/app.js';
import {
  TEST_PASSWORD,
  TEST_USERNAME,
  createSignedInSession,
  createTestAccount,
  signIn,
  type SignedIn,
} from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const OWN_PASSWORD = 'un gato en la azotea';

describe('accounts', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  let deps: ReturnType<typeof createTestApp>['deps'];
  let admin: SignedIn;
  let addresses = 0;

  beforeAll(async () => {
    db = await createTestDatabase();
    ({ app, deps } = createTestApp({
      pool: db.pool,
      signedIn: false,
      env: { TRUST_PROXY: 'loopback', RATE_LIMIT_AUTH_PER_MINUTE: '1000' },
    }));
    admin = await createSignedInSession(deps.config, db.pool);
  });
  afterAll(() => db.cleanup());

  const send = (method: 'get' | 'post' | 'patch', path: string, by = admin, body?: object) =>
    request(app)[method](`/api${path}`).set(by.headers).send(body);
  const reasonOf = (res: request.Response) => problemSchema.parse(res.body).errors?.[0]?.path;

  function login(username: string, password: string) {
    addresses += 1;
    return request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', `198.51.100.${addresses % 250}`)
      .send({ username, password });
  }

  async function create(username: string, role: Account['role'] = 'analyst', name = '') {
    const res = await send('post', '/accounts', admin, { username, role, name }).expect(201);
    return accountWithPasswordSchema.parse(res.body);
  }

  async function lastAudit(target: string) {
    const page = auditPageSchema.parse((await send('get', '/audit?limit=200').expect(200)).body);
    return page.items.find((entry) => entry.target === target);
  }

  it('begin with the one of the configuration', async () => {
    const { items } = accountListSchema.parse((await send('get', '/accounts').expect(200)).body);
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({
      username: TEST_USERNAME,
      role: 'admin',
      origin: 'configuration',
      secondFactor: false,
      temporaryUntil: null,
      disabledAt: null,
    });
  });

  it('are made with a password that is good for the first sign-in and nothing else', async () => {
    const { account, temporaryPassword } = await create('maria', 'analyst', '  María Quispe ');
    expect(account).toMatchObject({
      username: 'maria',
      name: 'María Quispe',
      role: 'analyst',
      origin: 'dashboard',
      createdBy: TEST_USERNAME,
      lastSignInAt: null,
    });
    const days = (Date.parse(account.temporaryUntil ?? '') - Date.now()) / 86_400_000;
    expect(days).toBeGreaterThan(6.99);
    expect(await lastAudit(account.id)).toMatchObject({
      actor: TEST_USERNAME,
      action: 'account.create',
      details: { username: 'maria', name: 'María Quispe', role: 'analyst' },
    });
    // Neither the password nor its hash is in what the API gives or writes down.
    const { rows } = await db.pool.query<{ all: string }>(
      `SELECT string_agg(details::text, '') AS all FROM audit_log`,
    );
    expect(rows[0]?.all).not.toContain(temporaryPassword);
    expect((await send('get', '/accounts')).text).not.toMatch(/argon2|password/i);

    const session = await signIn(app, { username: 'maria', password: temporaryPassword });
    const me = async () => sessionInfoSchema.parse((await send('get', '/auth/me', session)).body);
    expect((await me()).pending).toBe('password');
    for (const path of ['/alerts', '/stats/overview', '/stream']) {
      expect(reasonOf(await send('get', path, session).expect(403))).toBe('password');
    }

    const change = (current: string, password: string) =>
      send('post', '/auth/password', session, { current, password });
    expect(reasonOf(await change(temporaryPassword, 'corta').expect(400))).toBe('too-short');
    expect(reasonOf(await change(temporaryPassword, temporaryPassword).expect(400))).toBe('same');
    expect(reasonOf(await change(temporaryPassword, 'soy Maria de Lima').expect(400))).toBe(
      'has-username',
    );
    expect(reasonOf(await change(temporaryPassword, 'abcabcabcabcabc').expect(400))).toBe(
      'repeated',
    );
    expect(reasonOf(await change('not-this-one', OWN_PASSWORD).expect(403))).toBe('password-wrong');
    const changed = await change(temporaryPassword, OWN_PASSWORD).expect(200);
    expect(sessionInfoSchema.parse(changed.body).pending).toBeNull();

    // The session of the temporary password is over, and so is the password.
    await send('get', '/auth/me', session).expect(401);
    await login('maria', temporaryPassword).expect(401);
    const own = await signIn(app, { username: 'MARIA', password: OWN_PASSWORD });
    await send('get', '/alerts', own).expect(200);
    const { items } = accountListSchema.parse((await send('get', '/accounts')).body);
    const now = items.find((item) => item.username === 'maria');
    expect(now?.temporaryUntil).toBeNull();
    expect(now?.lastSignInAt).not.toBeNull();
  });

  it('do not sign in with a temporary password that is a week old', async () => {
    const { account, temporaryPassword } = await create('tarde');
    await db.pool.query(
      `UPDATE accounts SET temporary_until = now() - interval '1 second' WHERE id = $1`,
      [account.id],
    );
    expect(reasonOf(await login('tarde', temporaryPassword).expect(401))).toBe('temporary-expired');
    // Whoever does not have it learns nothing.
    expect(reasonOf(await login('tarde', 'something-else').expect(401))).toBeUndefined();
    const res = await send('post', `/accounts/${account.id}/password`).expect(200);
    const other = accountWithPasswordSchema.parse(res.body);
    expect(other.temporaryPassword).not.toBe(temporaryPassword);
    await login('tarde', other.temporaryPassword).expect(200);
  });

  it('do not share a user name, whatever its capitals', async () => {
    await create('Carla');
    for (const username of ['carla', 'CARLA', TEST_USERNAME.toUpperCase()]) {
      const res = await send('post', '/accounts', admin, { username, role: 'viewer' }).expect(409);
      expect(reasonOf(res)).toBe('username-taken');
    }
    for (const username of ['', ' ', 'dos palabras', '.oculto', '<b>x</b>', 'a'.repeat(65)]) {
      await send('post', '/accounts', admin, { username, role: 'viewer' }).expect(400);
    }
    await send('post', '/accounts', admin, { username: 'x', role: 'owner' }).expect(400);
    const name = 'una\u202Elínea';
    await send('post', '/accounts', admin, { username: 'x', role: 'viewer', name }).expect(400);
  });

  it('take another role at once, and say who gave it', async () => {
    const id = await createTestAccount(db.pool, { username: 'pedro', role: 'viewer' });
    const pedro = await signIn(app, { username: 'pedro' });
    await send('get', '/tokens', pedro).expect(403);
    await send('patch', `/accounts/${id}`, admin, { role: 'admin' }).expect(200);
    await send('get', '/tokens', pedro).expect(200);
    expect(await lastAudit(id)).toMatchObject({
      actor: TEST_USERNAME,
      action: 'account.update',
      details: { username: 'pedro', role: 'admin', roleBefore: 'viewer' },
    });
    await send('patch', `/accounts/${id}`, admin, { role: 'viewer' }).expect(200);
    await send('get', '/tokens', pedro).expect(403);
    // What changes nothing is not written down.
    const before = await lastAudit(id);
    await send('patch', `/accounts/${id}`, admin, { role: 'viewer' }).expect(200);
    expect(await lastAudit(id)).toEqual(before);
    await send('patch', `/accounts/${id}`, admin, {}).expect(400);
  });

  it('are disabled with their sessions and their live streams, and enabled again', async () => {
    const id = await createTestAccount(db.pool, { username: 'lucia', role: 'analyst' });
    const lucia = await signIn(app, { username: 'lucia' });
    const server = app.listen(0, '127.0.0.1');
    await new Promise((resolve) => server.once('listening', resolve));
    try {
      const { port } = server.address() as AddressInfo;
      const stream = await fetch(`http://127.0.0.1:${port}/api/stream`, {
        headers: { Cookie: lucia.cookie },
      });
      expect(stream.status).toBe(200);
      const res = await send('patch', `/accounts/${id}`, admin, { disabled: true }).expect(200);
      expect(accountSchema.parse(res.body).disabledAt).not.toBeNull();
      // It ends by itself: reading it to the end does not wait for ever.
      await expect(stream.text()).resolves.toBeTypeOf('string');
    } finally {
      server.closeAllConnections();
      server.close();
    }
    await send('get', '/auth/me', lucia).expect(401);
    const refused = await login('lucia', TEST_PASSWORD).expect(401);
    expect(problemSchema.parse(refused.body).detail).toBe('Wrong user name or password');
    const { rows } = await db.pool.query(
      `SELECT details FROM audit_log WHERE actor = 'lucia' ORDER BY seq DESC LIMIT 1`,
    );
    expect(rows).toEqual([{ details: { reason: 'disabled' } }]);

    await send('patch', `/accounts/${id}`, admin, { disabled: false }).expect(200);
    await login('lucia', TEST_PASSWORD).expect(200);
    await send('get', '/auth/me', lucia).expect(401);
  });

  it('do not let an administrator leave themselves out, nor change the configuration', async () => {
    const id = await createTestAccount(db.pool, { username: 'jefa', role: 'admin' });
    const jefa = await signIn(app, { username: 'jefa' });
    const own = (body: object) => send('patch', `/accounts/${id}`, jefa, body);
    expect(reasonOf(await own({ role: 'viewer' }).expect(409))).toBe('own-account');
    expect(reasonOf(await own({ disabled: true }).expect(409))).toBe('own-account');
    await own({ name: 'La jefa' }).expect(200);
    for (const what of ['password', 'second-factor/off']) {
      const res = await send('post', `/accounts/${id}/${what}`, jefa).expect(409);
      expect(reasonOf(res)).toBe('own-account');
    }

    const { items } = accountListSchema.parse((await send('get', '/accounts')).body);
    const first = items.find((item) => item.origin === 'configuration')?.id ?? '';
    const change = (body: object) => send('patch', `/accounts/${first}`, jefa, body);
    expect(reasonOf(await change({ disabled: true }).expect(409))).toBe('configuration');
    expect(reasonOf(await change({ role: 'viewer' }).expect(409))).toBe('configuration');
    const password = await send('post', `/accounts/${first}/password`, jefa).expect(409);
    expect(reasonOf(password)).toBe('configuration');
    const own2 = { current: TEST_PASSWORD, password: OWN_PASSWORD };
    expect(reasonOf(await send('post', '/auth/password', admin, own2).expect(409))).toBe(
      'configuration',
    );
    await send('patch', '/accounts/01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f', admin, {
      name: 'x',
    }).expect(404);
  });

  it('get back in when an administrator turns off a second factor that was lost', async () => {
    const id = await createTestAccount(db.pool, { username: 'olga', role: 'analyst' });
    await db.pool.query(`UPDATE accounts SET second_factor = '\\x01' WHERE id = $1`, [id]);
    expect(reasonOf(await login('olga', TEST_PASSWORD).expect(401))).toBe('code-needed');
    const res = await send('post', `/accounts/${id}/second-factor/off`).expect(200);
    expect(accountSchema.parse(res.body).secondFactor).toBe(false);
    await login('olga', TEST_PASSWORD).expect(200);
    expect(await lastAudit(id)).toMatchObject({ action: 'account.second_factor_off' });
  });

  it('do not let one guess the password of another by signing in with their own', async () => {
    // Regression of S6, where a sign-in cleared the count of its address, whoever it was.
    await createTestAccount(db.pool, { username: 'dentro', role: 'viewer' });
    const from = (username: string, password: string) =>
      request(app)
        .post('/api/auth/login')
        .set('X-Forwarded-For', '203.0.113.9')
        .send({ username, password });
    for (let i = 0; i < 4; i += 1) await from(TEST_USERNAME, `guess-${i}`).expect(401);
    await from('dentro', TEST_PASSWORD).expect(200);
    await from(TEST_USERNAME, 'guess-4').expect(429);
    await from(TEST_USERNAME, TEST_PASSWORD).expect(429);
    // The others behind that address go on.
    await from('dentro', TEST_PASSWORD).expect(200);
    // But not for whoever tries one password with many names.
    for (let i = 0; i < 14; i += 1) await from(`nobody-${i}`, 'the-same-one').expect(401);
    await from('nobody-15', 'the-same-one').expect(429);
    await from('dentro', TEST_PASSWORD).expect(429);
  });

  it('are at most two hundred', async () => {
    await db.pool.query(
      `INSERT INTO accounts (id, username, role, origin, password_hash)
       SELECT gen_random_uuid(), 'many-' || n, 'viewer', 'dashboard', 'x'
         FROM generate_series(1, $1 - (SELECT count(*)::int FROM accounts)) AS n`,
      [MAX_ACCOUNTS],
    );
    const res = await send('post', '/accounts', admin, { username: 'last', role: 'viewer' });
    expect(res.status).toBe(409);
    expect(reasonOf(res)).toBe('too-many');
  });
});
