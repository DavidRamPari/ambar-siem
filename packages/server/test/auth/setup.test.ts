/** The first administrator of an installation without an account in its configuration (S43). */
import {
  accountListSchema,
  auditPageSchema,
  problemSchema,
  sessionInfoSchema,
  setupStateSchema,
} from '@centinela/shared';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { hasAdministrator, updateAccount } from '../../src/auth/accounts.js';
import { DEV_ADMIN_PASSWORD } from '../../src/config.js';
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

const CODE = 'the code of this installation';
const PASSWORD = 'un gato en la azotea';
/** What the installer writes: nobody in the configuration, and a code. */
const NEW = { ADMIN_USERNAME: '', ADMIN_PASSWORD_HASH: '', SETUP_CODE: CODE };

describe('the first administrator', () => {
  let db: TestDatabase;
  beforeEach(async () => {
    db = await createTestDatabase();
  });
  afterEach(() => db.cleanup());

  function start(env: Record<string, string> = NEW) {
    return createTestApp({
      pool: db.pool,
      signedIn: false,
      env: { RATE_LIMIT_AUTH_PER_MINUTE: '1000', ...env },
    });
  }
  type App = ReturnType<typeof start>['app'];

  const needed = async (app: App) =>
    setupStateSchema.parse((await request(app).get('/api/auth/setup').expect(200)).body).needed;
  const setUp = (app: App, body: object = {}) =>
    request(app)
      .post('/api/auth/setup')
      .send({ code: CODE, username: 'ana', name: 'Ana Torres', password: PASSWORD, ...body });
  const reasonOf = (res: request.Response) => problemSchema.parse(res.body).errors?.[0]?.path;
  const signInAs = (app: App, username: string, password: string) =>
    request(app).post('/api/auth/login').send({ username, password });
  const get = (app: App, path: string, by: SignedIn) =>
    request(app).get(`/api${path}`).set(by.headers);

  it('is created once, with the code, and is signed in', async () => {
    const { app } = start();
    expect(await needed(app)).toBe(true);
    // Nobody can enter yet, whatever they write.
    await signInAs(app, TEST_USERNAME, TEST_PASSWORD).expect(401);
    await signInAs(app, 'admin', DEV_ADMIN_PASSWORD).expect(401);

    const created = await setUp(app).expect(201);
    expect(sessionInfoSchema.parse(created.body)).toMatchObject({
      username: 'ana',
      name: 'Ana Torres',
      role: 'admin',
      origin: 'dashboard',
      pending: null,
    });
    expect(created.headers['set-cookie']).toHaveLength(2);
    expect(await needed(app)).toBe(false);

    const ana = await signIn(app, { username: 'ana', password: PASSWORD });
    const { items } = accountListSchema.parse((await get(app, '/accounts', ana)).body);
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({ username: 'ana', temporaryUntil: null, createdBy: null });
    const audit = auditPageSchema.parse((await get(app, '/audit', ana)).body).items;
    expect(audit.find(({ action }) => action === 'account.create')).toMatchObject({
      actor: 'ana',
      target: items[0]?.id,
      details: { username: 'ana', role: 'admin', first: true },
    });
    expect(JSON.stringify(audit)).not.toContain(CODE);
    expect(JSON.stringify(audit)).not.toContain(PASSWORD);

    // The code opens nothing any more, neither here nor after starting again.
    expect(reasonOf(await setUp(app, { username: 'eva' }).expect(409))).toBe('setup-done');
    const again = start().app;
    expect(await needed(again)).toBe(false);
    expect(reasonOf(await setUp(again, { username: 'eva' }).expect(409))).toBe('setup-done');
  });

  it('is not created without the code, and whoever tries has to wait', async () => {
    const { app } = start({ ...NEW, LOGIN_MAX_FAILURES: '3' });
    const wrong = () => setUp(app, { code: 'another code, just as long' });
    expect(reasonOf(await wrong().expect(403))).toBe('setup-code');
    await wrong().expect(403);
    const locked = await wrong().expect(429);
    expect(Number(locked.headers['retry-after'])).toBeGreaterThan(60);
    // The right one waits too, or trying would cost nothing.
    await setUp(app).expect(429);
    expect(await hasAdministrator(db.pool)).toBe(false);
    const { rows } = await db.pool.query<{ actor: string; action: string; details: object }>(
      'SELECT actor, action, details FROM audit_log ORDER BY seq',
    );
    expect(rows[0]).toMatchObject({
      actor: 'ana',
      action: 'auth.login_failed',
      details: { reason: 'setup-code' },
    });
    expect(rows.at(-1)?.action).toBe('auth.lockout');
    expect(JSON.stringify(rows)).not.toContain('another code');
  });

  it('chooses a password like everybody else, and says who it is', async () => {
    const { app } = start();
    expect(reasonOf(await setUp(app, { password: 'corta' }).expect(400))).toBe('too-short');
    expect(reasonOf(await setUp(app, { password: 'aaaaaaaaaaaaaa' }).expect(400))).toBe('repeated');
    expect(reasonOf(await setUp(app, { password: 'soy Ana la primera' }).expect(400))).toBe(
      'has-username',
    );
    await setUp(app, { username: '' }).expect(400);
    await setUp(app, { username: 'ana torres' }).expect(400);
    await setUp(app, { role: 'viewer' }).expect(400);
    // None of them counts as a wrong code.
    await setUp(app).expect(201);
  });

  it('is one, also when two are sent at the same moment', async () => {
    const { app } = start();
    const other = start().app;
    const answers = await Promise.all([setUp(app), setUp(other, { username: 'eva' })]);
    expect(answers.map(({ status }) => status).sort()).toEqual([201, 409]);
    const { rows } = await db.pool.query('SELECT username FROM accounts');
    expect(rows).toHaveLength(1);
  });

  it('turns on the second factor first where the configuration asks for it', async () => {
    const { app } = start({ ...NEW, REQUIRE_SECOND_FACTOR: 'administrators' });
    const created = await setUp(app).expect(201);
    expect(sessionInfoSchema.parse(created.body).pending).toBe('second-factor');
  });

  it('is not needed with an account in the configuration, whatever the code', async () => {
    const { app } = start({ SETUP_CODE: CODE });
    expect(await needed(app)).toBe(false);
    expect(reasonOf(await setUp(app).expect(409))).toBe('setup-done');
    await signInAs(app, TEST_USERNAME, TEST_PASSWORD).expect(200);
  });

  it('comes after the account of the configuration when that one leaves', async () => {
    const before = start({});
    const session = await createSignedInSession(before.deps.config, db.pool);
    await get(before.app, '/auth/me', session).expect(200);

    // Without ADMIN_USERNAME that account is nobody's: neither its session nor any password.
    const { app } = start();
    expect(await needed(app)).toBe(true);
    await get(app, '/auth/me', session).expect(401);
    for (const password of [TEST_PASSWORD, DEV_ADMIN_PASSWORD, '!', '']) {
      const { status } = await signInAs(app, TEST_USERNAME, password);
      expect([400, 401]).toContain(status);
    }
    // Its name is still in the audit log, so nobody else takes it.
    const taken = await setUp(app, { username: TEST_USERNAME.toUpperCase() }).expect(409);
    expect(reasonOf(taken)).toBe('username-taken');
    await setUp(app).expect(201);
    const ana = await signIn(app, { username: 'ana', password: PASSWORD });
    const { items } = accountListSchema.parse((await get(app, '/accounts', ana)).body);
    const old = items.find(({ username }) => username === TEST_USERNAME);
    expect(old).toMatchObject({ origin: 'dashboard', role: 'admin' });
    expect(old?.disabledAt).not.toBeNull();

    // An administrator gives it a password, as to any other.
    await request(app)
      .patch(`/api/accounts/${old?.id ?? ''}`)
      .set(ana.headers)
      .send({ disabled: false })
      .expect(200);
    await signInAs(app, TEST_USERNAME, '!').expect(401);
    const given = await request(app)
      .post(`/api/accounts/${old?.id ?? ''}/password`)
      .set(ana.headers)
      .expect(200);
    const { temporaryPassword } = given.body as { temporaryPassword: string };
    await signInAs(app, TEST_USERNAME, temporaryPassword).expect(200);
  });

  it('leaves the account of the configuration as it was when that one comes back', async () => {
    await createSignedInSession(start({}).deps.config, db.pool);
    await needed(start().app);
    const { app, deps } = start({});
    const session = await createSignedInSession(deps.config, db.pool);
    const { items } = accountListSchema.parse((await get(app, '/accounts', session)).body);
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({
      username: TEST_USERNAME,
      origin: 'configuration',
      disabledAt: null,
    });
    await signInAs(app, TEST_USERNAME, TEST_PASSWORD).expect(200);
  });
});

describe('the last administrator', () => {
  let db: TestDatabase;
  beforeEach(async () => {
    db = await createTestDatabase();
  });
  afterEach(() => db.cleanup());

  it('stays when two of them disable each other at the same moment', async () => {
    const ana = {
      id: await createTestAccount(db.pool, { username: 'ana', role: 'admin' }),
      username: 'ana',
    };
    const eva = {
      id: await createTestAccount(db.pool, { username: 'eva', role: 'admin' }),
      username: 'eva',
    };
    const [first, second] = [await db.pool.connect(), await db.pool.connect()];
    try {
      await first.query('BEGIN');
      await second.query('BEGIN');
      expect(await updateAccount(first, eva.id, { disabled: true }, ana)).toMatchObject({
        ok: true,
      });
      const late = updateAccount(second, ana.id, { role: 'viewer' }, eva);
      await first.query('COMMIT');
      expect(await late).toEqual({ ok: false, reason: 'last-administrator' });
      await second.query('COMMIT');
    } finally {
      first.release();
      second.release();
    }
    expect(await hasAdministrator(db.pool)).toBe(true);
    expect(await hasAdministrator(db.pool, ana.id)).toBe(false);
  });
});
