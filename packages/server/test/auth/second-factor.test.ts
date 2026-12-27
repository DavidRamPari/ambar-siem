/** Signing in with a code (S32, ARCHITECTURE §12.1), through the API as the dashboard does. */
import {
  problemSchema,
  recoveryCodesSchema,
  secondFactorDraftSchema,
  sessionInfoSchema,
} from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { writePassword } from '../../src/auth/accounts.js';
import { withTransaction } from '../../src/db/sql.js';
import { createTestApp } from '../helpers/app.js';
import {
  TEST_PASSWORD,
  TEST_PASSWORD_HASH,
  createSignedInSession,
  createTestAccount,
  signIn,
  type SignedIn,
} from '../helpers/auth.js';
import { appCode } from '../helpers/authenticator.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

describe('the second factor', () => {
  let db: TestDatabase;
  let testApp: ReturnType<typeof createTestApp>;
  let app: typeof testApp.app;
  let people = 0;
  let addresses = 0;

  beforeAll(async () => {
    db = await createTestDatabase();
    testApp = createTestApp({ pool: db.pool, signedIn: false, env: { TRUST_PROXY: 'loopback' } });
    app = testApp.app;
  });
  afterAll(() => db.cleanup());

  /** Somebody new, signed in, so that nothing of one test reaches another. */
  async function somebody() {
    people += 1;
    const username = `person-${people}`;
    const id = await createTestAccount(db.pool, { username, role: 'analyst' });
    return {
      id,
      username,
      session: await createSignedInSession(testApp.deps.config, db.pool, username),
    };
  }

  const post = (session: SignedIn, path: string, body: object, on = app) =>
    request(on).post(`/api/auth/${path}`).set(session.headers).send(body);

  /** Turns it on, with the code of `later`; what the app and the paper have then. */
  async function turnOn(session: SignedIn, later = 0) {
    const draft = secondFactorDraftSchema.parse(
      (await post(session, 'second-factor/draft', { password: TEST_PASSWORD }).expect(200)).body,
    );
    const res = await post(session, 'second-factor', {
      draft: draft.draft,
      code: appCode(draft.secret, later),
    }).expect(200);
    return { secret: draft.secret, codes: recoveryCodesSchema.parse(res.body).codes };
  }

  /** Each sign-in from an address of its own, unless the test says one. */
  function login(username: string, code?: string, ip?: string, on = app) {
    addresses += 1;
    const from = ip ?? `198.51.100.${addresses % 250}`;
    return request(on)
      .post('/api/auth/login')
      .set('X-Forwarded-For', from)
      .send({ username, password: TEST_PASSWORD, ...(code === undefined ? {} : { code }) });
  }

  const reasonOf = (res: request.Response) => problemSchema.parse(res.body).errors?.[0]?.path;

  async function auditOf(username: string) {
    const { rows } = await db.pool.query<{ action: string; details: Record<string, unknown> }>(
      'SELECT action, details FROM audit_log WHERE actor = $1 ORDER BY seq',
      [username],
    );
    return rows;
  }

  it('is asked for once it is on, and signs in with the code of the app', async () => {
    const { username, session } = await somebody();
    await login(username).expect(200);
    const { secret } = await turnOn(session, -1);

    const asked = await login(username).expect(401);
    expect(reasonOf(asked)).toBe('code-needed');
    expect(asked.headers['set-cookie']).toBeUndefined();

    const res = await login(username, appCode(secret)).expect(200);
    expect(sessionInfoSchema.parse(res.body)).toMatchObject({
      username,
      secondFactor: true,
      recoveryCodes: 10,
      pending: null,
    });
    const audit = await auditOf(username);
    expect(audit.map((row) => row.action)).toEqual([
      'auth.login',
      'auth.second_factor_on',
      'auth.login',
    ]);
    expect(JSON.stringify(audit)).not.toContain(secret.replaceAll(' ', ''));
  });

  it('says nothing of the code to whoever does not have the password', async () => {
    const { username, session } = await somebody();
    await turnOn(session);
    const res = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', '203.0.113.40')
      .send({ username, password: 'not-the-password', code: '000000' })
      .expect(401);
    expect(problemSchema.parse(res.body)).toMatchObject({ detail: 'Wrong user name or password' });
    expect(reasonOf(res)).toBeUndefined();
  });

  it('takes a code once, and none from before it', async () => {
    const { username, session } = await somebody();
    const { secret } = await turnOn(session, -1);
    const code = appCode(secret);
    await login(username, code).expect(200);
    expect(reasonOf(await login(username, code).expect(401))).toBe('code-wrong');
    expect(reasonOf(await login(username, appCode(secret, -1)).expect(401))).toBe('code-wrong');
    await login(username, appCode(secret, 1)).expect(200);
  });

  it('makes whoever tries codes wait, from wherever they come, and longer each time', async () => {
    const { id, username, session } = await somebody();
    const { secret, codes } = await turnOn(session, -1);
    const wrong = appCode(secret, 500);
    for (let i = 0; i < 5; i += 1) {
      expect(reasonOf(await login(username, wrong).expect(401))).toBe('code-wrong');
    }
    // Also with the right one, and from an address that never failed.
    const locked = await login(username, appCode(secret)).expect(429);
    expect(reasonOf(locked)).toBe('code-locked');
    expect(Number(locked.headers['retry-after'])).toBeGreaterThan(14 * 60);
    expect(Number(locked.headers['retry-after'])).toBeLessThanOrEqual(15 * 60);

    // A recovery code is no guess: its owner is not kept out by whoever tries.
    await login(username, codes[0]).expect(200);

    await db.pool.query('UPDATE accounts SET code_locked_until = now() WHERE id = $1', [id]);
    for (let i = 0; i < 5; i += 1) await login(username, wrong).expect(401);
    const again = await login(username, appCode(secret)).expect(429);
    expect(Number(again.headers['retry-after'])).toBeGreaterThan(29 * 60);

    // The right code opens the account, and takes one wrong one off the count and not all of them:
    // whoever knows the password would have four more after each time that its owner enters.
    const failures = async () => {
      const { rows } = await db.pool.query<{ code_failures: number }>(
        'SELECT code_failures FROM accounts WHERE id = $1',
        [id],
      );
      return rows[0]?.code_failures;
    };
    await db.pool.query('UPDATE accounts SET code_locked_until = now() WHERE id = $1', [id]);
    await login(username, appCode(secret)).expect(200);
    expect(await failures()).toBe(9);
    const failed = (await auditOf(username)).filter((row) => row.action === 'auth.login_failed');
    expect(failed).toHaveLength(10);
    expect(failed[0]?.details).toEqual({ reason: 'code-wrong' });
    await login(username, wrong).expect(401);
    const once = await login(username, appCode(secret, 1)).expect(429);
    expect(Number(once.headers['retry-after'])).toBeGreaterThan(29 * 60);

    // Whoever tried them knew the password, so with another one the account begins anew.
    await withTransaction(db.pool, (client) =>
      writePassword(client, id, { passwordHash: TEST_PASSWORD_HASH, temporary: false }),
    );
    expect(await failures()).toBe(0);
    await login(username, appCode(secret, 1)).expect(200);
  });

  it('forgets the few mistakes of whoever goes on signing in', async () => {
    const { id, username, session } = await somebody();
    const { secret } = await turnOn(session, -1);
    await login(username, appCode(secret, 500)).expect(401);
    await login(username, appCode(secret)).expect(200);
    const { rows } = await db.pool.query('SELECT code_failures FROM accounts WHERE id = $1', [id]);
    expect(rows).toEqual([{ code_failures: 0 }]);
  });

  it('takes as many codes from whoever sends them all at once', async () => {
    const { id, username, session } = await somebody();
    const { secret } = await turnOn(session, -1);
    const wrong = appCode(secret, 500);
    const answers = await Promise.all(Array.from({ length: 30 }, () => login(username, wrong)));
    const reasons = answers.map(reasonOf);
    expect(reasons.filter((reason) => reason === 'code-wrong')).toHaveLength(5);
    // The others were told to wait, for the code or because so many passwords were being checked.
    const others = answers.filter((res) => reasonOf(res) !== 'code-wrong');
    expect(others.every(({ status }) => status === 429 || status === 503)).toBe(true);
    // Only those that were compared count, so the wait is the first one and not a day.
    const { rows } = await db.pool.query<{ code_failures: number; seconds: number }>(
      `SELECT code_failures, extract(epoch FROM code_locked_until - now())::float8 AS seconds
         FROM accounts WHERE id = $1`,
      [id],
    );
    expect(rows[0]?.code_failures).toBe(5);
    expect(rows[0]?.seconds).toBeLessThanOrEqual(15 * 60);
  });

  it('signs in with each recovery code once', async () => {
    const { username, session } = await somebody();
    const { codes } = await turnOn(session);
    expect(new Set(codes).size).toBe(10);
    const typed = (codes[3] ?? '').toUpperCase().replaceAll('-', ' ');
    const res = await login(username, typed).expect(200);
    expect(sessionInfoSchema.parse(res.body).recoveryCodes).toBe(9);
    expect(reasonOf(await login(username, typed).expect(401))).toBe('code-wrong');
    expect((await auditOf(username)).at(-2)).toEqual({
      action: 'auth.login',
      details: { recoveryCodesLeft: 9 },
    });
    // Those of another account are not good here.
    const other = await somebody();
    await turnOn(other.session);
    await login(other.username, codes[4]).expect(401);

    const again = { password: TEST_PASSWORD, code: codes[5] };
    const others = await post(session, 'recovery-codes', again).expect(200);
    await login(username, codes[6]).expect(401);
    await login(username, recoveryCodesSchema.parse(others.body).codes[0]).expect(200);
  });

  it('asks for a code of the one that there is, to give other codes or to go to another phone', async () => {
    const { username, session } = await somebody();
    const { secret, codes } = await turnOn(session, -1);
    const password = TEST_PASSWORD;
    // With the password alone, whoever knows it and finds a browser open would leave with a way
    // around the second factor (S41-11).
    for (const path of ['recovery-codes', 'second-factor/draft']) {
      expect(reasonOf(await post(session, path, { password }).expect(403))).toBe('code-needed');
      const wrong = { password, code: appCode(secret, 90) };
      expect(reasonOf(await post(session, path, wrong).expect(403))).toBe('code-wrong');
      const neither = { password: 'no', code: appCode(secret, 90) };
      expect(reasonOf(await post(session, path, neither).expect(403))).toBe('password-wrong');
    }
    expect(
      sessionInfoSchema.parse((await login(username, codes[0]).expect(200)).body),
    ).toMatchObject({ recoveryCodes: 9 });

    const others = await post(session, 'recovery-codes', { password, code: appCode(secret) });
    const [first, second] = recoveryCodesSchema.parse(others.body).codes;
    await login(username, codes[1]).expect(401);

    // A recovery code is good for it too: it is what there is when the phone is gone.
    const drafted = await post(session, 'second-factor/draft', { password, code: first });
    const next = secondFactorDraftSchema.parse(drafted.body);
    await post(session, 'second-factor', {
      draft: next.draft,
      code: appCode(next.secret, -1),
    }).expect(200);
    expect(reasonOf(await login(username, appCode(secret, 1)).expect(401))).toBe('code-wrong');
    await login(username, appCode(next.secret)).expect(200);
    await login(username, second).expect(401);
    expect((await auditOf(username)).map((row) => row.action)).toEqual([
      'auth.second_factor_on',
      'auth.login_failed',
      'auth.login_failed',
      'auth.login_failed',
      'auth.login_failed',
      'auth.login',
      'auth.recovery_codes',
      'auth.login_failed',
      'auth.second_factor_on',
      'auth.login_failed',
      'auth.login',
      'auth.login_failed',
    ]);
  });

  it('is not changed with a secret that was given before there was one', async () => {
    const { username, session } = await somebody();
    const password = TEST_PASSWORD;
    const early = secondFactorDraftSchema.parse(
      (await post(session, 'second-factor/draft', { password }).expect(200)).body,
    );
    const { secret } = await turnOn(session, -1);
    // It was given for the password alone, which is not enough any more.
    const body = { draft: early.draft, code: appCode(early.secret) };
    expect(reasonOf(await post(session, 'second-factor', body).expect(400))).toBe('code-wrong');
    await login(username, appCode(secret)).expect(200);
  });

  it('is on only once the app has the secret, and only for whoever asked', async () => {
    const { username, session } = await somebody();
    const other = await somebody();
    expect(
      (await post(session, 'second-factor/draft', { password: 'no' }).expect(403)).status,
    ).toBe(403);
    const drafted = await post(session, 'second-factor/draft', { password: TEST_PASSWORD });
    const { draft, secret, uri } = secondFactorDraftSchema.parse(drafted.body);
    expect(new URL(uri).searchParams.get('secret')).toBe(secret.replaceAll(' ', ''));

    const wrong = { draft, code: appCode(secret, 700) };
    expect(reasonOf(await post(session, 'second-factor', wrong).expect(400))).toBe('code-wrong');
    await login(username).expect(200);
    // The draft of one account does nothing in another, and neither does one that was changed.
    const code = appCode(secret);
    await post(other.session, 'second-factor', { draft, code }).expect(400);
    await post(session, 'second-factor', { draft: `${draft.slice(0, -2)}AA`, code }).expect(400);
    await post(session, 'second-factor', { draft, code }).expect(200);
    await login(username).expect(401);
  });

  it('ends the other sessions of the account when it is turned on', async () => {
    const { username, session } = await somebody();
    const elsewhere = await signIn(app, { username });
    await turnOn(session);
    await request(app).get('/api/auth/me').set('Cookie', elsewhere.cookie).expect(401);
    await request(app).get('/api/auth/me').set('Cookie', session.cookie).expect(200);
  });

  it('is turned off with the password and a code', async () => {
    const { username, session } = await somebody();
    const { secret, codes } = await turnOn(session, -1);
    const off = (body: object) => post(session, 'second-factor/off', body);
    const password = TEST_PASSWORD;
    expect(reasonOf(await off({ password: 'no', code: appCode(secret) }).expect(403))).toBe(
      'password-wrong',
    );
    expect(reasonOf(await off({ password, code: appCode(secret, 90) }).expect(403))).toBe(
      'code-wrong',
    );
    await off({ password, code: appCode(secret) }).expect(204);
    await login(username).expect(200);
    const { rows } = await db.pool.query(
      'SELECT count(*)::int AS left FROM account_recovery_codes c JOIN accounts a ON a.id = c.account_id WHERE a.username = $1',
      [username],
    );
    expect(rows).toEqual([{ left: 0 }]);
    expect(codes).toHaveLength(10);
  });

  it('keeps the secret unreadable without SESSION_SECRET, and says so', async () => {
    const { id, username, session } = await somebody();
    const { secret, codes } = await turnOn(session, -1);
    const { rows } = await db.pool.query<{ second_factor: Buffer }>(
      'SELECT second_factor FROM accounts WHERE id = $1',
      [id],
    );
    const stored = rows[0]?.second_factor ?? Buffer.alloc(0);
    expect(stored.length).toBeGreaterThan(20);
    expect(stored.toString('latin1')).not.toContain(secret.replaceAll(' ', ''));

    const { app: changed } = createTestApp({
      pool: db.pool,
      signedIn: false,
      env: { SESSION_SECRET: 'another-secret-for-this-test' },
    });
    const code = appCode(secret);
    expect(reasonOf(await login(username, code, undefined, changed).expect(401))).toBe(
      'code-unreadable',
    );
    await login(username, codes[0], undefined, changed).expect(200);
    // Nor can somebody who writes in the database give an account the secret of another.
    const other = await somebody();
    await turnOn(other.session, -1);
    await db.pool.query('UPDATE accounts SET second_factor = $1 WHERE id = $2', [stored, other.id]);
    expect(reasonOf(await login(other.username, code).expect(401))).toBe('code-unreadable');
  });

  describe('where the configuration asks for it', () => {
    it('leaves the account nothing else to do until it is on, nor to turn it off', async () => {
      const { username } = await somebody();
      const { app: strict, deps } = createTestApp({
        pool: db.pool,
        signedIn: false,
        env: { REQUIRE_SECOND_FACTOR: 'everybody' },
      });
      const session = await createSignedInSession(deps.config, db.pool, username);
      const get = (path: string) => request(strict).get(path).set('Cookie', session.cookie);
      expect(sessionInfoSchema.parse((await get('/api/auth/me')).body).pending).toBe(
        'second-factor',
      );
      expect(reasonOf(await get('/api/alerts').expect(403))).toBe('second-factor');
      expect(reasonOf(await get('/api/stream').expect(403))).toBe('second-factor');

      const drafted = await post(
        session,
        'second-factor/draft',
        { password: TEST_PASSWORD },
        strict,
      );
      const { draft, secret } = secondFactorDraftSchema.parse(drafted.body);
      const code = appCode(secret, -1);
      await post(session, 'second-factor', { draft, code }, strict).expect(200);
      await get('/api/alerts').expect(200);
      const off = { password: TEST_PASSWORD, code: appCode(secret) };
      const refused = await post(session, 'second-factor/off', off, strict).expect(409);
      expect(reasonOf(refused)).toBe('second-factor-required');
    });

    it('can be only for administrators', async () => {
      const { username } = await somebody();
      const { app: strict, deps } = createTestApp({
        pool: db.pool,
        signedIn: false,
        env: { REQUIRE_SECOND_FACTOR: 'administrators' },
      });
      const analyst = await createSignedInSession(deps.config, db.pool, username);
      const admin = await createSignedInSession(deps.config, db.pool);
      await request(strict).get('/api/alerts').set('Cookie', analyst.cookie).expect(200);
      await request(strict).get('/api/alerts').set('Cookie', admin.cookie).expect(403);
    });
  });
});
