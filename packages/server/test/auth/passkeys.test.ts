/** Signing in with a passkey (S40, ARCHITECTURE §12.3), through the API as a browser uses it. */
import {
  MAX_PASSKEYS_PER_ACCOUNT,
  PASSKEY_ALGORITHMS,
  auditPageSchema,
  ownSessionListSchema,
  passkeyChallengeSchema,
  passkeyDraftSchema,
  passkeyListSchema,
  passkeySchema,
  problemSchema,
  recoveryCodesSchema,
  secondFactorDraftSchema,
  sessionInfoSchema,
  type Passkey,
  type Role,
} from '@centinela/shared';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { createTestApp } from '../helpers/app.js';
import {
  TEST_PASSWORD,
  createSignedInSession,
  createTestAccount,
  setCookies,
  signedInHeaders,
  type SignedIn,
} from '../helpers/auth.js';
import { appCode } from '../helpers/authenticator.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { softPasskey, type Odd, type SoftPasskey } from '../helpers/passkey.js';

type Method = 'get' | 'post' | 'delete' | 'patch';

describe('passkeys', () => {
  let db: TestDatabase;
  let testApp: ReturnType<typeof createTestApp>;
  let app: typeof testApp.app;
  let admin: SignedIn;
  let people = 0;

  const appWith = (env: Record<string, string> = {}) =>
    createTestApp({
      pool: db.pool,
      signedIn: false,
      env: { TRUST_PROXY: 'loopback', RATE_LIMIT_AUTH_PER_MINUTE: '1000', ...env },
    });

  beforeAll(async () => {
    db = await createTestDatabase();
    testApp = appWith();
    app = testApp.app;
    admin = await createSignedInSession(testApp.deps.config, db.pool);
  });
  afterEach(() => vi.useRealTimers());
  afterAll(() => db.cleanup());

  async function somebody(role: Role = 'analyst') {
    people += 1;
    const username = `person-${people}`;
    const id = await createTestAccount(db.pool, { username, role });
    const session = await createSignedInSession(testApp.deps.config, db.pool, username);
    return { id, username, session };
  }

  const send = (method: Method, path: string, by: SignedIn, body?: object) =>
    request(app)[method](`/api${path}`).set(by.headers).send(body);
  const reasonOf = (res: request.Response) => problemSchema.parse(res.body).errors?.[0]?.path;
  const drafted = async (by: SignedIn, code?: string) =>
    passkeyDraftSchema.parse(
      (
        await send('post', '/auth/passkeys/draft', by, { password: TEST_PASSWORD, code }).expect(
          200,
        )
      ).body,
    );
  async function add(by: SignedIn, passkey = softPasskey(), name = 'Laptop'): Promise<Passkey> {
    const { challenge } = await drafted(by);
    const res = await send('post', '/auth/passkeys', by, passkey.create(challenge, name));
    expect(res.status, JSON.stringify(res.body)).toBe(201);
    return passkeySchema.parse(res.body);
  }
  const own = async (by: SignedIn) =>
    passkeyListSchema.parse((await send('get', '/auth/passkeys', by).expect(200)).body).items;

  const challenge = async (on = app): Promise<string> =>
    passkeyChallengeSchema.parse(
      (await request(on).post('/api/auth/login/passkey/challenge').expect(200)).body,
    ).challenge;
  /** From an address of its own, so that nobody waits for the failures of another test. */
  const post = (body: object, ip = `198.51.100.${people}`) =>
    request(app).post('/api/auth/login/passkey').set('X-Forwarded-For', ip).send(body);
  const enter = async (passkey: SoftPasskey, odd?: Odd) =>
    post(passkey.signIn(await challenge(), odd));
  function sessionOf(res: request.Response): SignedIn {
    const cookies = setCookies(res);
    const { names } = admin;
    return signedInHeaders(
      cookies.get(names.session)?.value ?? '',
      cookies.get(names.csrf)?.value ?? '',
      names,
    );
  }

  async function audit(action: string, username: string) {
    const res = await send('get', `/audit?action=${action}&limit=200`, admin).expect(200);
    return auditPageSchema.parse(res.body).items.filter(({ actor }) => actor === username);
  }

  it.each(PASSKEY_ALGORITHMS)('sign in with no password nor code (%i)', async (algorithm) => {
    const { session, username, id: accountId } = await somebody();
    const passkey = softPasskey({ algorithm });
    const added = await add(session, passkey, '  My laptop ');
    expect(added).toMatchObject({
      name: 'My laptop',
      origin: 'https://siem.example',
      synced: false,
      lastUsedAt: null,
    });

    const res = await enter(passkey).then((answer) => answer);
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(sessionInfoSchema.parse(res.body)).toMatchObject({ username, role: 'analyst' });
    const entered = sessionOf(res);
    await send('get', '/alerts', entered).expect(200);
    await enter(passkey).then((again) => expect(again.status).toBe(200));

    const [listed] = await own(entered);
    expect(listed).toMatchObject({ id: added.id, name: 'My laptop' });
    expect(listed?.lastUsedAt).not.toBeNull();
    const sessions = await send('get', '/auth/sessions', entered).expect(200);
    expect(ownSessionListSchema.parse(sessions.body).items[0]).toMatchObject({
      current: true,
      signedInWith: 'passkey',
    });

    expect((await audit('auth.passkey_add', username))[0]).toMatchObject({
      target: added.id,
      details: { name: 'My laptop', address: 'https://siem.example', synced: false },
    });
    expect((await audit('auth.login', username))[0]?.details).toEqual({ passkey: 'My laptop' });
    const { rows } = await db.pool.query<{ last_sign_in_at: Date | null }>(
      'SELECT last_sign_in_at FROM accounts WHERE id = $1',
      [accountId],
    );
    expect(rows[0]?.last_sign_in_at).not.toBeNull();
  });

  it('ask for the password again to be made, and for a code when there is a second factor', async () => {
    const { session } = await somebody();
    const draft = (body: object, by = session) => send('post', '/auth/passkeys/draft', by, body);
    expect(reasonOf(await draft({ password: 'not this one' }).expect(403))).toBe('password-wrong');

    const { secret, draft: sealed } = secondFactorDraftSchema.parse(
      (
        await send('post', '/auth/second-factor/draft', session, {
          password: TEST_PASSWORD,
        }).expect(200)
      ).body,
    );
    const on = await send('post', '/auth/second-factor', session, {
      draft: sealed,
      code: appCode(secret),
    }).expect(200);
    const [recovery = ''] = recoveryCodesSchema.parse(on.body).codes;
    expect(reasonOf(await draft({ password: TEST_PASSWORD }).expect(403))).toBe('code-needed');
    expect(reasonOf(await draft({ password: TEST_PASSWORD, code: '000000' }).expect(403))).toBe(
      'code-wrong',
    );
    const { challenge: toSign } = await drafted(session, recovery);
    const passkey = softPasskey();
    await send('post', '/auth/passkeys', session, passkey.create(toSign)).expect(201);
    // It is a device and whoever it knows, which is what the code was for.
    expect((await enter(passkey)).status).toBe(200);
  });

  it('are only made with what was given for it, once, and in time', async () => {
    const { session } = await somebody();
    const other = await somebody();
    const make = (by: SignedIn, body: object) => send('post', '/auth/passkeys', by, body);

    const { challenge: ofOther } = await drafted(other.session);
    expect(reasonOf(await make(session, softPasskey().create(ofOther)).expect(400))).toBe(
      'passkey-late',
    );
    const toSignIn = await challenge();
    expect(reasonOf(await make(session, softPasskey().create(toSignIn)).expect(400))).toBe(
      'passkey-late',
    );

    const { challenge: toSign } = await drafted(session);
    const passkey = softPasskey();
    await make(session, passkey.create(toSign)).expect(201);
    expect(reasonOf(await make(session, softPasskey().create(toSign)).expect(400))).toBe(
      'passkey-late',
    );
    // The same one for somebody else would open the account of the first.
    const { challenge: again } = await drafted(other.session);
    expect(reasonOf(await make(other.session, passkey.create(again)).expect(409))).toBe(
      'passkey-taken',
    );

    const { challenge: old } = await drafted(session);
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 5 * 60_000 + 1000 });
    expect(reasonOf(await make(session, softPasskey().create(old)).expect(400))).toBe(
      'passkey-late',
    );
  });

  it.each<[string, Odd]>([
    ['without asking who it was', { verified: false }],
    ['with nobody there', { present: false }],
    ['for a page inside of another', { crossOrigin: true }],
    ['for another name', { host: 'other.example' }],
    ['for a page without HTTPS', { origin: 'http://siem.example' }],
    ['for an address', { origin: 'https://10.0.0.5' }],
    ['to sign in, and not to be made', { type: 'webauthn.get' }],
    ['in a copy, by one that cannot be in any', { copied: true }],
  ])('are not kept when they were made %s', async (_what, odd) => {
    const { session } = await somebody();
    const { challenge: toSign } = await drafted(session);
    const res = await send(
      'post',
      '/auth/passkeys',
      session,
      softPasskey().create(toSign, 'Odd', odd),
    );
    expect(res.status).toBe(400);
    expect(reasonOf(res)).toBe('passkey-wrong');
    expect(await own(session)).toEqual([]);
  });

  it.each<[string, Odd]>([
    ['without asking who it was', { verified: false }],
    ['with nobody there', { present: false }],
    ['in a page inside of another', { crossOrigin: true }],
    ['in the page of somebody else', { origin: 'https://siem.example.evil' }],
    ['at another port of the same name', { origin: 'https://siem.example:8443' }],
    ['for another name', { host: 'other.example' }],
    ['to be made, and not to sign in', { type: 'webauthn.create' }],
    ['in a copy, by one that cannot be in any', { copied: true }],
  ])('do not open the account with what was signed %s', async (_what, odd) => {
    const { session, username } = await somebody();
    const passkey = softPasskey();
    await add(session, passkey);
    const res = await enter(passkey, odd);
    expect(res.status).toBe(401);
    expect(reasonOf(res)).toBe('passkey-wrong');
    expect(setCookies(res).size).toBe(0);
    expect(await audit('auth.login', username)).toEqual([]);
    expect((await enter(passkey)).status).toBe(200);
  });

  it('open it once with each answer, also when it comes twice at the same moment', async () => {
    const { session, username } = await somebody();
    // One that does not count: only the challenge says that it is the same answer.
    const passkey = softPasskey({ synced: true, counts: false });
    expect((await add(session, passkey)).synced).toBe(true);
    const body = passkey.signIn(await challenge());
    const both = await Promise.all([post(body), post(body)]);
    expect(both.map(({ status }) => status).sort()).toEqual([200, 401]);
    const late = await post(body);
    expect(late.status).toBe(401);
    expect(reasonOf(late)).toBe('passkey-late');
    expect((await audit('auth.login_failed', username)).map(({ details }) => details)).toEqual([
      { reason: 'passkey-late', passkey: 'Laptop' },
      { reason: 'passkey-late', passkey: 'Laptop' },
    ]);

    const old = passkey.signIn(await challenge());
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 5 * 60_000 + 1000 });
    expect(reasonOf(await post(old))).toBe('passkey-late');
  });

  it('do not open it with a signature of another key, nor with one that is not a signature', async () => {
    const { session } = await somebody();
    const passkey = softPasskey();
    await add(session, passkey);
    const right = passkey.signIn(await challenge());
    const forged = {
      ...softPasskey().signIn(await challenge()),
      credentialId: passkey.credentialId,
    };
    expect(reasonOf(await post(forged))).toBe('passkey-wrong');
    expect(reasonOf(await post({ ...right, signature: 'AAAA' }))).toBe('passkey-wrong');
    for (const odd of ['', 'not base64url!', 'A'.repeat(5000)]) {
      expect((await post({ ...right, signature: odd })).status).toBe(400);
    }
    expect((await post({ ...right, clientData: 'e30' })).status).toBe(401);
    expect((await post({ ...right, authenticatorData: 'AAAA' })).status).toBe(401);
  });

  it('say that there are two of one that counts less than before', async () => {
    const { session, username } = await somebody();
    const passkey = softPasskey();
    await add(session, passkey);
    passkey.signCount = 7;
    expect((await enter(passkey)).status).toBe(200);
    for (const signCount of [8, 3, 0]) {
      const res = await enter(passkey, { signCount });
      expect(reasonOf(res), String(signCount)).toBe('passkey-copied');
    }
    expect((await audit('auth.login_failed', username))[0]?.details).toEqual({
      reason: 'passkey-copied',
      passkey: 'Laptop',
    });
  });

  it('that are of nobody are refused, and whoever goes on with them has to wait', async () => {
    people += 1;
    const answers = [];
    for (let i = 0; i < 25; i += 1) {
      const res = await enter(softPasskey());
      answers.push(res.status);
      if (res.status === 401) expect(reasonOf(res)).toBe('passkey-unknown');
    }
    expect(answers[0]).toBe(401);
    expect(answers.at(-1)).toBe(429);
    // Somebody else, from another address, goes on.
    const { session } = await somebody();
    const passkey = softPasskey();
    await add(session, passkey);
    expect((await enter(passkey)).status).toBe(200);
  });

  it('end with the password, with the second factor of the first time and with the account', async () => {
    const after = async (
      change: (who: Awaited<ReturnType<typeof somebody>>) => Promise<unknown>,
    ) => {
      const who = await somebody();
      const passkey = softPasskey();
      await add(who.session, passkey);
      expect((await enter(passkey)).status).toBe(200);
      await change(who);
      const res = await enter(passkey);
      expect(res.status).toBe(401);
      expect(reasonOf(res)).toBe('passkey-unknown');
      const { rows } = await db.pool.query('SELECT FROM passkeys WHERE account_id = $1', [who.id]);
      expect(rows).toEqual([]);
    };
    await after(({ session }) =>
      send('post', '/auth/password', session, {
        current: TEST_PASSWORD,
        password: 'another long password 1',
      }).expect(200),
    );
    await after(({ id }) => send('post', `/accounts/${id}/password`, admin).expect(200));
    await after(({ id }) =>
      send('patch', `/accounts/${id}`, admin, { disabled: true }).expect(200),
    );
    await after(async ({ session }) => {
      const { secret, draft } = secondFactorDraftSchema.parse(
        (
          await send('post', '/auth/second-factor/draft', session, {
            password: TEST_PASSWORD,
          }).expect(200)
        ).body,
      );
      await send('post', '/auth/second-factor', session, { draft, code: appCode(secret) }).expect(
        200,
      );
    });
  });

  it('are removed by their owner, and by nobody else', async () => {
    const { session, username } = await somebody();
    const other = await somebody('admin');
    const passkey = softPasskey();
    const { id } = await add(session, passkey);
    await send('delete', `/auth/passkeys/${id}`, other.session).expect(404);
    await request(app).delete(`/api/auth/passkeys/${id}`).set('Cookie', session.cookie).expect(403);
    expect((await enter(passkey)).status).toBe(200);
    await send('delete', `/auth/passkeys/${id}`, session).expect(204);
    await send('delete', `/auth/passkeys/${id}`, session).expect(404);
    expect(reasonOf(await enter(passkey))).toBe('passkey-unknown');
    expect((await audit('auth.passkey_remove', username))[0]).toMatchObject({
      target: id,
      details: { name: 'Laptop' },
    });
  });

  it('are ten at most, and the browser knows which ones there are', async () => {
    const { session, id, username } = await somebody();
    const made: string[] = [];
    for (let i = 0; i < MAX_PASSKEYS_PER_ACCOUNT; i += 1) {
      const passkey = softPasskey();
      await add(session, passkey, `Device ${i}`);
      made.push(passkey.credentialId);
    }
    const draft = await drafted(session);
    expect([...draft.exclude].sort()).toEqual([...made].sort());
    expect(draft.user).toEqual({
      id: Buffer.from(id).toString('base64url'),
      name: username,
      displayName: username,
    });
    const res = await send(
      'post',
      '/auth/passkeys',
      session,
      softPasskey().create(draft.challenge),
    ).expect(409);
    expect(reasonOf(res)).toBe('too-many-passkeys');
  });

  it('do not take the place of the second factor where the configuration asks for it', async () => {
    const strict = appWith({ REQUIRE_SECOND_FACTOR: 'everybody' });
    const { session } = await somebody();
    const passkey = softPasskey();
    await add(session, passkey);
    const res = await request(strict.app)
      .post('/api/auth/login/passkey')
      .set('X-Forwarded-For', '192.0.2.77')
      .send(passkey.signIn(await challenge(strict.app)))
      .expect(200);
    // With the password alone somebody could enter, so it has to be turned on.
    expect(sessionInfoSchema.parse(res.body).pending).toBe('second-factor');
    await request(strict.app).get('/api/alerts').set(sessionOf(res).headers).expect(403);
  });

  it('are offered by the sign-in page only when somebody has one', async () => {
    const setup = () => request(app).get('/api/auth/setup').expect(200);
    await db.pool.query('DELETE FROM passkeys');
    expect((await setup()).body).toEqual({ needed: false, passkeys: false, provider: null });
    const { session } = await somebody();
    await add(session);
    expect((await setup()).body).toEqual({ needed: false, passkeys: true, provider: null });
  });
});
