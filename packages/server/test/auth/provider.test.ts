/** Signing in with the provider of the organization (S40, ARCHITECTURE §12.4), as a browser does. */
import {
  auditPageSchema,
  ownProviderSchema,
  ownSessionListSchema,
  problemSchema,
  providerLinkSchema,
  recoveryCodesSchema,
  secondFactorDraftSchema,
  sessionInfoSchema,
  type Role,
} from '@centinela/shared';
import type { DestinationStream } from 'pino';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { linkIdentity } from '../../src/auth/identities.js';
import type { ProviderSettings } from '../../src/auth/provider-settings.js';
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
import { signingKey, startProvider, type FakeProvider, type Person } from '../helpers/provider.js';

const COOKIE = 'centinela-local-provider';
const RETURN = '/api/auth/login/provider/return';

describe('the provider of the organization', () => {
  let db: TestDatabase;
  let provider: FakeProvider;
  let testApp: ReturnType<typeof createTestApp>;
  let app: typeof testApp.app;
  let admin: SignedIn;
  let people = 0;

  const appWith = (
    env: Record<string, string> = {},
    settings: Partial<ProviderSettings> = {},
    logStream?: DestinationStream,
  ) =>
    createTestApp({
      pool: db.pool,
      signedIn: false,
      ...(logStream === undefined ? {} : { logStream }),
      provider: settings,
      env: {
        TRUST_PROXY: 'loopback',
        RATE_LIMIT_AUTH_PER_MINUTE: '1000',
        DASHBOARD_URL: 'http://localhost:5173',
        SIGN_IN_ISSUER: provider.issuer,
        SIGN_IN_CLIENT_ID: provider.clientId,
        SIGN_IN_CLIENT_SECRET: provider.clientSecret,
        SIGN_IN_NAME: 'Acme',
        ...env,
      },
    });

  beforeAll(async () => {
    db = await createTestDatabase();
    provider = await startProvider();
    testApp = appWith();
    app = testApp.app;
    admin = await createSignedInSession(testApp.deps.config, db.pool);
  });
  afterEach(() => {
    vi.useRealTimers();
    provider.odd = {};
  });
  afterAll(async () => {
    await provider.close();
    await db.cleanup();
  });

  async function somebody(role: Role = 'analyst') {
    people += 1;
    const username = `person-${people}`;
    const id = await createTestAccount(db.pool, { username, role });
    const session = await createSignedInSession(testApp.deps.config, db.pool, username);
    const person: Person = { sub: `sub-${people}`, email: `person${people}@acme.example` };
    return { id, username, session, person };
  }
  type Who = Awaited<ReturnType<typeof somebody>>;

  type Method = 'get' | 'post' | 'delete' | 'patch';
  const send = (method: Method, path: string, by: SignedIn, body?: object, on = app) =>
    request(on)[method](`/api${path}`).set(by.headers).send(body);
  const reasonOf = (res: request.Response) => problemSchema.parse(res.body).errors?.[0]?.path;
  /** From an address of its own, so that nobody waits for the failures of another test. */
  const ip = () => `198.51.100.${people}`;
  const memoryOf = (res: request.Response) => `${COOKIE}=${setCookies(res).get(COOKIE)?.value}`;
  const where = (res: request.Response) => {
    expect(res.status, JSON.stringify(res.body)).toBe(303);
    return String(res.headers['location']);
  };

  async function begin(next?: string, on = app) {
    const query = next === undefined ? '' : `?next=${encodeURIComponent(next)}`;
    const res = await request(on).get(`/api/auth/login/provider${query}`);
    return { url: where(res), cookie: memoryOf(res) };
  }
  const comeBack = (query: Record<string, string>, cookie: string, on = app) =>
    request(on).get(RETURN).query(query).set('Cookie', cookie).set('X-Forwarded-For', ip());
  /** All of it, for `person` of the provider. */
  async function enter(person: Person, next?: string, on = app) {
    const { url, cookie } = await begin(next, on);
    return comeBack(provider.signIn(url, person), cookie, on);
  }
  const asked = (by: SignedIn, body: object = {}, on = app) =>
    send('post', '/auth/provider/link', by, { password: TEST_PASSWORD, ...body }, on);
  /** Connects an account with `person`, and says where the browser is left. */
  async function connect({ session, person }: Pick<Who, 'session' | 'person'>, code?: string) {
    const res = await asked(session, { code }).expect(200);
    const { url } = providerLinkSchema.parse(res.body);
    return where(await comeBack(provider.signIn(url, person), memoryOf(res)));
  }
  const linked = async (by: SignedIn) =>
    ownProviderSchema.parse((await send('get', '/auth/provider', by).expect(200)).body).provider
      ?.linked;
  function sessionOf(res: request.Response): SignedIn {
    const cookies = setCookies(res);
    const { names } = admin;
    return signedInHeaders(
      cookies.get(names.session)?.value ?? '',
      cookies.get(names.csrf)?.value ?? '',
      names,
    );
  }
  async function audit(action: string, username: string | null) {
    const res = await send('get', `/audit?action=${action}&limit=200`, admin).expect(200);
    return auditPageSchema.parse(res.body).items.filter(({ actor }) => actor === username);
  }
  async function turnOnSecondFactor(by: SignedIn) {
    const drafted = await send('post', '/auth/second-factor/draft', by, {
      password: TEST_PASSWORD,
    }).expect(200);
    const { secret, draft } = secondFactorDraftSchema.parse(drafted.body);
    const body = { draft, code: appCode(secret) };
    const res = await send('post', '/auth/second-factor', by, body).expect(200);
    return recoveryCodesSchema.parse(res.body).codes;
  }

  it('sends the browser with what the protocol asks for, and remembers it in that browser', async () => {
    const { url, cookie } = await begin();
    const query = Object.fromEntries(new URL(url).searchParams);
    expect(url).toContain(`${provider.issuer}/authorize?p=1&`);
    expect(query).toMatchObject({
      response_type: 'code',
      client_id: provider.clientId,
      redirect_uri: `http://localhost:5173${RETURN}`,
      scope: 'openid email profile',
      code_challenge_method: 'S256',
    });
    for (const name of ['state', 'nonce', 'code_challenge'] as const) {
      expect(query[name]).toMatch(/^[\w-]{43}$/);
    }
    // Sealed: whoever reads the cookie does not know what is in it.
    const text = Buffer.from(cookie.split('=')[1] ?? '', 'base64url').toString('latin1');
    expect(text).not.toContain(query['state']);
    expect(text).not.toContain('sign-in');
    const res = await request(app)
      .get('/api/auth/login/provider')
      .set('X-Forwarded-Proto', 'https');
    const [line = ''] = [res.headers['set-cookie']].flat() as string[];
    expect(line).toMatch(/^__Host-centinela-provider=/);
    expect(line).toMatch(/; HttpOnly; Secure; SameSite=Lax$/);
    expect(line).toContain('Max-Age=600');
    expect(line).toContain('Path=/');
  });

  it('asks with which account only a provider that knows how to', async () => {
    const promptOf = async (on = app) =>
      new URL((await begin(undefined, on)).url).searchParams.get('prompt');
    // Okta and GitLab answer with an error to one that they do not know.
    expect(await promptOf()).toBeNull();
    expect(await promptOf(appWith({}, { asksWhichAccount: true }).app)).toBe('select_account');
    provider.odd.configuration = { prompt_values_supported: ['login', 'select_account'] };
    expect(await promptOf(appWith().app)).toBe('select_account');
  });

  it('writes nothing in its log that opens an account', async () => {
    const lines: string[] = [];
    const logStream = { write: (line: string) => void lines.push(line) };
    const { app: logging } = appWith({ LOG_LEVEL: 'info' }, {}, logStream);
    const who = await somebody();
    expect(await connect(who)).toBe('/account');
    const { url, cookie } = await begin('/rules', logging);
    const { code, state } = provider.signIn(url, who.person);
    const res = await comeBack({ code, state }, cookie, logging);
    expect(where(res)).toBe('/rules');
    const log = lines.join('');
    expect(log).toContain(`"url":"${RETURN}"`);
    expect(log).toContain('"url":"/api/auth/login/provider?next=%2Frules"');
    const { nonce = '' } = Object.fromEntries(new URL(url).searchParams);
    const session = setCookies(res).get(admin.names.session)?.value ?? '';
    for (const secret of [code, state, nonce, cookie.split('=')[1] ?? '', session]) {
      expect(secret).not.toBe('');
      expect(log).not.toContain(secret);
    }
  });

  it('opens the account that is connected, and nobody else’s', async () => {
    const who = await somebody();
    expect(await linked(who.session)).toBeNull();
    expect(where(await enter(who.person))).toBe('/login?problem=unlinked');
    expect(await connect(who)).toBe('/account');
    expect(await linked(who.session)).toMatchObject({
      shownAs: who.person.email,
      lastUsedAt: null,
    });

    const res = await enter(who.person, '/alerts?status=new');
    expect(where(res)).toBe('/alerts?status=new');
    const entered = sessionOf(res);
    await send('get', '/alerts', entered).expect(200);
    const me = await send('get', '/auth/me', entered).expect(200);
    expect(sessionInfoSchema.parse(me.body).username).toBe(who.username);
    expect((await linked(entered))?.lastUsedAt).not.toBeNull();
    const list = await send('get', '/auth/sessions', entered).expect(200);
    expect(ownSessionListSchema.parse(list.body).items[0]?.signedInWith).toBe('provider');

    const details = { provider: 'Acme', as: who.person.email };
    expect((await audit('auth.provider_link', who.username))[0]?.details).toEqual(details);
    expect((await audit('auth.login', who.username))[0]?.details).toEqual(details);
    expect((await audit('auth.login_failed', null))[0]?.details).toEqual({
      reason: 'provider-unlinked',
      ...details,
    });
  });

  it('knows a person by what never changes, and not by an address', async () => {
    const who = await somebody();
    await connect(who);
    // Somebody new in the company, with the address of whoever had it before.
    const other = { sub: 'somebody-else', email: who.person.email ?? '' };
    expect(where(await enter(other))).toBe('/login?problem=unlinked');
    const moved = { ...who.person, email: 'another.name@acme.example' };
    const res = await enter(moved);
    expect(where(res)).toBe('/');
    expect((await linked(sessionOf(res)))?.shownAs).toBe('another.name@acme.example');
  });

  it('asks for the code of the second factor, unless the provider asks for its own', async () => {
    const who = await somebody();
    const [first = '', second = ''] = await turnOnSecondFactor(who.session);
    expect(reasonOf(await asked(who.session).expect(403))).toBe('code-needed');
    expect(await connect(who, first)).toBe('/account');

    const res = await enter(who.person, '/cases');
    expect(where(res)).toBe('/login?step=code&next=%2Fcases');
    expect(setCookies(res).has(admin.names.session)).toBe(false);
    const memory = memoryOf(res);
    const code = (typed: string, cookie = memory) =>
      request(app)
        .post('/api/auth/login/provider/code')
        .set('Cookie', cookie)
        .set('X-Forwarded-For', ip())
        .send({ code: typed });
    expect(reasonOf(await code('000000').expect(401))).toBe('code-wrong');
    const entered = await code(second).expect(200);
    expect(sessionInfoSchema.parse(entered.body).username).toBe(who.username);
    await send('get', '/alerts', sessionOf(entered)).expect(200);

    // What was remembered of the beginning is not good for the end.
    const { cookie } = await begin();
    expect(reasonOf(await code(second, cookie).expect(401))).toBe('provider-late');
    expect(reasonOf(await code(second, 'nothing=1').expect(401))).toBe('provider-late');

    const trusting = appWith({ SIGN_IN_SECOND_FACTOR: 'provider' });
    expect(where(await enter(who.person, '/cases', trusting.app))).toBe('/cases');
  });

  it('forgets whoever has to write a code when the password changes, or time passes', async () => {
    const who = await somebody();
    const [first = '', second = ''] = await turnOnSecondFactor(who.session);
    await connect(who, first);
    const waiting = async () => memoryOf(await enter(who.person));
    const code = (cookie: string) =>
      request(app)
        .post('/api/auth/login/provider/code')
        .set('Cookie', cookie)
        .set('X-Forwarded-For', ip())
        .send({ code: second });

    const old = await waiting();
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 10 * 60_000 + 1000 });
    expect(reasonOf(await code(old).expect(401))).toBe('provider-late');
    vi.useRealTimers();

    const before = await waiting();
    await send('post', `/accounts/${who.id}/password`, admin).expect(200);
    expect(reasonOf(await code(before).expect(401))).toBe('provider-late');
  });

  it('takes nobody back who did not begin in that browser, a moment ago', async () => {
    const who = await somebody();
    await connect(who);
    const { url, cookie } = await begin();
    const back = provider.signIn(url, who.person);
    const other = await begin();
    // The code of somebody else in the browser of a victim, who would work in that account.
    expect(where(await comeBack(back, other.cookie))).toBe('/login?problem=late');
    expect(where(await comeBack(back, 'nothing=1'))).toBe('/login?problem=late');
    expect(where(await comeBack({ code: back.code }, cookie))).toBe('/login?problem=late');
    expect(where(await comeBack(back, cookie))).toBe('/');
    // A code is good once, and the provider says so.
    expect(where(await comeBack(back, cookie))).toBe('/login?problem=failed');

    const slow = await begin();
    const late = provider.signIn(slow.url, who.person);
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 10 * 60_000 + 1000 });
    expect(where(await comeBack(late, slow.cookie))).toBe('/login?problem=late');
  });

  it('goes only to pages of the dashboard', async () => {
    const who = await somebody();
    await connect(who);
    for (const next of [
      '//evil.example',
      '/\\evil.example',
      'https://evil.example',
      'alerts',
      '/\n',
    ]) {
      expect(where(await enter(who.person, next)), next).toBe('/');
    }
  });

  it('says when somebody said no there, and when the provider does not help', async () => {
    await somebody();
    const refused = async (error: string) => {
      const { url, cookie } = await begin('/rules');
      const { state } = provider.signIn(url, { sub: 'x' });
      return where(await comeBack({ error, state }, cookie));
    };
    expect(await refused('access_denied')).toBe('/login?problem=cancelled&next=%2Frules');
    expect(await refused('server_error')).toBe('/login?problem=failed&next=%2Frules');

    const person = { sub: 'x' };
    provider.odd = { token: { status: 500, body: 'no' } };
    expect(where(await enter(person))).toBe('/login?problem=failed');
    provider.odd = { token: { status: 200, body: 'not json' } };
    expect(where(await enter(person))).toBe('/login?problem=failed');
    provider.odd = { token: { status: 200, body: 'x'.repeat(300 * 1024) } };
    expect(where(await enter(person))).toBe('/login?problem=failed');
    provider.odd = { claims: { aud: 'another' } };
    expect(where(await enter(person))).toBe('/login?problem=failed');
    provider.odd = { signWith: signingKey('RS256', 'key-1') };
    expect(where(await enter(person))).toBe('/login?problem=failed');

    for (const configuration of [
      { issuer: 'http://localhost:1/another' },
      { token_endpoint: 'http://id.example/token' },
      { jwks_uri: 5 },
    ]) {
      provider.odd = { configuration };
      const fresh = appWith();
      const res = await request(fresh.app).get('/api/auth/login/provider');
      expect(where(res), JSON.stringify(configuration)).toBe('/login?problem=failed');
      const by = await createSignedInSession(fresh.deps.config, db.pool, `person-${people}`);
      await asked(by, {}, fresh.app).expect(502);
    }
  });

  it('asks for the keys of the provider again when it has others, and not each time', async () => {
    const who = await somebody();
    await connect(who);
    // One of its own, that will know other keys than the rest.
    const other = appWith().app;
    const enters = async () => where(await enter(who.person, undefined, other));
    expect(await enters()).toBe('/');
    const before = provider.keys;
    const askedFor = () => provider.asked.get('/keys') ?? 0;
    try {
      provider.keys = [signingKey('ES256', 'key-2')];
      const count = askedFor();
      // It has just asked for them.
      expect(await enters()).toBe('/login?problem=failed');
      expect(askedFor()).toBe(count);
      vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 61_000 });
      expect(await enters()).toBe('/');
      expect(await enters()).toBe('/');
      expect(askedFor()).toBe(count + 1);
    } finally {
      provider.keys = before;
    }
  });

  it('is sent the secret in the way that it says', async () => {
    const who = await somebody();
    await connect(who);
    provider.odd = { configuration: { token_endpoint_auth_methods_supported: undefined } };
    const basic = appWith();
    expect(where(await enter(who.person, undefined, basic.app))).toBe('/');
  });

  it('lets in only the accounts of a Workspace, when it says which one', async () => {
    const who = await somebody();
    await connect(who);
    const strict = appWith({}, { domain: 'acme.example' });
    const { url } = await begin(undefined, strict.app);
    expect(new URL(url).searchParams.get('hd')).toBe('acme.example');
    expect(where(await enter(who.person, undefined, strict.app))).toBe('/login?problem=failed');
    const other = { ...who.person, hd: 'other.example' };
    expect(where(await enter(other, undefined, strict.app))).toBe('/login?problem=failed');
    const own = { ...who.person, hd: 'acme.example' };
    expect(where(await enter(own, undefined, strict.app))).toBe('/');
  });

  it('connects one account with one person, and only while it is open', async () => {
    const who = await somebody();
    const other = await somebody();
    expect(reasonOf(await asked(who.session, { password: 'not this one' }).expect(403))).toBe(
      'password-wrong',
    );
    await connect(who);
    // Somebody of the provider who opens an account already does not open another one.
    expect(await connect({ session: other.session, person: who.person })).toBe(
      '/account?problem=taken',
    );
    expect(await linked(other.session)).toBeNull();
    // Another person in the place of the first.
    const new_ = { sub: 'the-new-one', email: 'new@acme.example' };
    expect(await connect({ session: who.session, person: new_ })).toBe('/account');
    expect(where(await enter(who.person))).toBe('/login?problem=unlinked');
    expect(where(await enter(new_))).toBe('/');

    const begun = await asked(other.session).expect(200);
    const { url } = providerLinkSchema.parse(begun.body);
    await send('post', '/auth/logout', other.session).expect(204);
    expect(where(await comeBack(provider.signIn(url, other.person), memoryOf(begun)))).toBe(
      '/account?problem=late',
    );
  });

  it('connects one account when two bring the same person at once', async () => {
    const accounts = [await somebody(), await somebody()].map(({ username }) => username);
    const { rows } = await db.pool.query<{ id: string; passwordVersion: number }>(
      'SELECT id, password_version AS "passwordVersion" FROM accounts WHERE username = ANY($1)',
      [accounts],
    );
    const [first, second] = rows;
    if (first === undefined || second === undefined) throw new Error('two accounts are needed');
    const person = { issuer: 'https://idp.example', subject: 'the-same', shownAs: 'one@a.example' };
    const before = await db.pool.connect();
    const after = await db.pool.connect();
    try {
      await before.query('BEGIN');
      await after.query('BEGIN');
      expect(await linkIdentity(before, first, person)).toBe(true);
      const { rows: own } = await after.query<{ pid: number }>('SELECT pg_backend_pid() AS pid');
      const waits = linkIdentity(after, second, person);
      await vi.waitFor(async () => {
        const { rows: held } = await db.pool.query('SELECT pg_blocking_pids($1) AS by', [
          own[0]?.pid,
        ]);
        expect(held).not.toEqual([{ by: [] }]);
      }, 20_000);
      await before.query('COMMIT');
      expect(await waits).toBe(false);
      await after.query('COMMIT');
    } finally {
      before.release();
      after.release();
    }
  });

  it('ends with what ends the passkeys, and with a click', async () => {
    const closed = async (who: Who) => {
      expect(where(await enter(who.person))).toBe('/login?problem=unlinked');
    };
    const who = await somebody();
    await connect(who);
    await send('delete', '/auth/provider', who.session).expect(204);
    await send('delete', '/auth/provider', who.session).expect(404);
    await closed(who);
    expect((await audit('auth.provider_unlink', who.username))[0]?.details).toEqual({
      provider: 'Acme',
      as: who.person.email,
    });

    const [password, disabled, factor] = [await somebody(), await somebody(), await somebody()];
    for (const one of [password, disabled, factor]) await connect(one);
    await send('post', '/auth/password', password.session, {
      current: TEST_PASSWORD,
      password: 'another long password 1',
    }).expect(200);
    await closed(password);
    await send('patch', `/accounts/${disabled.id}`, admin, { disabled: true }).expect(200);
    await closed(disabled);
    await turnOnSecondFactor(factor.session);
    await closed(factor);
  });

  it('is offered only where there is one', async () => {
    const setup = (on: typeof app) => request(on).get('/api/auth/setup').expect(200);
    expect((await setup(app)).body).toMatchObject({ provider: 'Acme' });
    const without = createTestApp({ pool: db.pool, signedIn: false, env: {} });
    expect((await setup(without.app)).body).toMatchObject({ provider: null });
    const none = await send('get', '/auth/provider', admin, undefined, without.app).expect(200);
    expect(none.body).toEqual({ provider: null });
    for (const path of ['/provider', '/provider/return?state=x&code=y']) {
      await request(without.app).get(`/api/auth/login${path}`).expect(404);
    }
    await send('post', '/auth/provider/link', admin, {}, without.app).expect(404);
  });
});
