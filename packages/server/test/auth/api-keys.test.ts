/** The keys of programs (S41, ARCHITECTURE §12.2), through the API as a program uses them. */
import type { AddressInfo } from 'node:net';
import {
  MAX_KEYS_PER_ACCOUNT,
  apiKeyCreatedSchema,
  apiKeyListSchema,
  apiKeySchema,
  auditPageSchema,
  caseDetailSchema,
  problemSchema,
  recoveryCodesSchema,
  secondFactorDraftSchema,
  type ApiKeyCreated,
  type Role,
} from '@centinela/shared';
import { AREAS, takesKey } from '@centinela/shared/endpoints';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { MAX_STREAMS_PER_KEY, STREAM_LOOK_MS } from '../../src/auth/streams.js';
import { DEV_INGEST_TOKEN } from '../../src/config.js';
import { createTestApp } from '../helpers/app.js';
import {
  TEST_PASSWORD,
  createSignedInSession,
  createTestAccount,
  type SignedIn,
} from '../helpers/auth.js';
import { appCode } from '../helpers/authenticator.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const SAMPLE_ID = '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f';

type Method = 'get' | 'post' | 'patch' | 'put' | 'delete';

describe('the keys of programs', () => {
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
  afterAll(() => db.cleanup());

  /** Somebody new, signed in, so that nothing of one test reaches another. */
  async function somebody(role: Role = 'analyst') {
    people += 1;
    const username = `person-${people}`;
    const id = await createTestAccount(db.pool, { username, role });
    const session = await createSignedInSession(testApp.deps.config, db.pool, username);
    return { id, username, session };
  }

  const send = (method: Method, path: string, by: SignedIn, body?: object) =>
    request(app)[method](`/api${path}`).set(by.headers).send(body);
  const asked = (by: SignedIn, body: object = {}) =>
    send('post', '/auth/keys', by, {
      password: TEST_PASSWORD,
      name: 'Nightly report',
      role: 'analyst',
      days: 90,
      ...body,
    });
  const make = async (by: SignedIn, body: object = {}): Promise<ApiKeyCreated> =>
    apiKeyCreatedSchema.parse((await asked(by, body).expect(201)).body);
  /** What a program sends: the key, and nothing of a browser. */
  const withKey = (secret: string, method: Method = 'get', path = '/alerts', on = app) =>
    request(on)[method](`/api${path}`).set('Authorization', `Bearer ${secret}`);
  const reasonOf = (res: request.Response) => problemSchema.parse(res.body).errors?.[0]?.path;

  async function audit(action: string) {
    const res = await send('get', `/audit?action=${action}&limit=200`, admin).expect(200);
    return auditPageSchema.parse(res.body).items;
  }

  it('are made with the password again, and shown once', async () => {
    const { session, username, id: accountId } = await somebody();
    expect(reasonOf(await asked(session, { password: 'not this one' }).expect(403))).toBe(
      'password-wrong',
    );
    const { key, secret } = await make(session);
    expect(secret).toMatch(/^amb_[A-Za-z0-9_-]{43}$/);
    expect(key).toMatchObject({
      name: 'Nightly report',
      prefix: secret.slice(0, 12),
      username,
      role: 'analyst',
      lastUsedAt: null,
      ended: null,
    });
    const days = (Date.parse(key.expiresAt) - Date.parse(key.createdAt)) / 86_400_000;
    expect(days).toBe(90);

    const list = await send('get', '/auth/keys', session).expect(200);
    expect(apiKeyListSchema.parse(list.body).items).toEqual([key]);
    expect(JSON.stringify(list.body)).not.toContain(secret);
    const { rows } = await db.pool.query<{ row: string }>(
      'SELECT api_keys::text AS row FROM api_keys WHERE account_id = $1',
      [accountId],
    );
    expect(rows[0]?.row).toContain(secret.slice(0, 12));
    expect(rows[0]?.row).not.toContain(secret.slice(12));

    const made = (await audit('key.create')).find((entry) => entry.target === key.id);
    expect(made).toMatchObject({
      actor: username,
      details: {
        name: 'Nightly report',
        prefix: key.prefix,
        role: 'analyst',
        expiresAt: key.expiresAt,
      },
    });
    expect(JSON.stringify(made)).not.toContain(secret);
  });

  it('take the name and the days that a person would give, and nothing else', async () => {
    const { session } = await somebody();
    for (const body of [
      { name: '' },
      { name: 'a\nb' },
      { name: 'x'.repeat(61) },
      { days: 0 },
      { days: 3650 },
      { role: 'admin' },
      { extra: true },
    ]) {
      await asked(session, body).expect(400);
    }
    expect((await make(session, { name: '  Informe de la noche ' })).key.name).toBe(
      'Informe de la noche',
    );
  });

  it('ask for what the account can read, and change, with no cookies', async () => {
    const { session, username } = await somebody();
    const { key, secret } = await make(session);
    const res = await withKey(secret).expect(200);
    expect(res.headers['set-cookie']).toBeUndefined();
    const search = { name: 'Failed sign-ins', q: 'failed' };
    await withKey(secret, 'post', '/searches').send(search).expect(201);

    const list = await send('get', '/auth/keys', session).expect(200);
    const [now] = apiKeyListSchema.parse(list.body).items;
    expect(Date.parse(now?.lastUsedAt ?? '')).toBeGreaterThanOrEqual(Date.parse(key.createdAt));
    // Whoever reads the log knows that it was the program, and of whom.
    const [saved] = await audit('search.save');
    expect(saved).toMatchObject({ actor: username, details: { key: 'Nightly report' } });
    // The same by a person says nothing of a key.
    await send('post', '/searches', session, { ...search, name: 'By hand' }).expect(201);
    expect((await audit('search.save'))[0]?.details).not.toHaveProperty('key');
  });

  it('do no more than their role, nor than their account', async () => {
    const reader = await somebody('viewer');
    expect(reasonOf(await asked(reader.session).expect(403))).toBe('role');
    const ofReader = await make(reader.session, { role: 'viewer' });
    await withKey(ofReader.secret).expect(200);
    const search = { name: 'One', q: 'one' };
    const refused = await withKey(ofReader.secret, 'post', '/searches').send(search).expect(403);
    expect(reasonOf(refused)).toBe('role');

    // The one of an administrator is not one.
    const chief = await somebody('admin');
    const ofChief = await make(chief.session);
    await withKey(ofChief.secret, 'post', '/searches').send(search).expect(201);
    expect(reasonOf(await withKey(ofChief.secret, 'get', '/accounts').expect(403))).toBe('role');

    const { id, session } = await somebody();
    const { secret } = await make(session);
    await send('patch', `/accounts/${id}`, admin, { role: 'viewer' }).expect(200);
    await withKey(secret).expect(200);
    const later = await withKey(secret, 'post', '/searches').send({ ...search, name: 'Two' });
    expect([later.status, reasonOf(later)]).toEqual([403, 'role']);
  });

  it('work on a case, which says that it was a program', async () => {
    const { session, username } = await somebody();
    const { secret } = await make(session, { name: 'Ticketing' });
    const opened = await withKey(secret, 'post', '/cases').send({ title: 'One' }).expect(201);
    const { id } = caseDetailSchema.parse(opened.body).case;
    const comment = { text: 'Ticket 1042' };
    await withKey(secret, 'post', `/cases/${id}/comments`).send(comment).expect(200);
    const res = await send('post', `/cases/${id}/comments`, session, { text: 'By hand' });
    const said = caseDetailSchema
      .parse(res.body)
      .entries.map(({ by, key, action }) => [by, key, action?.kind]);
    expect(said).toEqual([
      [username, 'Ticketing', 'opened'],
      [username, 'Ticketing', 'comment'],
      [username, undefined, 'comment'],
    ]);
    // Nothing runs by itself (S36): what decides on an action is a person.
    for (const decide of ['approve', 'reject']) {
      const refused = await withKey(secret, 'post', `/cases/${id}/runs/${SAMPLE_ID}/${decide}`);
      expect([decide, refused.status, reasonOf(refused)]).toEqual([decide, 403, 'key']);
    }
  });

  it('are for what the reference says, and for nothing else', async () => {
    const { session } = await somebody('admin');
    const { secret } = await make(session);
    const wrong: string[] = [];
    let taken = 0;
    for (const [route, endpoint] of AREAS.flatMap((area) => Object.entries(area.endpoints))) {
      const [method = '', path = ''] = route.split(' ');
      if (endpoint.who === 'anybody' || endpoint.who === 'token' || path === '/stream') continue;
      const res = await withKey(
        secret,
        method.toLowerCase() as Method,
        path.replaceAll(/:[a-z]+/gi, SAMPLE_ID),
      );
      const reason =
        res.status === 403 && reasonOf(res) !== undefined ? String(reasonOf(res)) : 'taken';
      const expected = takesKey(endpoint) ? 'taken' : endpoint.who === 'admin' ? 'role' : 'key';
      if (reason !== expected || res.status === 401) wrong.push(`${route}: ${reason}`);
      if (expected === 'taken') taken += 1;
    }
    expect(wrong).toEqual([]);
    expect(taken).toBeGreaterThan(70);
  });

  it('say why they do not work any more', async () => {
    const { session, id } = await somebody();
    const refused = async (secret: string) => {
      const res = await withKey(secret).expect(401);
      expect(res.headers['www-authenticate']).toBe('Bearer realm="ambar-api"');
      return reasonOf(res);
    };
    const ended = await make(session);
    const revoke = `/auth/keys/${ended.key.id}/revoke`;
    const answer = await send('post', revoke, session).expect(200);
    expect(apiKeySchema.parse(answer.body).ended).toBe('revoked');
    expect(await refused(ended.secret)).toBe('revoked');
    // Twice is the same, and is written down once.
    await send('post', revoke, session).expect(200);
    const entries = (await audit('key.revoke')).filter((entry) => entry.target === ended.key.id);
    expect(entries).toHaveLength(1);

    const old = await make(session);
    await db.pool.query(
      `UPDATE api_keys SET created_at = now() - interval '2 days',
                           expires_at = now() - interval '1 day' WHERE id = $1`,
      [old.key.id],
    );
    expect(await refused(old.secret)).toBe('expired');

    const before = await make(session);
    await send('post', `/accounts/${id}/password`, admin).expect(200);
    expect(await refused(before.secret)).toBe('password');

    expect(await refused(`amb_${'x'.repeat(43)}`)).toBeUndefined();
    expect(await refused('amb_short')).toBeUndefined();
  });

  it('end with an account that is disabled, and stay ended', async () => {
    const { session, id } = await somebody();
    const { secret } = await make(session);
    await send('patch', `/accounts/${id}`, admin, { disabled: true }).expect(200);
    await withKey(secret).expect(401);
    await send('patch', `/accounts/${id}`, admin, { disabled: false }).expect(200);
    expect(reasonOf(await withKey(secret).expect(401))).toBe('revoked');
  });

  it('of one person are not of another, but for an administrator', async () => {
    const one = await somebody();
    const other = await somebody();
    const { key, secret } = await make(one.session);
    const own = `/auth/keys/${key.id}/revoke`;
    await send('post', own, other.session).expect(404);
    expect(
      apiKeyListSchema.parse((await send('get', '/auth/keys', other.session)).body).items,
    ).toEqual([]);
    await send('get', '/keys', other.session).expect(403);
    await send('post', `/keys/${key.id}/revoke`, other.session).expect(403);
    await withKey(secret).expect(200);

    const all = apiKeyListSchema.parse((await send('get', '/keys', admin).expect(200)).body).items;
    expect(all.find((item) => item.id === key.id)?.username).toBe(one.username);
    await send('post', `/keys/${key.id}/revoke`, admin).expect(200);
    await withKey(secret).expect(401);
    const [entry] = await audit('key.revoke');
    expect(entry).toMatchObject({ target: key.id, details: { username: one.username } });
    await send('post', `/keys/${SAMPLE_ID}/revoke`, admin).expect(404);
  });

  it('need the code too when the account has the second factor', async () => {
    const { session } = await somebody();
    const before = await make(session, { name: 'From before' });
    const draft = secondFactorDraftSchema.parse(
      (await send('post', '/auth/second-factor/draft', session, { password: TEST_PASSWORD })).body,
    );
    const on = { draft: draft.draft, code: appCode(draft.secret) };
    const { codes } = recoveryCodesSchema.parse(
      (await send('post', '/auth/second-factor', session, on).expect(200)).body,
    );
    // Whoever only knew the password could have made it.
    expect(reasonOf(await withKey(before.secret).expect(401))).toBe('revoked');

    expect(reasonOf(await asked(session).expect(403))).toBe('code-needed');
    expect(reasonOf(await asked(session, { code: '000000' }).expect(403))).toBe('code-wrong');
    const { secret } = await make(session, { code: codes[0] });
    await withKey(secret).expect(200);

    // Another phone does not end those that were made with a code.
    const other = { password: TEST_PASSWORD, code: codes[1] };
    const next = secondFactorDraftSchema.parse(
      (await send('post', '/auth/second-factor/draft', session, other)).body,
    );
    const again = { draft: next.draft, code: appCode(next.secret) };
    await send('post', '/auth/second-factor', session, again).expect(200);
    await withKey(secret).expect(200);
  });

  it('do nothing while the account has something to do first', async () => {
    const { session } = await somebody();
    const { secret } = await make(session);
    const strict = appWith({ REQUIRE_SECOND_FACTOR: 'everybody' }).app;
    const res = await withKey(secret, 'get', '/alerts', strict).expect(403);
    expect(reasonOf(res)).toBe('second-factor');
  });

  it(`are ${MAX_KEYS_PER_ACCOUNT} at most for an account, among those that work`, async () => {
    const { session } = await somebody();
    for (let i = 2; i < MAX_KEYS_PER_ACCOUNT; i += 1) await make(session, { name: `Key ${i}` });
    const { key } = await make(session);
    // At once: only one of them is the last.
    const answers = await Promise.all([asked(session), asked(session)]);
    expect(answers.map((res) => res.status).sort()).toEqual([201, 409]);
    expect(answers.filter((res) => res.status === 409).map(reasonOf)).toEqual(['too-many-keys']);
    await send('post', `/auth/keys/${key.id}/revoke`, session).expect(200);
    await make(session, { name: 'In its place' });
  });

  it('say who asks, whatever else comes with them', async () => {
    const { session } = await somebody();
    const { secret } = await make(session);
    // The cookie of a browser does not save a key that is wrong.
    await withKey(`amb_${'x'.repeat(43)}`)
      .set('Cookie', session.cookie)
      .expect(401);
    await withKey(secret).set('Cookie', 'centinela-local-session=whatever').expect(200);
    // What a proxy asks for before Ámbar is not a key.
    await request(app)
      .get('/api/alerts')
      .set('Cookie', session.cookie)
      .set('Authorization', 'Basic dXNlcjpwYXNz')
      .expect(200);
    // Each credential is for one thing.
    const ingest = request(app).post('/api/ingest?source=linux_auth').type('text/plain').send('x');
    await ingest.set('Authorization', `Bearer ${secret}`).expect(401);
    await withKey(DEV_INGEST_TOKEN).expect(401);
  });

  it('cannot be guessed: whoever fails waits, also with one that works', async () => {
    const limited = appWith({ RATE_LIMIT_AUTH_PER_MINUTE: '5' }).app;
    const { session } = await somebody();
    const { secret } = await make(session);
    const from = (address: string, sent: string) =>
      withKey(sent, 'get', '/alerts', limited).set('X-Forwarded-For', address);
    // At once, so that none is looked at before the others were counted.
    const guesses = await Promise.all(
      Array.from({ length: 12 }, () => from('203.0.113.7', `amb_${'y'.repeat(43)}`)),
    );
    expect(guesses.filter((res) => res.status === 401)).toHaveLength(5);
    expect(guesses.filter((res) => res.status === 429)).toHaveLength(7);
    const waiting = await from('203.0.113.7', secret).expect(429);
    expect(Number(waiting.headers['retry-after'])).toBeGreaterThan(0);
    await from('203.0.113.8', secret).expect(200);
  });

  it('have each their own budget of requests', async () => {
    const limited = appWith({ RATE_LIMIT_KEY_PER_MINUTE: '3' }).app;
    const { session } = await somebody();
    const one = await make(session);
    const other = await make(session);
    const ask = (secret: string) => withKey(secret, 'get', '/alerts?limit=1', limited);
    for (let i = 0; i < 3; i += 1) await ask(one.secret).expect(200);
    const res = await ask(one.secret).expect(429);
    expect(Number(res.headers['retry-after'])).toBeGreaterThan(0);
    await ask(other.secret).expect(200);
  });

  it('follow what happens, a few at once, until they end', async () => {
    const { session } = await somebody();
    const { key, secret } = await make(session, { days: 365 });
    const server = app.listen(0, '127.0.0.1');
    await new Promise((resolve) => server.once('listening', resolve));
    try {
      const { port } = server.address() as AddressInfo;
      const open = () =>
        fetch(`http://127.0.0.1:${port}/api/stream`, {
          headers: { Authorization: `Bearer ${secret}` },
        });
      const streams = await Promise.all(Array.from({ length: MAX_STREAMS_PER_KEY }, open));
      expect(streams.map((stream) => stream.status)).toEqual(streams.map(() => 200));
      // A timer of a year would end them at once. They are open still, and there is no room.
      await new Promise((resolve) => setTimeout(resolve, 50));
      const more = await open();
      expect(more.status).toBe(429);
      await more.text();
      // However its address is written, it is one more of the same key.
      for (const path of ['/api/stream/', '/api/STREAM']) {
        const other = await fetch(`http://127.0.0.1:${port}${path}`, {
          headers: { Authorization: `Bearer ${secret}` },
        });
        expect([path, other.status]).toEqual([path, 429]);
        await other.text();
      }

      await send('post', `/auth/keys/${key.id}/revoke`, session).expect(200);
      // They end by themselves: reading them to the end does not wait for ever.
      await Promise.all(streams.map((stream) => stream.text()));
      expect((await open()).status).toBe(401);
    } finally {
      server.closeAllConnections();
      server.close();
    }
  });

  it('stop following within a minute when it was another process that ended them', async () => {
    const { id, session } = await somebody();
    const { secret } = await make(session);
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    const server = app.listen(0, '127.0.0.1');
    await new Promise((resolve) => server.once('listening', resolve));
    try {
      const { port } = server.address() as AddressInfo;
      const stream = await fetch(`http://127.0.0.1:${port}/api/stream`, {
        headers: { Authorization: `Bearer ${secret}` },
      });
      expect(stream.status).toBe(200);
      // What `npm run accounts -- temporary-password` does to its account.
      await db.pool.query(
        'UPDATE accounts SET password_version = password_version + 1 WHERE id = $1',
        [id],
      );
      await vi.advanceTimersByTimeAsync(STREAM_LOOK_MS);
      await stream.text();
    } finally {
      vi.useRealTimers();
      server.closeAllConnections();
      server.close();
    }
  });
});
