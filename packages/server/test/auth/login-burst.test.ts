/**
 * Passwords that are sent all at once (S32): each one is refused when those that were checked
 * with it have used up the tries, also the right one. The checks end when the test says, since
 * in which order they do is not for a test to guess.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { createTestApp } from '../helpers/app.js';
import {
  TEST_PASSWORD,
  TEST_USERNAME,
  createSignedInSession,
  setCookies,
} from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

/** The right password is being checked until this is called; the others are wrong at once. */
let release: () => void = () => undefined;
let released: Promise<void>;
let checking: () => void = () => undefined;
/** Resolves when the check of the right password has begun. */
let begun: Promise<void>;

vi.mock('../../src/auth/password.js', async (original) => ({
  ...(await original<object>()),
  createPasswordWork: () => ({
    verify: async (_hash: string, password: string) => {
      if (password !== TEST_PASSWORD) return false;
      checking();
      await released;
      return true;
    },
    hash: () => Promise.reject(new Error('not in this test')),
  }),
}));

describe('passwords sent all at once', () => {
  let db: TestDatabase;
  let testApp: ReturnType<typeof createTestApp>;
  let ip = '';
  let addresses = 0;

  beforeAll(async () => {
    db = await createTestDatabase();
    testApp = createTestApp({ pool: db.pool, signedIn: false, env: { TRUST_PROXY: 'loopback' } });
  });
  afterAll(() => db.cleanup());
  beforeEach(() => {
    addresses += 1;
    ip = `198.51.100.${addresses}`;
    released = new Promise((resolve) => (release = resolve));
    begun = new Promise((resolve) => (checking = resolve));
  });

  const send = (path: string, body: object, headers: Record<string, string> = {}) =>
    request(testApp.app)
      .post(`/api/auth/${path}`)
      .set({ 'X-Forwarded-For': ip, ...headers })
      .send(body);

  /** The answer to the right one, when five wrong ones ended while it was checked. */
  async function amongWrongOnes(
    of: (password: string) => request.Test,
    refused: number,
  ): Promise<request.Response> {
    for (let i = 0; i < 4; i += 1) await of('a guess').expect(refused);
    const right = of(TEST_PASSWORD).then((res) => res);
    await begun;
    await of('a guess').expect(429);
    release();
    return right;
  }

  it('does not let in the one that was right after five that were wrong', async () => {
    const res = await amongWrongOnes(
      (password) => send('login', { username: TEST_USERNAME, password }),
      401,
    );
    expect(res.status).toBe(429);
    expect(setCookies(res).size).toBe(0);
  });

  it('nor where an account is asked for its password again', async () => {
    const { headers } = await createSignedInSession(testApp.deps.config, db.pool, TEST_USERNAME);
    const res = await amongWrongOnes(
      (password) => send('second-factor/draft', { password }, headers),
      403,
    );
    expect(res.status).toBe(429);
    expect(JSON.stringify(res.body)).not.toContain('otpauth');
  });

  it('lets in the right one when it is alone', async () => {
    release();
    await send('login', { username: TEST_USERNAME, password: TEST_PASSWORD }).expect(200);
  });
});
