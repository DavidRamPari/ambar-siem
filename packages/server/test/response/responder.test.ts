/**
 * The responder (S36) with PostgreSQL, a clock that the test moves and a network that it breaks:
 * what is approved goes out once, or it is said that it did not.
 */
import { APPROVAL_HOURS, caseDetailSchema, type CaseDetail } from '@centinela/shared';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { Fetch } from '../../src/connectors/http.js';
import { SEND_TIMEOUT_MS } from '../../src/notify/http.js';
import {
  LATE_MS,
  MAX_WAIT_MS,
  RESPONDER_INTERVAL_MS,
  RETRY_MS,
  createResponder,
  type Responder,
} from '../../src/response/index.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const SECOND = 1_000;
const silent = { info: () => undefined, warn: () => undefined, error: () => undefined };

let db: TestDatabase;
let app: ReturnType<typeof createTestApp>['app'];
let deps: ReturnType<typeof createTestApp>['deps'];
let at: number;
let sent: { at: number; body: string; headers: Record<string, string> }[];
/** What the other side answers each time; the last one goes on. */
let answers: (number | Error | { status: number; retryAfter: string })[];
let responder: Responder;

const fetch: Fetch = (_url, { body = '', headers }) => {
  sent.push({ at, body, headers });
  const answer = answers.length > 1 ? answers.shift() : answers[0];
  if (answer instanceof Error) return Promise.reject(answer);
  if (typeof answer === 'object') {
    const { status, retryAfter } = answer;
    return Promise.resolve(new Response('', { status, headers: { 'retry-after': retryAfter } }));
  }
  return Promise.resolve(new Response('', { status: answer ?? 200 }));
};
const make = (more: { sessionSecret?: string; fetch?: Fetch } = {}) =>
  createResponder({
    pool: db.pool,
    hub: deps.hub,
    sessionSecret: deps.config.sessionSecret,
    log: silent,
    fetch,
    now: () => new Date(at),
    ...more,
  });

beforeEach(async () => {
  db = await createTestDatabase();
  // The one of the server does not work here: this test moves its own.
  ({ app, deps } = createTestApp({ pool: db.pool }));
  deps.responder.wake = () => undefined;
  sent = [];
  answers = [200];
  at = Date.now();
  responder = make();
});
afterEach(() => db.cleanup());

let caseId: string;
let actionId: string;
const read = async (): Promise<CaseDetail> =>
  caseDetailSchema.parse((await request(app).get(`/api/cases/${caseId}`).expect(200)).body);
const runNow = async () => {
  const [run] = (await read()).runs;
  if (run === undefined) throw new Error('nobody asked for anything');
  return run;
};

async function ask(): Promise<void> {
  const { body: made } = (await request(app)
    .post('/api/actions')
    .send({
      name: 'Block an address',
      description: '',
      target: 'address',
      approvers: 'anyone',
      credentials: { url: 'https://firewall.example.org/' },
    })
    .expect(201)) as { body: { action: { id: string } } };
  actionId = made.action.id;
  const opened = await request(app).post('/api/cases').send({ title: 'A case' }).expect(201);
  caseId = caseDetailSchema.parse(opened.body).case.id;
  await request(app)
    .post(`/api/cases/${caseId}/runs`)
    .send({ actionId, target: '203.0.113.45', reason: 'It guessed a password.' })
    .expect(200);
}
const approve = async (status = 200) =>
  request(app)
    .post(`/api/cases/${caseId}/runs/${(await runNow()).id}/approve`)
    .expect(status);

/** Goes on for a while, looking every three seconds as the server does. */
async function pass(seconds: number): Promise<void> {
  for (const until = at + seconds * SECOND; at < until; at += 3 * SECOND) await responder.runOnce();
}

describe('the responder', () => {
  it('sends nothing until somebody approves it, and then sends it once', async () => {
    await ask();
    await pass(30);
    expect(sent).toEqual([]);
    await approve();
    at = Date.now();
    await pass(300);
    expect(sent).toHaveLength(1);
    expect(await runNow()).toMatchObject({ state: 'done', error: null });
  });

  it('tries again for a moment what the other side could not take, and says the same', async () => {
    await ask();
    await approve();
    at = Date.now();
    answers = [new TypeError('fetch failed'), 503, 200];
    await responder.runOnce();
    expect(await runNow()).toMatchObject({
      state: 'sending',
      error: { code: 'unreachable', status: null },
    });
    await pass(120);
    expect(sent).toHaveLength(3);
    const [first, second, third] = sent;
    // Ten seconds later, and half a minute after that.
    expect((second?.at ?? 0) - (first?.at ?? 0)).toBeGreaterThanOrEqual(10 * SECOND);
    expect((third?.at ?? 0) - (second?.at ?? 0)).toBeGreaterThanOrEqual(30 * SECOND);
    // The other side knows by the id that it is the same, and by the time that it is of now.
    expect(new Set(sent.map(({ body }) => body)).size).toBe(1);
    expect(new Set(sent.map(({ headers }) => headers['webhook-id'])).size).toBe(1);
    expect(new Set(sent.map(({ headers }) => headers['webhook-signature'])).size).toBe(3);
    expect(await runNow()).toMatchObject({ state: 'done', error: null });
  });

  it('gives up after two minutes, and the case says so', async () => {
    await ask();
    await approve();
    at = Date.now();
    answers = [500];
    await pass(60 * 60);
    expect(sent).toHaveLength(4);
    expect((sent.at(-1)?.at ?? 0) - (sent[0]?.at ?? 0)).toBeLessThan(120 * SECOND);
    const error = { code: 'failing', status: 500 };
    expect(await runNow()).toMatchObject({ state: 'failed', error });
    expect((await read()).entries.at(-1)).toMatchObject({
      by: 'Ámbar',
      action: { kind: 'ran', action: 'Block an address', state: 'failed', error },
    });
  });

  it('does not insist when the answer is no', async () => {
    await ask();
    await approve();
    at = Date.now();
    answers = [422];
    await pass(300);
    expect(sent).toHaveLength(1);
    expect(await runNow()).toMatchObject({
      state: 'failed',
      error: { code: 'refused', status: 422 },
    });
  });

  it('waits as long as it is asked to, but not until another day', async () => {
    await ask();
    await approve();
    at = Date.now();
    answers = [{ status: 429, retryAfter: '45' }, { status: 429, retryAfter: '86400' }, 200];
    await pass(300);
    expect(sent).toHaveLength(3);
    const [first, second, third] = sent.map((message) => message.at);
    expect((second ?? 0) - (first ?? 0)).toBeGreaterThanOrEqual(45 * SECOND);
    expect((third ?? 0) - (second ?? 0)).toBeLessThanOrEqual(125 * SECOND);
    expect(await runNow()).toMatchObject({ state: 'done' });
  });

  it('lets what nobody approved in time go', async () => {
    await ask();
    at = Date.now() + APPROVAL_HOURS * 60 * 60 * SECOND - 60 * SECOND;
    await responder.runOnce();
    expect(await runNow()).toMatchObject({ state: 'waiting' });
    at += 120 * SECOND;
    await responder.runOnce();
    expect(await runNow()).toMatchObject({ state: 'expired', decidedAt: null, error: null });
    expect((await read()).entries.at(-1)).toMatchObject({
      action: { kind: 'ran', state: 'expired', error: null },
    });
    await approve(409);
    await responder.runOnce();
    expect(sent).toEqual([]);
  });

  it('is only one that sends, also when there are two', async () => {
    await ask();
    await approve();
    at = Date.now();
    await Promise.all([make().runOnce(), make().runOnce(), make().runOnce()]);
    expect(sent).toHaveLength(1);
  });

  it('sends again, with the same id, what a server that stopped did not write down', async () => {
    await ask();
    await approve();
    at = Date.now();
    // It is cut while it waits for the answer.
    const stopping: Responder = make({
      fetch: (url, init) =>
        new Promise((_resolve, reject) => {
          void fetch(url, init);
          init.signal?.addEventListener('abort', () => reject(new Error('aborted')));
          void stopping.stop();
        }),
    });
    await stopping.runOnce();
    expect(await runNow()).toMatchObject({ state: 'sending', error: null });
    await pass(90);
    expect(sent).toHaveLength(2);
    expect(sent[1]?.headers['webhook-id']).toBe(sent[0]?.headers['webhook-id']);
    expect(await runNow()).toMatchObject({ state: 'done' });
  });

  it('does not do hours later what somebody approved when the server was going off', async () => {
    await ask();
    await approve();
    at = Date.now() + 5 * 60 * 60 * SECOND;
    await responder.runOnce();
    expect(sent).toEqual([]);
    const error = { code: 'late', status: null };
    expect(await runNow()).toMatchObject({ state: 'failed', error });
    expect((await read()).entries.at(-1)).toMatchObject({ action: { state: 'failed', error } });
  });

  it('has time for all of its tries, however long the other side takes', () => {
    const slow = MAX_WAIT_MS * RETRY_MS.length + SEND_TIMEOUT_MS * (RETRY_MS.length + 1);
    expect(slow + RESPONDER_INTERVAL_MS * RETRY_MS.length).toBeLessThan(LATE_MS);
  });

  it('does not send what somebody approved to another address than the one of then', async () => {
    await ask();
    await approve();
    at = Date.now();
    await request(app)
      .patch(`/api/actions/${actionId}`)
      .send({ credentials: { url: 'https://another.example.org/' } })
      .expect(200);
    await responder.runOnce();
    expect(sent).toEqual([]);
    expect(await runNow()).toMatchObject({ state: 'failed', error: { code: 'gone' } });
  });

  it('says that it cannot read the address with another SESSION_SECRET', async () => {
    await ask();
    await approve();
    at = Date.now();
    await make({ sessionSecret: 'another secret, after somebody changed it' }).runOnce();
    expect(sent).toEqual([]);
    expect(await runNow()).toMatchObject({ state: 'failed', error: { code: 'unreadable' } });
  });
});
