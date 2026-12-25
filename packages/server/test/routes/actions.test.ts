/** The actions that can be asked for in a case (S36): who writes them, and what is shown. */
import {
  MAX_ACTIONS,
  actionBodySchema,
  actionCreatedSchema,
  actionListSchema,
  auditPageSchema,
  destinationTestSchema,
  problemSchema,
  type ActionCreateBody,
  type AuditAction,
} from '@centinela/shared';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { Fetch } from '../../src/connectors/http.js';
import { signatureOf } from '../../src/notify/webhook.js';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const SECRET = 'k3y-0f-the-f1rewall';
const block: ActionCreateBody = {
  name: 'Block an address',
  description: 'The firewall of the office drops what comes from it for a day.',
  target: 'address',
  approvers: 'other',
  credentials: { url: `https://firewall.example.org/block?key=${SECRET}` },
};

describe('actions API', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  let sent: { url: string; body: string; headers: Record<string, string> }[];
  let status: number;
  const fetch: Fetch = (url, { body = '', headers }) => {
    sent.push({ url, body, headers });
    return Promise.resolve(new Response('', { status }));
  };

  beforeEach(async () => {
    db = await createTestDatabase();
    sent = [];
    status = 200;
    ({ app } = createTestApp({ pool: db.pool, responder: { fetch } }));
  });
  afterEach(() => db.cleanup());

  async function add(body: Partial<ActionCreateBody> = {}) {
    const res = await request(app)
      .post('/api/actions')
      .send({ ...block, ...body })
      .expect(201);
    return actionCreatedSchema.parse(res.body);
  }
  const patch = (id: string, body: object) => request(app).patch(`/api/actions/${id}`).send(body);
  const list = async () =>
    actionListSchema.parse((await request(app).get('/api/actions').expect(200)).body).items;
  const test = async (id: string) =>
    destinationTestSchema.parse(
      (await request(app).post(`/api/actions/${id}/test`).expect(200)).body,
    );
  const reasonOf = (res: { body: unknown }) => problemSchema.parse(res.body).errors?.[0]?.path;
  async function audit(action: AuditAction) {
    const res = await request(app).get(`/api/audit?action=${action}`).expect(200);
    return auditPageSchema.parse(res.body).items;
  }

  it('are kept with their address sealed, and the key that signs is said once', async () => {
    const { action, signingSecret } = await add();
    expect(signingSecret).toMatch(/^whsec_[A-Za-z0-9+/]{43}=$/);
    expect(action).toMatchObject({
      name: 'Block an address',
      target: 'address',
      approvers: 'other',
      enabled: true,
      host: 'firewall.example.org',
      lastRun: null,
    });
    await add({ name: 'A user out', target: 'user', approvers: 'anyone' });
    expect((await list()).map(({ name }) => name)).toEqual(['A user out', 'Block an address']);

    await patch(action.id, { description: 'For a week.', enabled: false }).expect(200);
    expect(await audit('action.create')).toHaveLength(2);
    expect(await audit('action.update')).toMatchObject([
      {
        actor: TEST_USERNAME,
        target: action.id,
        details: { name: 'Block an address', description: 'For a week.', enabled: false },
      },
    ]);
    await request(app).delete(`/api/actions/${action.id}`).expect(204);
    await request(app).delete(`/api/actions/${action.id}`).expect(404);
    expect(await list()).toHaveLength(1);
    expect(await audit('action.delete')).toMatchObject([
      { target: action.id, details: { name: 'Block an address' } },
    ]);

    // Neither what is shown, nor the audit log, nor the database has how to use one.
    const { rows } = await db.pool.query('SELECT a.* FROM actions a');
    const everything = JSON.stringify([
      await list(),
      (await request(app).get('/api/audit')).body,
      rows,
    ]);
    expect(everything).not.toContain(SECRET);
    expect(everything).not.toContain('whsec_');
  });

  it('take an address that is https, or http in a private network', async () => {
    for (const url of [
      'http://firewall.example.org/',
      'http://169.254.169.254/latest/meta-data',
      'https://user:password@firewall.example.org/',
      'ftp://10.0.0.1/',
      'firewall',
    ]) {
      const res = await request(app)
        .post('/api/actions')
        .send({ ...block, credentials: { url } })
        .expect(400);
      expect(reasonOf(res), url).toBe('credentials.url');
    }
    const { action } = await add({ credentials: { url: 'http://192.168.1.1:8080/block' } });
    expect(action.host).toBe('192.168.1.1:8080');
  });

  it('have each their own name, and are not without end', async () => {
    const { action } = await add();
    const taken = await request(app)
      .post('/api/actions')
      .send({ ...block, name: 'BLOCK AN ADDRESS' })
      .expect(409);
    expect(reasonOf(taken)).toBe('name-taken');
    const { action: other } = await add({ name: 'Another' });
    expect(reasonOf(await patch(other.id, { name: 'block an address' }).expect(409))).toBe(
      'name-taken',
    );
    await patch(action.id, { name: 'Block an Address' }).expect(200);
    await patch(action.id, {}).expect(400);
    await patch('00000000-0000-4000-8000-00000000abcd', { enabled: false }).expect(404);

    for (let i = 2; i < MAX_ACTIONS; i += 1) await add({ name: `Action ${i}` });
    const full = await request(app)
      .post('/api/actions')
      .send({ ...block, name: 'One too many' })
      .expect(409);
    expect(reasonOf(full)).toBe('too-many');
  });

  it('keep their key when they go to another address', async () => {
    const { action, signingSecret } = await add();
    const url = 'https://another.example.org/block';
    const res = await patch(action.id, { credentials: { url } }).expect(200);
    const changed = actionCreatedSchema.parse(res.body);
    expect(changed).toMatchObject({
      action: { host: 'another.example.org' },
      signingSecret: null,
    });
    expect(await test(action.id)).toEqual({ ok: true, error: null });
    const [message] = sent;
    expect(message?.url).toBe(url);
    const { 'webhook-id': id = '', 'webhook-timestamp': at = '' } = message?.headers ?? {};
    expect(message?.headers['webhook-signature']).toBe(
      signatureOf(signingSecret ?? '', id, Number(at), message?.body ?? ''),
    );
    expect(actionBodySchema.parse(JSON.parse(message?.body ?? ''))).toMatchObject({
      type: 'test',
      data: { action: 'Block an address', target: null, approvedBy: null },
    });
  });

  it('say whether a test went out, and why not', async () => {
    const { action } = await add();
    status = 403;
    expect(await test(action.id)).toMatchObject({
      ok: false,
      error: { code: 'not_allowed', status: 403 },
    });
    expect(await audit('action.test')).toMatchObject([
      { target: action.id, details: { ok: false, error: 'not_allowed' } },
    ]);
  });

  it('get another key when nobody can read the one they had', async () => {
    const { action } = await add();
    ({ app } = createTestApp({
      pool: db.pool,
      responder: { fetch },
      env: { SESSION_SECRET: 'another secret, after somebody changed it, long enough' },
    }));
    expect(await test(action.id)).toMatchObject({ ok: false, error: { code: 'unreadable' } });
    expect(sent).toEqual([]);
    const { credentials } = block;
    const res = await patch(action.id, { credentials }).expect(200);
    expect(actionCreatedSchema.parse(res.body).signingSecret).toMatch(/^whsec_/);
    expect(await test(action.id)).toMatchObject({ ok: true });
  });
});
