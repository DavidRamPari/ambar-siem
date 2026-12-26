/** Destinations over the API (S34): what is written, what is shown and who can. */
import {
  MAX_DESTINATIONS,
  auditPageSchema,
  destinationCreatedSchema,
  destinationListSchema,
  destinationMessagesSchema,
  destinationTestSchema,
  problemSchema,
  webhookBodySchema,
  type AuditAction,
  type DestinationCreateBody,
  type DestinationKind,
  type DestinationRulesInput,
  type EmailSettings,
  mondayOf,
} from '@centinela/shared';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { Fetch } from '../../src/connectors/http.js';
import { createPgAlertSink } from '../../src/db/alert-sink.js';
import type { SmtpOptions } from '../../src/notify/smtp.js';
import { signatureOf } from '../../src/notify/webhook.js';
import { DeliveryFailure } from '../../src/notify/failure.js';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME, createSignedInSession, createTestAccount } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { ago, testCandidate } from '../helpers/seed.js';

const UNKNOWN = '00000000-0000-4000-8000-00000000abcd';
const SECRET = 'S3CR3T';
const rules: DestinationRulesInput = {
  level: 'high',
  hours: null,
  cases: false,
  summaryAt: null,
  summaryOf: 'day',
  timeZone: 'America/Lima',
};
const common = { language: 'es', rules, dashboardUrl: 'https://ambar.example.org/' } as const;
const email: EmailSettings = {
  host: 'smtp.example.org',
  port: 587,
  security: 'starttls',
  username: 'ambar@example.org',
  from: 'ambar@example.org',
  to: ['ana@example.org'],
};

/** One of each kind, with a secret in each. */
const EACH = {
  email: {
    ...common,
    kind: 'email',
    name: 'Mail of the team',
    settings: email,
    credentials: { password: SECRET },
  },
  slack: {
    ...common,
    kind: 'slack',
    name: 'Slack',
    settings: {},
    credentials: { url: `https://hooks.slack.com/services/T0/B0/${SECRET}` },
  },
  teams: {
    ...common,
    kind: 'teams',
    name: 'Teams',
    settings: {},
    credentials: { url: `https://x.environment.api.powerplatform.com/invoke?sig=${SECRET}` },
  },
  telegram: {
    ...common,
    kind: 'telegram',
    name: 'Telegram',
    settings: { chatId: '-1001234' },
    credentials: { token: `123456789:AA${SECRET}${SECRET}${SECRET}${SECRET}` },
  },
  webhook: {
    ...common,
    kind: 'webhook',
    name: 'Webhook',
    settings: {},
    credentials: { url: `https://hooks.example.org/x?key=${SECRET}` },
  },
} as const satisfies Record<DestinationKind, DestinationCreateBody>;
const { slack, webhook } = EACH;

describe('destinations API', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  let deps: ReturnType<typeof createTestApp>['deps'];
  let sent: { url: string; body: string; headers: Record<string, string> }[];
  let mails: SmtpOptions[];
  let status = 200;

  beforeEach(async () => {
    db = await createTestDatabase();
    sent = [];
    mails = [];
    status = 200;
    const fetch: Fetch = (url, { body = '', headers }) => {
      sent.push({ url, body, headers });
      return Promise.resolve(new Response('', { status }));
    };
    const mail = (options: SmtpOptions) => {
      mails.push(options);
      return Promise.resolve();
    };
    ({ app, deps } = createTestApp({ pool: db.pool, notifier: { fetch, mail } }));
  });
  afterEach(() => db.cleanup());

  async function add(body: DestinationCreateBody) {
    const res = await request(app).post('/api/destinations').send(body).expect(201);
    return destinationCreatedSchema.parse(res.body);
  }
  const patch = (id: string, body: object) =>
    request(app).patch(`/api/destinations/${id}`).send(body);
  const page = async () =>
    destinationListSchema.parse((await request(app).get('/api/destinations').expect(200)).body);
  const list = async () => (await page()).items;
  const reasonOf = (res: { body: unknown }) => problemSchema.parse(res.body).errors?.[0]?.path;
  async function audit(action: AuditAction) {
    const res = await request(app).get(`/api/audit?action=${action}`).expect(200);
    return auditPageSchema.parse(res.body).items.map(({ details }) => details);
  }

  it('keeps one of each kind, and shows nothing with which somebody could send', async () => {
    for (const body of Object.values(EACH)) {
      const { destination, signingSecret } = await add(body);
      expect(destination).toMatchObject({
        kind: body.kind,
        name: body.name,
        settings: body.settings,
        enabled: true,
        dashboardUrl: 'https://ambar.example.org',
        waiting: 0,
        lastSentAt: null,
        failingSince: null,
      });
      // Only the messages of a webhook are signed.
      expect(signingSecret === null).toBe(body.kind !== 'webhook');
    }
    const items = await list();
    expect(items.map(({ name, host }) => [name, host])).toEqual([
      ['Mail of the team', 'smtp.example.org'],
      ['Slack', 'hooks.slack.com'],
      ['Teams', 'x.environment.api.powerplatform.com'],
      ['Telegram', 'api.telegram.org'],
      ['Webhook', 'hooks.example.org'],
    ]);
    expect(JSON.stringify(items)).not.toContain(SECRET);
    const written = await audit('destination.create');
    expect(written).toHaveLength(5);
    expect(JSON.stringify(written)).not.toMatch(/S3CR3T|whsec/);
    const { rows } = await db.pool.query<{ all: string }>(
      `SELECT string_agg(d::text, ' ') AS all FROM destinations d`,
    );
    expect(rows[0]?.all).not.toContain(SECRET);
    expect(rows[0]?.all).not.toContain(Buffer.from(SECRET).toString('hex'));
  });

  it('sends a test through each kind, and writes it down', async () => {
    for (const body of Object.values(EACH)) {
      const { destination } = await add(body);
      const res = await request(app).post(`/api/destinations/${destination.id}/test`).expect(200);
      expect(destinationTestSchema.parse(res.body)).toEqual({ ok: true, error: null });
    }
    expect(mails).toMatchObject([
      {
        settings: email,
        password: SECRET,
        mail: { subject: '[Ámbar] Ámbar puede escribir aquí' },
      },
    ]);
    expect(sent.map(({ url }) => new URL(url).hostname)).toEqual([
      'hooks.slack.com',
      'x.environment.api.powerplatform.com',
      'api.telegram.org',
      'hooks.example.org',
    ]);
    status = 403;
    const [first] = await list();
    const second = (await list())[1];
    if (!first || !second) throw new Error('no destinations');
    const res = await request(app).post(`/api/destinations/${second.id}/test`).expect(200);
    expect(destinationTestSchema.parse(res.body)).toMatchObject({
      ok: false,
      error: { code: 'not_allowed', status: 403 },
    });
    expect((await audit('destination.test'))[0]).toEqual({
      name: 'Slack',
      ok: false,
      error: 'not_allowed',
    });
    await request(app).post(`/api/destinations/${UNKNOWN}/test`).expect(404);
  });

  it('is proven once something gets there, and has to be again somewhere else (S54)', async () => {
    const { destination } = await add(webhook);
    const { id } = destination;
    expect(destination).toMatchObject({ proven: false, failingSince: null });
    const now = async () => (await list()).find((one) => one.id === id);
    const test = () => request(app).post(`/api/destinations/${id}/test`).expect(200);
    status = 500;
    await test();
    // It does not say that it is on when the only thing that it was sent did not get there.
    expect(await now()).toMatchObject({
      proven: false,
      failingSince: expect.any(String) as string,
      error: { code: 'failing', status: 500 },
    });
    status = 200;
    await test();
    // A test is not a message: none has gone out yet.
    const working = { proven: true, failingSince: null, error: null, lastSentAt: null };
    expect(await now()).toMatchObject(working);
    await patch(id, { kind: 'webhook', name: 'Other name' }).expect(200);
    expect(await now()).toMatchObject(working);
    const { credentials } = webhook;
    await patch(id, { kind: 'webhook', credentials }).expect(200);
    expect(await now()).toMatchObject({ proven: false, failingSince: null });
  });

  it('begins with the next summary, and not with one whose time has passed', async () => {
    const today = () => new Date().toISOString().slice(0, 10);
    const lastOf = async (id: string) => {
      const { rows } = await db.pool.query<{ day: string | null }>(
        'SELECT summary_day::text AS day FROM destinations WHERE id = $1',
        [id],
      );
      return rows[0]?.day;
    };
    const before = today();
    const daily = { ...rules, summaryAt: '00:00', timeZone: 'UTC' };
    const { id } = (await add({ ...webhook, rules: daily })).destination;
    expect([before, today()]).toContain(await lastOf(id));
    // Of the week that has begun there is no summary yet.
    await patch(id, { kind: 'webhook', rules: { ...daily, summaryOf: 'week' } }).expect(200);
    expect([before, today()].map(mondayOf)).toContain(await lastOf(id));
    // One without it says nothing of a day, and another change leaves it as it is.
    await db.pool.query(`UPDATE destinations SET summary_day = '2026-01-05' WHERE id = $1`, [id]);
    await patch(id, { kind: 'webhook', name: 'Another name' }).expect(200);
    expect(await lastOf(id)).toBe('2026-01-05');
    await patch(id, { kind: 'webhook', rules: { ...daily, summaryAt: null } }).expect(200);
    expect(await lastOf(id)).toBeNull();
  });

  it('changes one, whose secrets stay unless they are written again', async () => {
    const { destination, signingSecret } = await add(webhook);
    const { id } = destination;
    const test = () => request(app).post(`/api/destinations/${id}/test`).expect(200);
    const res = await patch(id, {
      kind: 'webhook',
      name: 'Tickets',
      language: 'en',
      rules: { ...rules, summaryAt: '08:00' },
      dashboardUrl: null,
    }).expect(200);
    const changed = destinationCreatedSchema.parse(res.body);
    expect(changed.signingSecret).toBeNull();
    expect(changed.destination).toMatchObject({
      name: 'Tickets',
      language: 'en',
      dashboardUrl: null,
      host: 'hooks.example.org',
    });
    await test();
    expect(sent.at(-1)?.url).toBe(`https://hooks.example.org/x?key=${SECRET}`);

    // Another address, with the key of before: whoever checks the signature changes nothing.
    const url = 'https://other.example.org/y';
    const moved = await patch(id, { kind: 'webhook', credentials: { url } }).expect(200);
    expect(destinationCreatedSchema.parse(moved.body)).toMatchObject({
      signingSecret: null,
      destination: { host: 'other.example.org' },
    });
    await test();
    const last = sent.at(-1);
    expect(last?.url).toBe(url);
    expect(last?.headers['webhook-signature']).toBe(
      signatureOf(
        signingSecret ?? '',
        last?.headers['webhook-id'] ?? '',
        Number(last?.headers['webhook-timestamp']),
        last?.body ?? '',
      ),
    );
    expect(await audit('destination.update')).toMatchObject([
      { name: 'Tickets', credentials: 'replaced' },
      { name: 'Tickets', nameBefore: 'Webhook', language: 'en' },
    ]);

    // One whose secret nobody can read any more gets another key, and says it once.
    await db.pool.query('UPDATE destinations SET credentials = $1', [Buffer.alloc(64, 1)]);
    const again = await patch(id, { kind: 'webhook', credentials: { url } }).expect(200);
    expect(destinationCreatedSchema.parse(again.body).signingSecret).toMatch(/^whsec_/);
    await test();
  });

  it('does not take the password of one mail server to another', async () => {
    const { destination } = await add(EACH.email);
    const { id } = destination;
    const test = () => request(app).post(`/api/destinations/${id}/test`).expect(200);
    const heard = () => mails.map(({ settings, password }) => [settings.host, password]);
    // Whoever has the session of an administrator never saw the password. With the name of a
    // server of their own in the place of the other one, the next message would take it there.
    const theirs = { ...email, host: 'smtp.evil.example' };
    const moved = await patch(id, { kind: 'email', settings: theirs });
    await test();
    expect(heard()).toEqual([['smtp.example.org', SECRET]]);
    expect(moved.status).toBe(400);
    expect(reasonOf(moved)).toBe('credentials.password');
    expect(moved.text).not.toContain(SECRET);
    expect((await list())[0]).toMatchObject({ host: 'smtp.example.org', settings: email });

    // What does not say who gets the password is changed without it.
    const same = { ...email, host: 'SMTP.example.org', port: 465, security: 'tls' };
    await patch(id, { kind: 'email', settings: { ...same, to: ['luis@example.org'] } }).expect(200);
    await test();
    expect(heard().at(-1)).toEqual(['SMTP.example.org', SECRET]);

    // To another server, with a password that somebody wrote for it.
    const password = 'the one of the other server';
    await patch(id, { kind: 'email', settings: theirs, credentials: { password } }).expect(200);
    await test();
    expect(heard().at(-1)).toEqual(['smtp.evil.example', password]);
    expect(heard().filter(([host]) => host === 'smtp.evil.example')).not.toContainEqual([
      'smtp.evil.example',
      SECRET,
    ]);

    // One that has no password has none to keep.
    const open = await add({ ...EACH.email, name: 'No user', credentials: { password: '' } });
    await patch(open.destination.id, { kind: 'email', settings: theirs }).expect(200);
  });

  it('forgets what waited for one that is turned off, and deletes it', async () => {
    const { destination } = await add(slack);
    const raise = () =>
      createPgAlertSink(db.pool).upsert([
        testCandidate({
          rule: { ...testCandidate({ firstSeen: ago(0) }).rule, level: 'high' },
          firstSeen: ago(0),
          dedupKey: crypto.randomUUID(),
        }),
      ]);
    await raise();
    expect((await list())[0]?.waiting).toBe(1);
    const off = await patch(destination.id, { kind: 'slack', enabled: false }).expect(200);
    expect(destinationCreatedSchema.parse(off.body).destination).toMatchObject({
      enabled: false,
      waiting: 0,
    });
    await raise();
    expect((await list())[0]?.waiting).toBe(0);
    await patch(destination.id, { kind: 'slack', enabled: true }).expect(200);
    await raise();
    expect((await list())[0]?.waiting).toBe(1);

    await request(app).delete(`/api/destinations/${destination.id}`).expect(204);
    await request(app).delete(`/api/destinations/${destination.id}`).expect(404);
    expect(await list()).toEqual([]);
    expect(await audit('destination.delete')).toEqual([{ kind: 'slack', name: 'Slack' }]);
    // Also one that this version cannot read.
    const { destination: strange } = await add(slack);
    await db.pool.query(`UPDATE destinations SET settings = '{"thread": 1}'`);
    expect(await page()).toEqual({ items: [], unreadable: 1 });
    await request(app).delete(`/api/destinations/${strange.id}`).expect(204);
  });

  it('says what went out, in the words of the destination', async () => {
    const { destination } = await add(webhook);
    const { rows } = await db.pool.query<{ day: string | null }>(
      'SELECT summary_day::text AS day FROM destinations',
    );
    expect(rows).toEqual([{ day: null }]);
    await db.pool.query(
      `INSERT INTO messages (tenant_id, id, destination_id, content, created_at, sent_at)
       SELECT tenant_id, gen_random_uuid(), id, c.content::jsonb, now(), c.sent
         FROM destinations, (VALUES
           ('{"kind":"test"}', now()),
           ('{"kind":"telepathy"}', now()),
           ('{"kind":"cases","total":1,"changes":[{"id":"${UNKNOWN}","number":3,"title":"x","what":"opened","by":"ana","to":null,"resolution":null}]}', NULL)
         ) AS c(content, sent)`,
    );
    const res = await request(app).get(`/api/destinations/${destination.id}/messages`).expect(200);
    const { items } = destinationMessagesSchema.parse(res.body);
    expect(items.map(({ title, sentAt }) => [title, sentAt === null])).toEqual([
      ['ana abrió el caso 3', true],
      ['Ámbar puede escribir aquí', false],
    ]);
    // What waits is counted by what it tells, and not by messages.
    const waits = (content: string) =>
      db.pool.query(
        `INSERT INTO messages (tenant_id, id, destination_id, content, created_at)
         SELECT tenant_id, gen_random_uuid(), id, $1, now() FROM destinations`,
        [content],
      );
    await waits('{"kind":"alerts","total":4}');
    await waits('{"kind":"summary","total":200}');
    expect((await list())[0]?.waiting).toBe(1 + 4 + 1);
    await request(app).get(`/api/destinations/${UNKNOWN}/messages`).expect(404);
  });

  it('refuses two with one name, one of another kind, and more than there can be', async () => {
    const { destination } = await add(slack);
    const same = await request(app)
      .post('/api/destinations')
      .send({ ...webhook, name: 'SLACK' })
      .expect(409);
    expect(reasonOf(same)).toBe('name-taken');
    await add(webhook);
    const { id } = destination;
    expect(reasonOf(await patch(id, { kind: 'slack', name: 'webhook' }).expect(409))).toBe(
      'name-taken',
    );
    expect(reasonOf(await patch(id, { kind: 'teams', enabled: false }).expect(409))).toBe(
      'other-kind',
    );
    await patch(id, { kind: 'slack', name: 'Slack' }).expect(200);
    await patch(UNKNOWN, { kind: 'slack', name: 'x' }).expect(404);
    for (let i = 2; i < MAX_DESTINATIONS; i += 1) await add({ ...slack, name: `Slack ${i}` });
    const full = await request(app)
      .post('/api/destinations')
      .send({ ...slack, name: 'One more' })
      .expect(409);
    expect(reasonOf(full)).toBe('too-many');
  });

  it('refuses what is not an address that it can use', async () => {
    const wrong: Record<string, unknown>[] = [
      { ...slack, credentials: { url: 'https://hooks.slack.com.evil.example/services/x' } },
      { ...slack, credentials: { url: 'http://hooks.slack.com/services/x' } },
      { ...slack, settings: { channel: '#x' } },
      { ...webhook, credentials: { url: 'http://example.org/' } },
      { ...webhook, credentials: { url: 'http://169.254.169.254/latest' } },
      { ...webhook, credentials: { url: 'https://169.254.169.254/latest' } },
      { ...webhook, credentials: { url: 'https://user:pass@example.org/' } },
      { ...webhook, credentials: { url: 'file:///etc/passwd' } },
      { ...EACH.email, settings: { ...email, to: ['ana@example.org\r\nBcc: x@y.z'] } },
      { ...EACH.email, settings: { ...email, security: 'none' } },
      { ...EACH.telegram, settings: { chatId: '../x' } },
      { ...slack, rules: { ...rules, level: null } },
      { ...slack, rules: { ...rules, timeZone: 'Lima' } },
      { ...slack, dashboardUrl: 'javascript:alert(1)' },
      { ...slack, dashboardUrl: 'https://ambar.example.org/?token=x' },
    ];
    for (const body of wrong) {
      const res = await request(app).post('/api/destinations').send(body);
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(res.text).not.toContain(SECRET);
    }
    // A program in the same house has no certificate.
    for (const url of ['http://192.168.1.50:8123/api/webhook/x', 'http://localhost:9000/']) {
      await add({ ...webhook, name: url, credentials: { url } });
    }
  });

  it('is changed only by administrators, and looked at by everybody', async () => {
    const { destination } = await add(slack);
    await createTestAccount(db.pool, { username: 'lucia', role: 'analyst' });
    const { headers } = await createSignedInSession(deps.config, db.pool, 'lucia');
    await request(app).get('/api/destinations').set(headers).expect(200);
    const res = await patch(destination.id, { kind: 'slack', enabled: false })
      .set(headers)
      .expect(403);
    expect(reasonOf(res)).toBe('role');
    await request(app).post(`/api/destinations/${destination.id}/test`).set(headers).expect(403);
    expect(sent).toEqual([]);
  });

  it('tells of a new alert from the pipeline to the other side', async () => {
    await add({ ...webhook, rules: { ...rules, level: 'medium', cases: true } });
    const sink = createPgAlertSink(db.pool, { now: () => new Date(Date.now() - 60_000) });
    const { created } = await sink.upsert([testCandidate({ firstSeen: ago(0) })]);
    const id = created[0]?.id;
    await deps.notifier.runOnce();
    expect(sent).toHaveLength(1);
    expect(webhookBodySchema.parse(JSON.parse(sent[0]?.body ?? ''))).toMatchObject({
      type: 'alerts.new',
      data: { total: 1, alerts: [{ id, host: 'bastion-01', level: 'medium' }] },
    });
    // And of what somebody does with it, once its time to gather has passed.
    await request(app)
      .post('/api/cases')
      .send({ title: 'x', alertIds: [id] })
      .expect(201);
    await db.pool.query(`UPDATE notices SET created_at = created_at - interval '10 minutes'`);
    await db.pool.query('UPDATE destinations SET next_attempt_at = NULL');
    await deps.notifier.runOnce();
    expect(sent).toHaveLength(2);
    expect(JSON.parse(sent[1]?.body ?? '')).toMatchObject({
      type: 'cases.changed',
      data: { changes: [{ what: 'opened', by: TEST_USERNAME, number: 1 }] },
    });
  });

  it('says that a mail could not go out as any other', async () => {
    const mail = () => Promise.reject(new DeliveryFailure('certificate'));
    ({ app, deps } = createTestApp({ pool: db.pool, notifier: { mail } }));
    const { destination } = await add(EACH.email);
    const res = await request(app).post(`/api/destinations/${destination.id}/test`).expect(200);
    expect(destinationTestSchema.parse(res.body)).toMatchObject({
      ok: false,
      error: { code: 'certificate', status: null },
    });
  });
});
