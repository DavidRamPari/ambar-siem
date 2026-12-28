/**
 * The notifier (S34) with PostgreSQL, a clock that the test moves and a network that it breaks:
 * with a destination down, what it has to be told waits, goes out when it is back, and is
 * neither lost nor repeated.
 */
import type { DestinationRules, WebhookBody } from '@centinela/shared';
import { webhookBodySchema } from '@centinela/shared';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { Fetch } from '../../src/connectors/http.js';
import { createPgAlertSink } from '../../src/db/alert-sink.js';
import { openCase, writeEntry } from '../../src/db/cases.js';
import { withTransaction } from '../../src/db/sql.js';
import { createNotifier, type Notifier } from '../../src/notify/index.js';
import {
  getDestination,
  insertDestination,
  lastMessages,
  updateDestination,
  type StoredDestination,
} from '../../src/notify/store.js';
import type { AlertRuleInfo } from '../../src/pipeline/types.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { HOUR, MINUTE, RULES, testCandidate } from '../helpers/seed.js';

const SECOND = 1000;
const ID = '01930f6e-8a4b-7c2d-9e1f-00000000d001';
const OTHER = '01930f6e-8a4b-7c2d-9e1f-00000000d002';
const SESSION_SECRET = 'a secret of the tests that is long enough';
/** 08:00 on Thursday in Lima. */
const T0 = Date.parse('2026-12-24T13:00:00.000Z');

const ALL_DAY: DestinationRules = {
  level: 'low',
  hours: null,
  cases: true,
  summaryAt: null,
  summaryOf: 'day',
  timeZone: 'America/Lima',
};
const critical: AlertRuleInfo = { ...RULES.bruteforce, id: 'c', level: 'critical' };

interface Got {
  id: string;
  body: WebhookBody;
}

let db: TestDatabase;
let clock = T0;
/** What the destinations got, by the address. */
let got: Record<string, Got[]> = {};
/** What an address does with a message, when it is not to take it. */
let broken: Record<string, () => Response | Promise<Response>> = {};
const logged: { level: string; details: object }[] = [];
const log = {
  info: (details: object) => void logged.push({ level: 'info', details }),
  warn: (details: object) => void logged.push({ level: 'warn', details }),
  error: (details: object) => void logged.push({ level: 'error', details }),
};
const fetch: Fetch = async (url, init) => {
  const name = new URL(url).hostname.split('.')[0] ?? '';
  const answer = await broken[name]?.();
  if (answer !== undefined && !answer.ok) return answer;
  const body = webhookBodySchema.parse(JSON.parse(init.body ?? ''));
  (got[name] ??= []).push({ id: init.headers['webhook-id'] ?? '', body });
  return answer ?? new Response('ok');
};
const make = (change: { sessionSecret?: string } = {}): Notifier =>
  createNotifier({
    pool: db.pool,
    sessionSecret: SESSION_SECRET,
    log,
    fetch,
    now: () => new Date(clock),
    ...change,
  });
let notifier: Notifier;

beforeAll(async () => {
  db = await createTestDatabase();
});
afterAll(() => db.cleanup());
beforeEach(async () => {
  await db.pool.query(
    `TRUNCATE case_entries, case_alerts, case_tasks, action_runs, cases, alert_events, alerts,
              messages, notices, destinations`,
  );
  clock = T0;
  got = {};
  broken = {};
  logged.length = 0;
  notifier = make();
});

async function destination(
  name = 'one',
  rules: Partial<DestinationRules> = {},
  id = ID,
): Promise<string> {
  const secret = `whsec_${Buffer.alloc(32, 1).toString('base64')}`;
  await insertDestination(
    db.pool,
    { id, kind: 'webhook', summaryDay: null, now: new Date(clock) },
    {
      name,
      settings: {},
      credentials: notifier.seal(
        { id, kind: 'webhook' },
        { url: `https://${name}.example.org/`, secret },
      ),
      host: `${name}.example.org`,
      language: 'en',
      rules: { ...ALL_DAY, ...rules },
      dashboardUrl: null,
      enabled: true,
    },
  );
  return id;
}
const read = async (id = ID): Promise<StoredDestination> => {
  const found = await getDestination(db.pool, id);
  if (found === undefined) throw new Error('no destination');
  return found;
};

let raised = 0;
/** An alert that Ámbar raises now; its id. */
async function raise(rule: AlertRuleInfo = RULES.notInSudoers, host = 'web-01'): Promise<string> {
  raised += 1;
  const at = new Date(clock).toISOString();
  const { created } = await createPgAlertSink(db.pool, { now: () => new Date(clock) }).upsert([
    testCandidate({ rule, firstSeen: at, dedupKey: `n ${raised}`, host }),
  ]);
  const [alert] = created;
  if (alert === undefined) throw new Error('no alert');
  return alert.id;
}

/** Moves the clock as the notifier would see it, every three seconds, or in longer steps. */
async function pass(ms: number, step = 3 * SECOND): Promise<void> {
  const until = clock + ms;
  while (clock < until) {
    clock = Math.min(clock + step, until);
    await notifier.runOnce();
  }
}
const alertsOf = (messages: Got[] = []) =>
  messages.flatMap(({ body }) => (body.data['alerts'] as { id: string }[]).map(({ id }) => id));
const totalsOf = (messages: Got[] = []) => messages.map(({ body }) => body.data['total']);

describe('new alerts', () => {
  it('go in one message with those that come in the next seconds', async () => {
    await destination();
    const first = await raise();
    clock += 4 * SECOND;
    const second = await raise(RULES.bruteforce);
    await pass(5 * SECOND, SECOND);
    expect(got['one']).toBeUndefined();
    await pass(2 * SECOND, SECOND);
    expect(got['one']).toHaveLength(1);
    // The highest goes first.
    expect(alertsOf(got['one'])).toEqual([second, first]);
    const { shown } = await read();
    expect(shown).toMatchObject({ waiting: 0, failingSince: null, error: null });
    expect(shown.lastSentAt).toBe(new Date(T0 + 10 * SECOND).toISOString());
    await pass(HOUR, MINUTE);
    expect(got['one']).toHaveLength(1);
  });

  // SECURITY.md, "What leaves": of an alert its level, the title of its rule, its host and when.
  it('say the level, the rule, the host and when, and neither who nor from where', async () => {
    await destination();
    const id = await raise(critical, 'web-01');
    await pass(15 * SECOND);
    const [message, ...others] = got['one'] ?? [];
    expect(others).toEqual([]);
    expect(message?.body.data['alerts']).toEqual([
      {
        id,
        ruleId: 'c',
        title: 'SSH brute force from a single source',
        level: 'critical',
        host: 'web-01',
        at: new Date(T0).toISOString(),
      },
    ]);
    // The alert has an address and a user (`testCandidate`), and the message has neither.
    const { rows } = await db.pool.query<{ entities: unknown }>(
      'SELECT entities FROM alerts WHERE id = $1',
      [id],
    );
    expect(rows[0]?.entities).toMatchObject({ ips: ['203.0.113.45'], users: ['root'] });
    const sent = JSON.stringify(got);
    expect(sent).not.toContain('203.0.113.45');
    expect(sent).not.toMatch(/\broot\b/);
  });

  it('gather for longer while one message follows another, but not a critical one', async () => {
    await destination();
    await raise();
    await pass(15 * SECOND);
    for (let i = 0; i < 6; i += 1) {
      await raise();
      await pass(15 * SECOND);
    }
    expect(totalsOf(got['one'])).toEqual([1]);
    await pass(45 * SECOND);
    expect(totalsOf(got['one'])).toEqual([1, 6]);
    await raise();
    await raise(critical);
    await pass(12 * SECOND);
    expect(totalsOf(got['one'])).toEqual([1, 6, 2]);
  });

  it('are told only from the level of each destination, and only if they are new', async () => {
    await destination();
    await destination('two', { level: 'high' }, OTHER);
    const medium = await raise();
    const high = await raise(RULES.bruteforce);
    // Somebody is looking at it already.
    await db.pool.query(`UPDATE alerts SET status = 'acknowledged' WHERE id = $1`, [medium]);
    await pass(15 * SECOND);
    expect(alertsOf(got['one'])).toEqual([high]);
    expect(alertsOf(got['two'])).toEqual([high]);
    // Of an alert that repeats nothing is said again.
    const before = got['one']?.length;
    await db.pool.query('UPDATE alerts SET count = count + 1');
    await pass(5 * MINUTE, 30 * SECOND);
    expect(got['one']).toHaveLength(before ?? 0);
  });

  it('that somebody saw to before they went are not told', async () => {
    await destination();
    await raise();
    await db.pool.query(`UPDATE alerts SET status = 'closed', resolution = 'benign'`);
    await pass(MINUTE);
    expect(got['one']).toBeUndefined();
    expect((await read()).shown.waiting).toBe(0);
  });

  it('wait for the working hours when they are not for the night', async () => {
    await destination('one', {
      level: 'medium',
      hours: { days: [1, 2, 3, 4, 5], from: '09:00', to: '18:00', outside: 'critical' },
    });
    const atEight = await raise();
    const attack = await raise(critical);
    await pass(15 * SECOND);
    expect(alertsOf(got['one'])).toEqual([attack]);
    expect((await read()).shown.waiting).toBe(1);
    const seen = await raise();
    await db.pool.query(`UPDATE alerts SET status = 'acknowledged' WHERE id = $1`, [seen]);
    await pass(59 * MINUTE, MINUTE);
    expect(got['one']).toHaveLength(1);
    await pass(MINUTE);
    // At nine it is told of what is still new.
    expect(alertsOf(got['one'])).toEqual([attack, atEight]);
  });
});

describe('a destination that is down', () => {
  it('gets everything once when it is back, and nothing is lost or repeated', async () => {
    await destination();
    await destination('two', {}, OTHER);
    let attempts = 0;
    broken['one'] = () => {
      attempts += 1;
      return Promise.reject(new TypeError('fetch failed', { cause: { code: 'ECONNREFUSED' } }));
    };
    const ids = [await raise()];
    await pass(15 * SECOND);
    expect((await read()).shown).toMatchObject({
      waiting: 1,
      failingSince: new Date(T0 + 12 * SECOND).toISOString(),
      error: { code: 'unreachable', status: null },
      lastSentAt: null,
    });
    // Five hours with one alert each ten minutes.
    for (let i = 0; i < 30; i += 1) {
      ids.push(await raise());
      await pass(10 * MINUTE, 30 * SECOND);
    }
    // It is tried again every half an hour at most, not every three seconds.
    expect(attempts).toBeGreaterThan(8);
    expect(attempts).toBeLessThan(20);
    expect(got['one']).toBeUndefined();
    // The other one did not wait for it.
    expect(alertsOf(got['two'])).toHaveLength(31);

    delete broken['one'];
    await pass(31 * MINUTE, 30 * SECOND);
    // The first message is the one of the beginning; what waited meanwhile is another one.
    expect(totalsOf(got['one'])).toEqual([1, 30]);
    expect(alertsOf(got['one']?.slice(0, 1))).toEqual(ids.slice(0, 1));
    expect((await read()).shown).toMatchObject({ waiting: 0, failingSince: null, error: null });
    await pass(2 * HOUR, 5 * MINUTE);
    expect(got['one']).toHaveLength(2);
  });

  it('gets the same message each time that it is tried', async () => {
    await destination();
    const tried: string[] = [];
    // It takes the message and its answer never comes: it is sent again, and it can tell.
    const real = fetch;
    notifier = createNotifier({
      pool: db.pool,
      sessionSecret: SESSION_SECRET,
      log,
      now: () => new Date(clock),
      fetch: async (url, init) => {
        tried.push(`${init.headers['webhook-id']} ${init.body}`);
        if (tried.length < 3) throw new DOMException('late', 'TimeoutError');
        return real(url, init);
      },
    });
    await raise();
    await pass(12 * SECOND);
    expect(tried).toHaveLength(1);
    await raise();
    await pass(5 * MINUTE, 10 * SECOND);
    expect(new Set(tried.slice(0, 3)).size).toBe(1);
    expect(totalsOf(got['one'])).toEqual([1, 1]);
  });

  it('is waited for as long as it asks', async () => {
    await destination();
    broken['one'] = () => new Response('', { status: 429, headers: { 'Retry-After': '600' } });
    await raise();
    await pass(15 * SECOND);
    const { shown } = await read();
    expect(shown.error).toMatchObject({ code: 'busy', status: 429 });
    expect(Date.parse(shown.nextAttemptAt ?? '')).toBe(T0 + 12 * SECOND + 600 * SECOND);
    delete broken['one'];
    await pass(9 * MINUTE, 30 * SECOND);
    expect(got['one']).toBeUndefined();
    await pass(2 * MINUTE);
    expect(got['one']).toHaveLength(1);
  });

  it('that asks to wait for hours is asked again in an hour, and not every three seconds', async () => {
    await insertDestination(
      db.pool,
      { id: ID, kind: 'telegram', summaryDay: null, now: new Date(clock) },
      {
        name: 'one',
        settings: { chatId: '-100123' },
        credentials: notifier.seal(
          { id: ID, kind: 'telegram' },
          { token: '123456789:AAsecretsecretsecretsecret' },
        ),
        host: 'api.telegram.org',
        language: 'en',
        rules: ALL_DAY,
        dashboardUrl: null,
        enabled: true,
      },
    );
    let asked = 0;
    // What Telegram answers to a bot that wrote too much: wait, here for more than eight hours.
    const wait = { ok: false, error_code: 429, parameters: { retry_after: 30_000 } };
    notifier = createNotifier({
      pool: db.pool,
      sessionSecret: SESSION_SECRET,
      log,
      now: () => new Date(clock),
      fetch: () => {
        asked += 1;
        return Promise.resolve(new Response(JSON.stringify(wait), { status: 429 }));
      },
    });
    await raise();
    await pass(5 * MINUTE);
    expect(asked).toBe(1);
    expect((await read()).shown.error).toMatchObject({ code: 'busy', status: 429 });
    await pass(HOUR, MINUTE);
    expect(asked).toBe(2);
  });

  it('that does not take a message as it is gets a short one, and the queue goes on', async () => {
    await insertDestination(
      db.pool,
      { id: ID, kind: 'slack', summaryDay: null, now: new Date(clock) },
      {
        name: 'one',
        settings: {},
        credentials: notifier.seal(
          { id: ID, kind: 'slack' },
          { url: 'https://hooks.slack.com/services/T/B/x' },
        ),
        host: 'hooks.slack.com',
        language: 'es',
        rules: ALL_DAY,
        dashboardUrl: null,
        enabled: true,
      },
    );
    const texts: string[] = [];
    notifier = createNotifier({
      pool: db.pool,
      sessionSecret: SESSION_SECRET,
      log,
      now: () => new Date(clock),
      fetch: (_url, init) => {
        const { text } = JSON.parse(init.body ?? '') as { text: string };
        texts.push(text);
        // It does not like the name of this host, whatever is said of it.
        const status = text.includes('web-01') ? 400 : 200;
        return Promise.resolve(new Response('invalid_blocks', { status }));
      },
    });
    await raise();
    await pass(10 * MINUTE, 10 * SECOND);
    expect(texts).toEqual([
      ...Array.from({ length: 3 }, () => 'Alerta media en web-01'),
      'Hay algo nuevo en Ámbar',
    ]);
    await raise(RULES.notInSudoers, 'db-01');
    await pass(3 * MINUTE);
    expect(texts.at(-1)).toBe('Alerta media en db-01');
  });

  it('says that its secret cannot be read, instead of trying with another', async () => {
    await destination();
    notifier = make({ sessionSecret: 'another secret, after somebody changed it' });
    await raise();
    await pass(15 * SECOND);
    expect((await read()).shown.error).toMatchObject({ code: 'unreadable', status: null });
    expect(got['one']).toBeUndefined();
    // Nothing that goes to the log has the address, which is a secret.
    expect(JSON.stringify(logged)).not.toContain('example.org');
  });
});

describe('a server that stops', () => {
  it('sends after the next start what it was sending', async () => {
    await destination();
    await raise();
    let arrived: () => void = () => undefined;
    const sending = new Promise<void>((resolve) => (arrived = resolve));
    const stopping = createNotifier({
      pool: db.pool,
      sessionSecret: SESSION_SECRET,
      log,
      now: () => new Date(clock),
      fetch: (_url, { signal }) => {
        arrived();
        return new Promise((_, reject) => {
          signal.addEventListener('abort', () => reject(signal.reason as Error));
        });
      },
    });
    clock += 12 * SECOND;
    const run = stopping.runOnce();
    await sending;
    await stopping.stop();
    await run;
    // It did not fail: nobody has to look at it.
    expect((await read()).shown).toMatchObject({ failingSince: null, waiting: 1 });
    await pass(2 * MINUTE);
    expect(totalsOf(got['one'])).toEqual([1]);
  });

  it('is not two: what one is sending the other leaves alone', async () => {
    await destination();
    await raise();
    clock += 12 * SECOND;
    await Promise.all([make().runOnce(), make().runOnce(), make().runOnce()]);
    expect(got['one']).toHaveLength(1);
    expect(logged.filter(({ level }) => level === 'error')).toEqual([]);
  });
});

describe('cases and the summary', () => {
  const doIn = (caseId: string, action: Parameters<typeof writeEntry>[3]) =>
    withTransaction(db.pool, (client) =>
      writeEntry(client, caseId, { username: 'ana', key: null }, action, new Date(clock)),
    );
  const open = () =>
    withTransaction(db.pool, (client) =>
      openCase(client, { title: 'A stolen key', ownerId: null, by: 'ana', now: new Date(clock) }),
    );

  it('tells what others have to know of a case, to whoever wants to', async () => {
    await destination();
    await destination('two', { cases: false }, OTHER);
    const { id } = await open();
    await doIn(id, { kind: 'opened', alerts: 0 });
    await doIn(id, { kind: 'comment', text: 'This stays here.' });
    await doIn(id, { kind: 'owner', from: null, to: 'luis' });
    await pass(15 * SECOND);
    expect(got['two']).toBeUndefined();
    expect(got['one']?.map(({ body }) => body)).toMatchObject([
      {
        type: 'cases.changed',
        data: {
          total: 2,
          changes: [
            { number: 1, title: 'A stolen key', what: 'opened', by: 'ana', to: null },
            { number: 1, what: 'owner', to: 'luis' },
          ],
        },
      },
    ]);
    expect(JSON.stringify(got)).not.toContain('This stays here');
  });

  it('tells what waits for approval and what was not done, but not for what (S36)', async () => {
    await destination();
    const { id } = await open();
    const asked = {
      run: '01930f6e-8a4b-7c2d-9e1f-00000000d003',
      action: 'Block an address',
      target: { kind: 'address' as const, name: '203.0.113.45' },
    };
    await doIn(id, { kind: 'asked', ...asked, reason: 'It guessed a password.' });
    await doIn(id, { kind: 'approved', ...asked });
    await doIn(id, { kind: 'ran', ...asked, state: 'done', error: null });
    await doIn(id, { kind: 'tasks', count: 1, first: ['Call whoever uses deploy'] });
    await pass(15 * SECOND);
    const refused = { code: 'refused' as const, status: 422 };
    await doIn(id, { kind: 'ran', ...asked, state: 'failed', error: refused });
    await doIn(id, { kind: 'ran', ...asked, state: 'expired', error: null });
    await pass(3 * MINUTE);
    const action = 'Block an address';
    expect(got['one']?.map(({ body }) => body)).toMatchObject([
      {
        type: 'cases.changed',
        data: { total: 1, changes: [{ what: 'asked', by: 'ana', action }] },
      },
      {
        type: 'cases.changed',
        data: {
          total: 2,
          changes: [
            { what: 'failed', action },
            { what: 'expired', action },
          ],
        },
      },
    ]);
    for (const inside of ['203.0.113.45', 'guessed', 'deploy']) {
      expect(JSON.stringify(got)).not.toContain(inside);
    }
  });

  it('makes the summary of each day once, with what is new and what waits', async () => {
    await destination('one', { level: null, cases: false, summaryAt: '08:30' });
    clock = T0 - 30 * HOUR;
    await raise(critical, 'old-01');
    clock = T0 - HOUR;
    await raise(RULES.bruteforce);
    await raise();
    await open();
    clock = T0;
    // One host sent something an hour ago, and the other one two days ago.
    await db.pool.query(
      `INSERT INTO ingest_streams (id, kind, source, host, first_seen_at, last_seen_at)
       SELECT gen_random_uuid(), 'token', 'linux_auth', host, seen::timestamptz, seen::timestamptz
         FROM (VALUES ('web-01', $1), ('mute-01', $2)) AS s(host, seen)`,
      [T0 - HOUR, T0 - 48 * HOUR].map((at) => new Date(at).toISOString()),
    );
    await pass(29 * MINUTE, MINUTE);
    expect(got['one']).toBeUndefined();
    await pass(3 * HOUR, 5 * MINUTE);
    expect(got['one']?.map(({ body }) => body)).toMatchObject([
      {
        type: 'summary',
        data: {
          total: 2,
          levels: { high: 1, medium: 1 },
          unseen: 3,
          openCases: 1,
          casesWithoutOwner: 1,
          silentHosts: 1,
          hosts: [{ name: 'web-01' }, { name: 'old-01' }],
        },
      },
    ]);
    await pass(24 * HOUR, 20 * MINUTE);
    expect(got['one']).toHaveLength(2);
  });

  it('makes the summary of the week on Monday, with the numbers of its report (S35)', async () => {
    await destination('one', { level: null, cases: false, summaryAt: '08:30', summaryOf: 'week' });
    const raisedAt = (at: string, rule?: AlertRuleInfo) => {
      clock = Date.parse(at);
      return raise(rule);
    };
    // The Sunday before at 23:00 in Lima, which is Monday in UTC.
    await raisedAt('2026-12-21T04:00:00.000Z');
    const real = await raisedAt('2026-12-21T06:00:00.000Z', critical);
    await raisedAt('2026-12-27T20:00:00.000Z', RULES.bruteforce);
    // This one is of the week that begins.
    await raisedAt('2026-12-28T06:00:00.000Z');
    await db.pool.query(
      `UPDATE alerts SET status = 'closed', resolution = 'true_positive' WHERE id = $1`,
      [real],
    );
    clock = Date.parse('2026-12-28T13:00:00.000Z'); // Monday, 08:00.
    await pass(29 * MINUTE, 5 * MINUTE);
    expect(got['one']).toBeUndefined();
    await pass(3 * HOUR, 10 * MINUTE);
    expect(got['one']?.map(({ body }) => body)).toMatchObject([
      {
        type: 'summary.week',
        data: {
          week: '2026-12-21',
          total: 2,
          levels: { critical: 1, high: 1 },
          before: 1,
          openSevere: 1,
          real: 1,
          casesOpened: 0,
          unseen: 3,
        },
      },
    ]);
    await pass(5 * 24 * HOUR, 6 * HOUR);
    expect(got['one']).toHaveLength(1);
  });
});

describe('the rest', () => {
  it('sends a test at once, and with it what waited for the next attempt', async () => {
    await destination();
    broken['one'] = () => new Response('', { status: 404 });
    await raise();
    await pass(15 * SECOND);
    expect(await notifier.test(await read())).toMatchObject({
      ok: false,
      error: { code: 'gone', status: 404 },
    });
    delete broken['one'];
    expect(await notifier.test(await read())).toEqual({ ok: true, error: null });
    await pass(3 * SECOND);
    expect(got['one']?.map(({ body }) => body.type)).toEqual(['test', 'alerts.new']);
  });

  it('keeps the messages that went out for a month', async () => {
    await destination();
    await raise();
    await pass(15 * SECOND);
    expect(await lastMessages(db.pool, ID, 20)).toMatchObject([
      { content: { kind: 'alerts' }, sentAt: new Date(T0 + 12 * SECOND) },
    ]);
    clock += 29 * 24 * HOUR;
    await notifier.runOnce();
    expect(await lastMessages(db.pool, ID, 20)).toHaveLength(1);
    clock += 2 * 24 * HOUR;
    await notifier.runOnce();
    expect(await lastMessages(db.pool, ID, 20)).toEqual([]);
  });

  it('goes on when the clock is set back', async () => {
    await destination();
    await raise();
    await pass(15 * SECOND);
    // The next attempt is now a week from here.
    await db.pool.query(`UPDATE destinations SET next_attempt_at = $1`, [
      new Date(clock + 7 * 24 * HOUR),
    ]);
    await raise();
    await pass(3 * MINUTE);
    expect(got['one']).toHaveLength(2);
  });

  it('leaves alone a destination that another version wrote', async () => {
    await destination();
    await destination('two', {}, OTHER);
    await db.pool.query(`UPDATE destinations SET rules = '{"level":"apocalyptic"}' WHERE id = $1`, [
      ID,
    ]);
    await raise();
    await pass(15 * SECOND);
    expect(got['one']).toBeUndefined();
    expect(got['two']).toHaveLength(1);
  });

  it('forgets nothing when a destination is written again', async () => {
    await destination();
    broken['one'] = () => new Response('', { status: 401 });
    await raise();
    await pass(15 * SECOND);
    const { shown, credentials } = await read();
    delete broken['one'];
    await updateDestination(
      db.pool,
      ID,
      { ...shown, credentials, settings: shown.settings },
      { now: new Date(clock), moved: false },
    );
    await pass(3 * SECOND);
    expect(got['one']).toHaveLength(1);
  });
});
