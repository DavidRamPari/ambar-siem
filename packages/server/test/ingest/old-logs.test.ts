/**
 * The logs that somebody has already, beside what is there and what comes now (S80, ARCHITECTURE
 * §2.3, §6 and §7), by the route that the page uses and on PostgreSQL: the same file twice, one
 * that has grown, a file older than the one before it, and who is told.
 */
import {
  alertsPageSchema,
  uploadSummarySchema,
  type DestinationRules,
  type UploadSummary,
} from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEV_INGEST_TOKEN } from '../../src/config.js';
import { insertDestination } from '../../src/notify/store.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;
const BRUTE_FORCE = 'SSH brute force from a single source';

let db: TestDatabase;
let app: ReturnType<typeof createTestApp>['app'];

beforeAll(async () => {
  db = await createTestDatabase();
  ({ app } = createTestApp({ pool: db.pool }));
});
afterAll(() => db.cleanup());

const at = (time: number) => new Date(time).toISOString();
/** A line of auth.log as rsyslog writes it. */
const failed = (time: number, ip: string, host = 'bastion-01', user = 'root') =>
  `${at(time)} ${host} sshd[4100]: Failed password for ${user} from ${ip} port 50000 ssh2`;
const failures = (count: number, from: number, ip: string, every = 4_000) =>
  Array.from({ length: count }, (_, i) => failed(from + i * every, ip));

async function upload(lines: readonly string[], more: Record<string, string> = {}) {
  const answer = await request(app)
    .post('/api/ingest/upload')
    .query({ source: 'linux_auth', host: 'bastion-01', ...more })
    .type('text/plain')
    .send(`${lines.join('\n')}\n`)
    .expect(200);
  return uploadSummarySchema.parse(answer.body);
}
const said = ({ accepted, repeated, alertsCreated, alertsUpdated }: UploadSummary) => ({
  accepted,
  repeated,
  alertsCreated,
  alertsUpdated,
});

async function stored(ip: string): Promise<number> {
  const { rows } = await db.pool.query<{ count: number }>(
    'SELECT count(*)::int AS count FROM events WHERE src_ip = $1',
    [ip],
  );
  return rows[0]?.count ?? 0;
}
async function alertsOf(ip: string, title = BRUTE_FORCE) {
  const { rows } = await db.pool.query<{
    first: Date;
    last: Date;
    count: number;
  }>(
    `SELECT first_seen AS first, last_seen AS last, count FROM alerts
      WHERE rule_title = $2 AND entities->'ips' ? $1 ORDER BY first_seen`,
    [ip, title],
  );
  return rows.map(({ first, last, count }) => [first.toISOString(), last.toISOString(), count]);
}

/** Of a month ago, at the same second for each test. */
const THEN = Math.floor((Date.now() - 30 * DAY) / 1000) * 1000;

describe('a file that is uploaded again', () => {
  it('is there once, and its rules do not count it twice', async () => {
    const ip = '203.0.113.10';
    // Six wrong passwords are not a brute force. Twelve would be.
    const lines = failures(6, THEN, ip);
    const first = await upload(lines);
    expect(said(first)).toEqual({ accepted: 6, repeated: 0, alertsCreated: 0, alertsUpdated: 0 });
    const again = await upload(lines);
    expect(said(again)).toEqual({ accepted: 0, repeated: 6, alertsCreated: 0, alertsUpdated: 0 });
    // It still says from when to when it is, to go to its events.
    expect(again.period).toEqual({ from: at(THEN), to: at(THEN + 5 * 4_000) });
    expect(first.period).toEqual(again.period);
    expect(await stored(ip)).toBe(6);
    expect(await alertsOf(ip)).toEqual([]);
  });

  it('gives what it has more when it has grown, and that counts with what was there', async () => {
    const ip = '203.0.113.11';
    const lines = failures(12, THEN, ip);
    await upload(lines.slice(0, 7));
    const grown = await upload(lines);
    expect(said(grown)).toMatchObject({ accepted: 5, repeated: 7, alertsCreated: 1 });
    expect(await stored(ip)).toBe(12);
    expect(await alertsOf(ip)).toEqual([[at(THEN), at(THEN + 9 * 4_000), 1]]);
  });

  it('is not taken for what a host sent of it, whoever came first', async () => {
    const ip = '203.0.113.12';
    const lines = failures(8, THEN, ip);
    await request(app)
      .post('/api/ingest?source=linux_auth&host=bastion-01')
      .set('Authorization', `Bearer ${DEV_INGEST_TOKEN}`)
      .type('text/plain')
      .send(lines.slice(5).join('\n'))
      .expect(200);
    expect(said(await upload(lines))).toMatchObject({ accepted: 5, repeated: 3 });
    expect(await stored(ip)).toBe(8);
    // Whoever sends by itself is taken at its word: a machine writes a line twice when it was so.
    const answer = await request(app)
      .post('/api/ingest?source=linux_auth&host=bastion-01')
      .set('Authorization', `Bearer ${DEV_INGEST_TOKEN}`)
      .type('text/plain')
      .send(lines.slice(5).join('\n'))
      .expect(200);
    expect(answer.body).toMatchObject({ accepted: 3 });
    expect(answer.body).not.toHaveProperty('repeated');
    expect(await stored(ip)).toBe(11);
  });

  it('is another file when it is of another machine or of another time zone', async () => {
    const [, day = '', month = '', year = ''] =
      /, (\d+) (\w+) (\d+)/.exec(new Date(THEN).toUTCString()) ?? [];
    // One does not say its machine, and the other says its time without a zone.
    const web = `203.0.113.13 - - [${day}/${month}/${year}:10:00:00 +0000] "GET /a HTTP/1.1" 200 5 "-" "x"`;
    const ssh = `${month} ${String(Number(day)).padStart(2)} 10:00:00 bastion-01 sshd[4100]: Failed password for root from 203.0.113.14 port 50000 ssh2`;
    for (const [line, source, more] of [
      [web, 'nginx_access', { host: 'bastion-02' }],
      [ssh, 'linux_auth', { tz: 'America/Lima' }],
    ] as const) {
      expect(said(await upload([line], { source }))).toMatchObject({ accepted: 1, repeated: 0 });
      expect(said(await upload([line], { source, ...more }))).toMatchObject({ accepted: 1 });
      expect(said(await upload([line], { source, ...more }))).toMatchObject({ repeated: 1 });
    }
    expect([await stored('203.0.113.13'), await stored('203.0.113.14')]).toEqual([2, 2]);
  });
});

describe('a line that a log has several times in a second', () => {
  /** The same request of a client that asks for it `times` times, as nginx writes it. */
  const same = (ip: string, times: number) => {
    const [, day, month, year] = /, (\d+) (\w+) (\d+)/.exec(new Date(THEN).toUTCString()) ?? [];
    const line = `${ip} - - [${day}/${month}/${year}:10:00:00 +0000] "GET /icon HTTP/1.1" 200 5 "-" "x"`;
    return Array.from({ length: times }, () => line);
  };
  const web = { source: 'nginx_access', host: 'web-01' };

  it('is there as many times, and again only when a file has it more', async () => {
    const ip = '203.0.113.20';
    expect(said(await upload(same(ip, 3), web))).toMatchObject({ accepted: 3, repeated: 0 });
    expect(said(await upload(same(ip, 3), web))).toMatchObject({ accepted: 0, repeated: 3 });
    expect(said(await upload(same(ip, 5), web))).toMatchObject({ accepted: 2, repeated: 3 });
    expect(await stored(ip)).toBe(5);
  });

  it('is there as many times when the file is cut in the middle of them', async () => {
    const ip = '203.0.113.21';
    const first = await upload(same(ip, 2), web);
    expect(first.began).not.toBeNull();
    // Each piece after the first says where that one began.
    const since = { ...web, since: first.began ?? '' };
    expect(said(await upload(same(ip, 2), since))).toMatchObject({ accepted: 2, repeated: 0 });
    expect(said(await upload(same(ip, 1), since))).toMatchObject({ accepted: 1, repeated: 0 });
    // The answer to the last one was lost on its way: sent again without that, it is there.
    expect(said(await upload(same(ip, 1), web))).toMatchObject({ accepted: 0, repeated: 1 });
    expect(await stored(ip)).toBe(5);
  });

  it('is there as many times in a file of several batches', async () => {
    const ip = '203.0.113.22';
    // A batch is of a thousand lines: the second one has more of the same.
    expect(said(await upload(same(ip, 2_500), web))).toMatchObject({ accepted: 2_500 });
    expect(said(await upload(same(ip, 2_501), web))).toMatchObject({
      accepted: 1,
      repeated: 2_500,
    });
  });

  it('is there as many times when it is longer than what is kept of one', async () => {
    const ip = '203.0.113.23';
    const [line = ''] = same(ip, 1);
    // They are another after what is kept, where nothing is left to tell them apart.
    const long = ['b', 'c'].map((end) => line.replace('/icon', `/${'a'.repeat(9_000)}${end}`));
    expect(said(await upload(long, web))).toMatchObject({ accepted: 2, repeated: 0 });
    expect(said(await upload(long, web))).toMatchObject({ accepted: 0, repeated: 2 });
  });
});

describe('a file that is older than the one before it', () => {
  it('raises what it would have raised when it was new', async () => {
    const ip = '203.0.113.30';
    // An attack that does not stop: some each minute, for an hour of each of three days.
    const day = (n: number) => failures(60, THEN + n * DAY, ip, MINUTE / 3);
    const inOrder = '203.0.113.31';
    for (const n of [0, 1, 2]) await upload(day(n).map((line) => line.replace(ip, inOrder)));
    const expected = await alertsOf(inOrder);
    expect(expected.length).toBeGreaterThanOrEqual(3);
    // The newest first, as whoever looks for something from the last day back.
    for (const n of [2, 1, 0]) {
      const { alertsCreated, period } = await upload(day(n));
      expect(alertsCreated).toBeGreaterThan(0);
      // The page goes to the alerts of those hours.
      const listed = await request(app)
        .get('/api/alerts')
        .query({ ...period, ip })
        .expect(200);
      expect(alertsPageSchema.parse(listed.body).items.length).toBeGreaterThan(0);
    }
    expect(await alertsOf(ip)).toEqual(expected);
  });
});

describe('who is told of what an upload finds', () => {
  const rules: DestinationRules = {
    level: 'low',
    hours: null,
    cases: true,
    summaryAt: null,
    summaryOf: 'day',
    timeZone: 'UTC',
  };

  beforeAll(async () => {
    await insertDestination(
      db.pool,
      { id: crypto.randomUUID(), kind: 'webhook', summaryDay: null, now: new Date() },
      {
        name: 'one',
        settings: {},
        credentials: Buffer.alloc(40),
        host: 'example.org',
        language: 'es',
        rules,
        dashboardUrl: null,
        enabled: true,
      },
    );
  });
  const told = async (ip: string) => {
    const { rows } = await db.pool.query<{ title: string }>(
      `SELECT a.rule_title AS title FROM notices n JOIN alerts a ON a.id = n.subject_id
        WHERE a.entities->'ips' ? $1`,
      [ip],
    );
    return rows.map(({ title }) => title);
  };
  /** What a machine sends by itself. */
  const send = (lines: readonly string[]) =>
    request(app)
      .post('/api/ingest?source=linux_auth&host=bastion-01')
      .set('Authorization', `Bearer ${DEV_INGEST_TOKEN}`)
      .type('text/plain')
      .send(lines.join('\n'))
      .expect(200);

  it('is nobody else when it is of long ago, and everybody when it is of now', async () => {
    const [old, now, sent] = ['203.0.113.40', '203.0.113.41', '203.0.113.42'];
    expect((await upload(failures(12, THEN, old))).alertsCreated).toBe(1);
    expect(await told(old)).toEqual([]);
    expect((await upload(failures(12, Date.now() - 5 * MINUTE, now))).alertsCreated).toBe(1);
    expect(await told(now)).toEqual([BRUTE_FORCE]);
    // What a host kept while it had no network is of nobody who is looking.
    await send(failures(12, THEN, sent));
    expect(await told(sent)).toEqual([BRUTE_FORCE]);
  });

  // Each match goes to the alert of the one before it, up to one that nobody was told of: until
  // the review of 0.4.4 (R11) an attack that went on was told to nobody.
  it('is everybody, once, when an attack of long ago goes on now', async () => {
    const guesses = (ip: string, ...minutesAgo: number[]) =>
      minutesAgo.flatMap((ago) => failures(12, Date.now() - ago * MINUTE, ip));
    // In the file of before and the one of now, as the page sends them.
    const ip = '203.0.113.43';
    await upload(guesses(ip, 87, 75));
    expect(await told(ip)).toEqual([]);
    await upload(guesses(ip, 63, 51, 39));
    expect(await told(ip)).toEqual([BRUTE_FORCE]);
    // Whoever was told of it is not told again, whoever brings the next ones.
    await upload(guesses(ip, 27));
    await send(guesses(ip, 15, 3));
    expect(await told(ip)).toEqual([BRUTE_FORCE]);
    const alerts = await alertsOf(ip);
    expect(alerts).toHaveLength(1);
    expect(alerts[0]?.[2]).toBe(8);

    // And when it is the machine that brings what goes on.
    const other = '203.0.113.44';
    await upload(guesses(other, 87, 75));
    await upload(guesses(other, 63));
    expect(await told(other)).toEqual([]);
    await send(guesses(other, 51));
    expect(await told(other)).toEqual([BRUTE_FORCE]);
  });
});
