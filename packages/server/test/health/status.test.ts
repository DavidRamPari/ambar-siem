/**
 * How Ámbar itself is, through its API and on PostgreSQL (S46, ARCHITECTURE §7.7): what it takes
 * in, how long it needs, the room that is left, and each thing that can go wrong with it, which
 * is provoked here.
 */
import { randomBytes } from 'node:crypto';
import {
  DEFAULT_TENANT_ID,
  STATUS_PROBLEM_CODES,
  statusSchema,
  type Status,
  type StatusProblem,
} from '@centinela/shared';
import request from 'supertest';
import { v7 as uuidv7 } from 'uuid';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { DEV_INGEST_TOKEN } from '../../src/config.js';
import { createEventDay, dayName, startOfDay } from '../../src/db/event-days.js';
import type { CertificateDates } from '../../src/health/certificate.js';
import { createCollectorHeard } from '../../src/health/collector.js';
import { createHealth, type Health, type HealthOptions } from '../../src/health/index.js';
import { createRounds } from '../../src/health/rounds.js';
import {
  growthPerDay,
  insertSample,
  readHistory,
  signsNow,
  type Sample,
} from '../../src/health/store.js';
import type { DiskRoom } from '../../src/health/disk.js';
import { createTestApp, type TestAppOptions } from '../helpers/app.js';
import { createTestAccount } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { HOUR, MINUTE } from '../helpers/seed.js';

const GB = 1e9;
const DAY = 24 * HOUR;
const ROOMY: DiskRoom = { free: 80 * GB, total: 100 * GB };

let db: TestDatabase;
beforeEach(async () => {
  db = await createTestDatabase();
});
afterEach(() => db.cleanup());

/** A server whose clock and disk are of the test. */
function server(options: Omit<TestAppOptions, 'pool' | 'health'> = {}) {
  let clock = Date.now();
  let room: DiskRoom | null = ROOMY;
  const { app, deps } = createTestApp({
    pool: db.pool,
    ...options,
    health: { now: () => new Date(clock), readDisk: () => Promise.resolve(room) },
  });
  return {
    app,
    deps,
    /** The minutes that go by, each with its sample. */
    async wait(minutes: number, each?: () => Promise<unknown>) {
      for (let minute = 0; minute < minutes; minute += 1) {
        clock += MINUTE;
        await each?.();
        await deps.health.sampleOnce();
      }
    },
    disk(next: DiskRoom | null) {
      room = next;
    },
    async status(): Promise<Status> {
      const response = await request(app).get('/api/status').expect(200);
      return statusSchema.parse(response.body);
    },
    async problems(): Promise<StatusProblem[]> {
      return (await this.status()).problems;
    },
    send: (query: string, body: string, type = 'text/plain') =>
      request(app)
        .post(`/api/ingest?${query}`)
        .set('Authorization', `Bearer ${DEV_INGEST_TOKEN}`)
        .set('Content-Type', type)
        .send(body),
  };
}

const failed = (secondsAgo: number, user: string) =>
  `${new Date(Date.now() - secondsAgo * 1000).toISOString()} web-01 sshd[7]: Failed password for ${user} from 203.0.113.45 port 50000 ssh2`;
const AUTH = 'source=linux_auth&host=web-01';

describe('GET /api/status', () => {
  it('says what came in, how long it waited, the rules, the database and the disk', async () => {
    const ambar = server({ pipeline: { reorder: { windowMs: 0 } } });
    expect(await ambar.status()).toMatchObject({
      problems: [],
      ingest: { events: 0, rejected: 0, perMinute: 0, lastAt: null },
      detection: { delayMs: null, waiting: 0, windowMs: 10_000 },
      database: { perDay: null, keepDays: null, keepBytes: null },
      disk: { ...ROOMY, daysLeft: null },
    });
    await ambar.send(AUTH, [failed(3, 'ana'), failed(2, 'luis'), 'not a line'].join('\n'));
    await ambar.wait(2);
    const status = await ambar.status();
    expect(status.ingest).toMatchObject({ events: 2, rejected: 1 });
    // Two events in two minutes; the first look at the page was the third sample.
    expect(status.ingest.perMinute).toBeCloseTo(2 / 3, 5);
    expect(Date.parse(status.ingest.lastAt ?? '')).toBeGreaterThan(Date.now() - MINUTE);
    expect(status.detection.rules).toBeGreaterThan(1000);
    expect(status.detection.delayMs).toBeGreaterThanOrEqual(0);
    expect(status.detection.delayMs).toBeLessThan(MINUTE);
    expect(status.detection.busy).toBeGreaterThan(0);
    expect(status.detection.busy).toBeLessThan(1);
    expect(status.database.bytes).toBeGreaterThan(1e6);
    expect(status.memory).toBeGreaterThan(1e7);
    expect(status.hours.reduce((sum, { events }) => sum + events, 0)).toBe(2);
    expect(status.days).toHaveLength(1);
    expect(Date.parse(status.at)).toBeGreaterThanOrEqual(Date.parse(status.startedAt));
  });

  it('says what was done of what there is to do after installing it (S43)', async () => {
    const ambar = server({});
    const steps = async () => (await ambar.status()).steps;
    expect(await steps()).toEqual({
      host: false,
      notices: false,
      noticesAdded: false,
      retention: false,
      people: false,
    });
    // A file that somebody brings is not a machine that is watched.
    await request(ambar.app)
      .post(`/api/ingest/upload?${AUTH}`)
      .set('Content-Type', 'text/plain')
      .send(failed(60, 'ana'))
      .expect(200);
    expect((await steps()).host).toBe(false);
    expect((await ambar.status()).ingest.lastAt).not.toBeNull();
    await ambar.send(AUTH, failed(3, 'ana'));
    expect((await steps()).host).toBe(true);

    const eva = await createTestAccount(db.pool, { username: 'eva', role: 'viewer' });
    expect((await steps()).people).toBe(true);
    await db.pool.query('UPDATE accounts SET disabled_at = now() WHERE id = $1', [eva]);
    expect((await steps()).people).toBe(false);

    await db.pool.query(
      `INSERT INTO destinations (id, kind, name, settings, credentials, host, language, rules, enabled, created_at, updated_at)
       VALUES (gen_random_uuid(), 'webhook', 'one', '{}', decode(repeat('00', 40), 'hex'), 'example.org', 'en', '{}', false, now(), now())`,
    );
    expect(await steps()).toMatchObject({ noticesAdded: false, notices: false });
    // To have written where it is does not say that anything gets there (S54).
    await db.pool.query('UPDATE destinations SET enabled = true');
    expect(await steps()).toMatchObject({ noticesAdded: true, notices: false });
    await db.pool.query('UPDATE destinations SET worked_at = now()');
    expect(await steps()).toMatchObject({ noticesAdded: true, notices: true });

    const limited = server({ env: { EVENT_RETENTION_GB: '5' } });
    expect((await limited.status()).steps.retention).toBe(true);
  });

  it('says how much is kept', async () => {
    const ambar = server({ env: { EVENT_RETENTION_DAYS: '30', EVENT_RETENTION_GB: '50' } });
    expect((await ambar.status()).database).toMatchObject({ keepDays: 30, keepBytes: 50 * GB });
  });

  it('needs a session', async () => {
    const { app } = createTestApp({ pool: db.pool, signedIn: false });
    await request(app).get('/api/status').expect(401);
  });
});

describe('each thing that goes wrong is said', () => {
  it('alerts that the database does not take', async () => {
    let refuses = true;
    const ambar = server({
      pipeline: {
        reorder: { windowMs: 0 },
        alertSink: {
          upsert: () =>
            refuses
              ? Promise.reject(new Error('No space left on device'))
              : Promise.resolve({ created: [], updated: [] }),
        },
      },
    });
    const line = `${new Date().toISOString()} web-01 sudo[42]:   intern : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/intern ; USER=root ; COMMAND=/usr/bin/id`;
    await ambar.send(AUTH, line).expect(200);
    const [problem] = await ambar.problems();
    expect(problem).toMatchObject({ code: 'alerts_held' });
    refuses = false;
    await ambar.send(AUTH, failed(1, 'ana')).expect(200);
    expect(await ambar.problems()).toEqual([]);
  });

  it('a disk with little room', async () => {
    const ambar = server();
    await ambar.wait(1);
    ambar.disk({ free: 2 * GB, total: 100 * GB });
    await ambar.wait(1);
    const disk = { free: 2 * GB, total: 100 * GB, daysLeft: null };
    expect(await ambar.problems()).toEqual([{ code: 'disk_low', disk }]);
    expect((await ambar.status()).disk).toEqual(disk);
    // Nobody can say it any more: it is not a problem, and there is nothing to show.
    ambar.disk(null);
    await ambar.wait(1);
    expect(await ambar.problems()).toEqual([]);
    expect((await ambar.status()).disk).toBeNull();
  });

  it('senders that are told to wait, minute after minute', async () => {
    const ambar = server({ env: { RATE_LIMIT_INGEST_PER_MINUTE: '1' } });
    await ambar.send(AUTH, failed(1, 'ana')).expect(200);
    // One that sends without a token is told so too, and is not a sender.
    const refuse = async () => {
      await ambar.send(AUTH, failed(1, 'ana')).expect(429);
      await request(ambar.app).post(`/api/ingest?${AUTH}`).expect(401);
    };
    await ambar.wait(4, refuse);
    expect(await ambar.problems()).toEqual([]);
    await ambar.wait(1, refuse);
    expect(await ambar.problems()).toEqual([{ code: 'ingest_busy', refused: 5 }]);
    await ambar.wait(10);
    expect(await ambar.problems()).toEqual([]);
  });

  it('senders that find no place among the requests in progress', async () => {
    const ambar = server({ env: { INGEST_MAX_PENDING_PER_TOKEN: '1' } });
    const { pipeline } = ambar.deps;
    let open = () => {};
    const closed = new Promise<void>((resolve) => {
      open = resolve;
    });
    let arrived = () => {};
    const first = new Promise<void>((resolve) => {
      arrived = resolve;
    });
    ambar.deps.pipeline = {
      ...pipeline,
      async ingest(lines, ctx) {
        arrived();
        await closed;
        return pipeline.ingest(lines, ctx);
      },
    };
    const slow = ambar.send(AUTH, failed(1, 'ana')).expect(200);
    const answered = slow.then(() => undefined);
    await first;
    await ambar.wait(5, () => ambar.send(AUTH, failed(1, 'ana')).expect(429));
    open();
    await answered;
    expect(await ambar.problems()).toEqual([{ code: 'ingest_busy', refused: 5 }]);
  });

  it('a host most of whose lines nobody can read, with the reason', async () => {
    const ambar = server();
    await ambar.wait(1);
    const odd = Array.from({ length: 25 }, (_, i) => `{"status":200,"n":${i}}`).join('\n');
    await ambar.send('source=nginx_access&host=web-02', odd).expect(200);
    await ambar.send(AUTH, failed(1, 'ana')).expect(200);
    await ambar.wait(1);
    expect(await ambar.problems()).toEqual([
      {
        code: 'lines_unread',
        hosts: [
          {
            host: 'web-02',
            source: 'nginx_access',
            unread: 25,
            lines: 25,
            reason: 'not an access log line',
          },
        ],
        more: 0,
      },
    ]);
  });

  it('a body that is not what it says: its lines are lost too', async () => {
    const ambar = server();
    await ambar.wait(1);
    const lines = Array.from({ length: 30 }, () => '[1, 2').join('\n');
    const answer = await ambar.send(AUTH, lines, 'application/x-ndjson').expect(200);
    expect(answer.body).toMatchObject({ accepted: 0, rejected: 30 });
    await ambar.wait(1);
    const [problem] = await ambar.problems();
    expect(problem).toMatchObject({
      code: 'lines_unread',
      hosts: [{ host: 'web-01', unread: 30, lines: 30, reason: 'invalid NDJSON line' }],
    });
    expect((await ambar.status()).ingest.rejected).toBe(30);
  });

  it('a host whose clock is in another time zone', async () => {
    const ambar = server();
    // The hour of Lima, sent as if it were that of London.
    await ambar.send(AUTH, failed(5 * 3600, 'ana')).expect(200);
    await ambar.wait(1);
    const [problem] = await ambar.problems();
    expect(problem).toMatchObject({
      code: 'hosts_late',
      hosts: [{ host: 'web-01', source: 'linux_auth' }],
    });
    const [late] = problem?.code === 'hosts_late' ? problem.hosts : [];
    expect(late?.lagSeconds).toBeGreaterThanOrEqual(5 * 3600);
    expect(late?.lagSeconds).toBeLessThan(5 * 3600 + 60);
    await ambar.send(AUTH, failed(1, 'ana')).expect(200);
    await ambar.wait(1);
    expect(await ambar.problems()).toEqual([]);
  });

  it('not a file that somebody uploads', async () => {
    const ambar = server();
    await ambar.wait(1);
    const odd = Array.from({ length: 50 }, () => 'nothing').join('\n');
    await request(ambar.app)
      .post(`/api/ingest/upload?${AUTH}`)
      .set('Content-Type', 'text/plain')
      .send(odd)
      .expect(200);
    await ambar.wait(1);
    expect(await ambar.problems()).toEqual([]);
  });

  it('hosts that went silent, connectors and destinations that fail', async () => {
    const ambar = server({ env: { CONNECTOR_SECRET_KEY: randomBytes(32).toString('base64') } });
    const long = new Date(Date.now() - 2 * DAY);
    const stream = (host: string, at: Date) =>
      db.pool.query(
        `INSERT INTO ingest_streams (id, tenant_id, kind, source, host, first_seen_at, last_seen_at,
                                     accepted)
         VALUES ($1, $2, 'token', 'linux_auth', $3, $4, $4, 1)`,
        [uuidv7(), DEFAULT_TENANT_ID, host, at],
      );
    await stream('db-01', long);
    await stream('db-02', long);
    await stream('web-01', new Date());
    const connector = (name: string, failures: number, enabled: boolean, last: Date) =>
      db.pool.query(
        `INSERT INTO connectors (tenant_id, id, kind, name, settings, credentials, enabled,
                                 failures, last_success_at)
         VALUES ($1, $2, 'm365', $3, '{}', $4, $5, $6, $7)`,
        [DEFAULT_TENANT_ID, uuidv7(), name, Buffer.alloc(40), enabled, failures, last],
      );
    await connector('office', 4, true, long);
    // One that failed once, a moment ago, may work the next time.
    await connector('branch', 1, true, new Date());
    await connector('old', 9, false, long);
    const destination = (name: string, since: Date | null, code = 'gone', worked = true) =>
      db.pool.query(
        `INSERT INTO destinations (tenant_id, id, kind, name, settings, credentials, host,
                                   language, rules, enabled, failing_since, error_code, error_at,
                                   worked_at, created_at, updated_at)
         VALUES ($1, $2, 'slack', $3, '{}', $4, 'hooks.slack.com', 'en', $5, true,
                 $6::timestamptz, CASE WHEN $6 IS NULL THEN NULL ELSE $7 END, $6::timestamptz,
                 CASE WHEN $8 THEN now() END, now(), now())`,
        [
          DEFAULT_TENANT_ID,
          uuidv7(),
          name,
          Buffer.alloc(40),
          { level: 'high', hours: null, cases: false, summaryAt: null, timeZone: 'UTC' },
          since,
          code,
          worked,
        ],
      );
    await destination('IT channel', long);
    await destination('Boss', null);
    // Nobody is told of the next alert, and waiting does not change it: it is said at once (S54).
    await destination('Night', new Date());
    await destination('Mailbox', new Date(), 'unreachable', false);
    // One that worked and is busy now may take it the next time.
    await destination('Tickets', new Date(), 'busy');
    await destination('Phone', new Date(Date.now() - 3 * 60_000), 'unreachable');
    expect(await ambar.problems()).toEqual([
      { code: 'hosts_silent', hosts: 2 },
      { code: 'connectors_failing', names: ['office'] },
      {
        code: 'notices_stuck',
        names: expect.arrayContaining(['IT channel', 'Mailbox', 'Night', 'Phone']) as string[],
      },
    ]);
  });

  it('a connector that has no key to read its source with', async () => {
    const ambar = server();
    await db.pool.query(
      `INSERT INTO connectors (tenant_id, id, kind, name, settings, credentials, created_at)
       VALUES ($1, $2, 'm365', 'office', '{}', $3, now() - interval '1 hour')`,
      [DEFAULT_TENANT_ID, uuidv7(), Buffer.alloc(40)],
    );
    expect(await ambar.problems()).toEqual([{ code: 'connectors_failing', names: ['office'] }]);
    // An alert comes of it when it lasts (S58).
    await ambar.wait(1);
    const signs = await signsNow(db.pool, new Date(Date.now() + 2 * MINUTE));
    expect(signs.map(({ sign }) => sign)).toEqual(['connectors_failing']);
  });

  it('copies that are not good, or that nobody takes any more (S45)', async () => {
    const ambar = server({});
    const copy = (name: string, hoursAgo: number, problem: string | null, events: number) =>
      db.pool.query(
        `INSERT INTO backups (name, folder, started_at, finished_at, problem, bytes, events, days, tried_days)
         VALUES ($1, '/copies', now() - make_interval(hours => $2), now(), $3, 4096, $4, 1, 1)`,
        [name, hoursAgo, problem, events],
      );
    // Where nobody takes them nothing broke.
    expect((await ambar.status()).copy).toBeNull();
    expect(await ambar.problems()).toEqual([]);

    await copy('20261222T080000Z', 50, null, 7);
    const status = await ambar.status();
    expect(status.copy).toMatchObject({ events: 7, bytes: 4096 });
    expect(status.problems).toEqual([
      { code: 'copies_failing', why: null, goodAt: status.copy?.at },
    ]);
    await copy('20261224T080000Z', 2, null, 9);
    expect(await ambar.problems()).toEqual([]);
    await copy('20261225T080000Z', 1, 'trial', 9);
    const { copy: good, problems } = await ambar.status();
    // The last good one is what is told, and what there is to bring back.
    expect(good).toMatchObject({ events: 9 });
    expect(problems).toEqual([{ code: 'copies_failing', why: 'trial', goodAt: good?.at }]);
    await db.pool.query('DELETE FROM backups');
  });

  it('an archive that does not work, once it is not only a moment', async () => {
    const ambar = server();
    let clock = Date.now();
    const since = new Date(clock);
    const health = healthOf(ambar.deps, {
      now: () => new Date(clock),
      archive: { failingSince: () => since, askedDays: () => Promise.resolve([]) },
    });
    expect((await health.read()).problems).toEqual([]);
    clock += 10 * MINUTE;
    expect((await health.read()).problems).toEqual([
      { code: 'archive_stuck', since: since.toISOString() },
    ]);
  });

  it('a part of the server that stopped, though nothing fails (S58)', async () => {
    const { deps } = server();
    let clock = Date.now();
    const now = () => new Date(clock);
    const rounds = createRounds(now);
    rounds.begin('monitors');
    rounds.begin('notices');
    const health = healthOf(deps, { now, rounds, intervalMs: 3_600_000 });
    // The first sample is taken when it starts.
    health.start();
    await health.sampleOnce();
    const since = now().toISOString();
    clock += 5 * MINUTE;
    rounds.done('monitors');
    expect((await health.read()).problems).toEqual([]);
    clock += 1;
    expect((await health.read()).problems).toEqual([
      {
        code: 'work_stopped',
        works: [
          { work: 'notices', since },
          { work: 'samples', since },
        ],
      },
    ]);
    // A round that ends, late, is one.
    rounds.done('notices');
    await health.sampleOnce();
    expect((await health.read()).problems).toEqual([]);
    await health.stop();
  });

  it('the certificate that hosts and browsers see, when it is about to end (S58)', async () => {
    const { deps } = server();
    let clock = Date.now();
    const at = (days: number) => new Date(clock + days * DAY);
    let shown: CertificateDates | null = { from: at(-70), to: at(20) };
    let asked = 0;
    const health = healthOf(deps, {
      now: () => new Date(clock),
      certificate: { host: 'proxy', port: 443, name: 'siem.company.lan' },
      readDates: () => {
        asked += 1;
        return Promise.resolve(shown);
      },
    });
    const said = async () => (await health.read()).problems;
    await health.sampleOnce();
    // The proxy starts after the server: its name was asked for outside of Docker until then.
    expect(asked).toBe(0);
    await health.sampleOnce();
    expect(asked).toBe(1);
    expect(await said()).toEqual([]);
    const ends = shown.to.toISOString();
    clock += 6 * DAY;
    expect(await said()).toEqual([{ code: 'certificate_ending', endsAt: ends }]);
    // While who has it does not answer, it is the one that it showed; and then it is another one.
    shown = null;
    for (let i = 0; i < 10; i += 1) await health.sampleOnce();
    expect(await said()).toEqual([{ code: 'certificate_ending', endsAt: ends }]);
    expect(await health.metrics()).toContain(
      `centinela_certificate_end_timestamp_seconds ${Date.parse(ends) / 1000}`,
    );
    expect((await signsNow(db.pool, new Date(clock))).map(({ sign }) => sign)).toEqual([
      'certificate_ending',
    ]);
    shown = { from: at(0), to: at(90) };
    for (let i = 0; i < 10; i += 1) await health.sampleOnce();
    expect(await said()).toEqual([]);
  });

  it('nobody who takes what the devices send by syslog (S65)', async () => {
    const { deps } = server();
    let clock = Date.now();
    const now = () => new Date(clock);
    const collector = createCollectorHeard({ on: true, now });
    const health = healthOf(deps, { now, collector });
    const said = async () => (await health.read()).problems;
    const start = now().toISOString();
    clock += 10 * MINUTE;
    // Without devices nobody sends anything.
    await health.sampleOnce();
    expect(await said()).toEqual([]);
    await db.pool.query(
      `INSERT INTO devices (name, address, kind, timezone, created_by)
       VALUES ('fw-01', '10.20.0.1', 'fortigate', 'UTC', 'ana')`,
    );
    clock += MINUTE;
    await health.sampleOnce();
    expect(await said()).toEqual([{ code: 'collector_away', since: start }]);
    expect((await signsNow(db.pool, now())).map(({ sign }) => sign)).toEqual(['collector_away']);
    collector.heard({ refused: [] });
    expect(await said()).toEqual([]);
    // Whoever starts it again is not a problem, and an installation without one has none.
    const last = now().toISOString();
    clock += 3 * MINUTE - 1;
    expect(await said()).toEqual([]);
    clock += 1;
    expect(await said()).toEqual([{ code: 'collector_away', since: last }]);
    const without = healthOf(deps, { now, collector: createCollectorHeard({ on: false, now }) });
    clock += 10 * MINUTE;
    expect((await without.read()).problems).toEqual([]);
  });

  it('a secret of before that somebody left in the configuration (S56)', async () => {
    const { deps } = server();
    const names = ['SESSION_SECRET_PREVIOUS'];
    expect((await healthOf(deps, { secretsBefore: names }).read()).problems).toEqual([
      { code: 'secret_before', names },
    ]);
    expect((await healthOf(deps, { secretsBefore: [] }).read()).problems).toEqual([]);
  });
});

function healthOf(
  deps: ReturnType<typeof createTestApp>['deps'],
  options: Partial<HealthOptions>,
): Health {
  return createHealth({
    pool: db.pool,
    pipeline: deps.pipeline,
    rules: deps.rules,
    archive: deps.archive,
    records: deps.records,
    room: deps.room,
    reserveBytes: deps.config.room.reserveBytes,
    retention: deps.config.retention,
    reorderWindowMs: 0,
    diskPath: '/',
    log: deps.logger,
    readDisk: () => Promise.resolve(ROOMY),
    ...options,
  });
}

const sampleAt = (at: Date, more: Partial<Sample> = {}): Sample => ({
  at,
  events: 0,
  rejected: 0,
  refused: 0,
  evaluated: 0,
  busyMs: 0,
  rulesMs: 0,
  longestWaitMs: null,
  waiting: 0,
  heldAlerts: 0,
  databaseBytes: GB,
  disk: ROOMY,
  memoryBytes: 1e8,
  signs: [],
  ...more,
});

describe('what is written down each minute', () => {
  const NOW = new Date('2026-12-25T12:04:00.000Z');
  const ago = (ms: number) => new Date(NOW.getTime() - ms);

  it('makes the last day, in pieces of ten minutes, and the size at the end of each day', async () => {
    const add = (ms: number, more: Partial<Sample>) =>
      insertSample(db.pool, sampleAt(ago(ms), more));
    await add(DAY, { events: 1000, busyMs: 60_000 });
    await add(DAY - MINUTE, { events: 5, rejected: 1, longestWaitMs: 900 });
    await add(5 * MINUTE, { events: 40, longestWaitMs: 7000, busyMs: 30_000 });
    await add(4 * MINUTE, { events: 10, longestWaitMs: 400, busyMs: 9000 });
    await add(0, { events: 2, busyMs: 6000 });
    await add(3 * DAY, { databaseBytes: 3 * GB });
    await add(3 * DAY + HOUR, { databaseBytes: 2 * GB });
    // Not yet, by this clock.
    await add(-MINUTE, { events: 9999 });
    const history = await readHistory(db.pool, NOW);
    expect(history).toMatchObject({ events: 57, rejected: 1, busy: 0.25, delayMs: 400 });
    expect(history.perMinute).toBe(6);
    expect(history.hours).toEqual([
      { at: '2026-12-24T12:00:00.000Z', events: 5, delayMs: 900 },
      { at: '2026-12-25T11:50:00.000Z', events: 40, delayMs: 7000 },
      { at: '2026-12-25T12:00:00.000Z', events: 12, delayMs: 400 },
    ]);
    expect(history.days).toEqual([
      { day: '2026-12-22', bytes: 3 * GB },
      { day: '2026-12-24', bytes: GB },
      { day: '2026-12-25', bytes: GB },
    ]);
  });

  it('says what the database grows in a day, once there is a day to say it from', async () => {
    const add = (ms: number, bytes: number) =>
      insertSample(db.pool, sampleAt(ago(ms), { databaseBytes: bytes }));
    expect(await growthPerDay(db.pool, NOW)).toBeNull();
    await add(DAY - MINUTE, 10 * GB);
    await add(0, 12 * GB);
    expect(await growthPerDay(db.pool, NOW)).toBeNull();
    await add(4 * DAY, 4 * GB);
    expect(await growthPerDay(db.pool, NOW)).toBe(2 * GB);
    // What it was more than a week ago does not count.
    await add(8 * DAY, 0);
    expect(await growthPerDay(db.pool, NOW)).toBe(2 * GB);
  });

  it('leaves after 35 days', async () => {
    const ambar = server();
    await insertSample(db.pool, sampleAt(new Date(Date.now() - 36 * DAY)));
    await insertSample(db.pool, sampleAt(new Date(Date.now() - 34 * DAY)));
    // A clock that was wrong for a while.
    await insertSample(db.pool, sampleAt(new Date(Date.now() + 90 * DAY)));
    await ambar.deps.health.sampleOnce();
    const { rows } = await db.pool.query<{ samples: number }>(
      'SELECT count(*)::int AS samples FROM health_samples',
    );
    expect(rows).toEqual([{ samples: 2 }]);
  });

  it('knows that a database that keeps a month stops growing after it', async () => {
    const env = { EVENT_RETENTION_DAYS: '10' };
    // A gigabyte a day, and room for five: seven days are missing, or none.
    const grow = async (askedDays: string[]) => {
      const { deps } = createTestApp({ pool: db.pool, env });
      const at = new Date();
      await db.pool.query('TRUNCATE health_samples');
      const bytes = Number(
        (
          await db.pool.query<{ bytes: string }>(
            'SELECT pg_database_size(current_database()) AS bytes',
          )
        ).rows[0]?.bytes,
      );
      await insertSample(
        db.pool,
        sampleAt(new Date(at.getTime() - 2 * DAY), { databaseBytes: bytes - 2 * GB }),
      );
      await insertSample(db.pool, sampleAt(at, { databaseBytes: bytes }));
      const health = healthOf(deps, {
        now: () => at,
        readDisk: () => Promise.resolve({ free: 5.5 * GB, total: 100 * GB }),
        archive: {
          failingSince: () => null,
          askedDays: () =>
            Promise.resolve(askedDays.map((day) => ({ day, until: null, events: 0 }))),
        },
      });
      return (await health.read()).disk?.daysLeft;
    };
    const today = startOfDay(Date.now());
    for (let ago = 0; ago < 3; ago += 1) await createEventDay(db.pool, today - ago * DAY);
    expect(await grow([])).toBe(5);
    for (let ago = 3; ago < 6; ago += 1) await createEventDay(db.pool, today - ago * DAY);
    expect(await grow([])).toBeNull();
    // Some of them are only here because somebody brought them back.
    expect(await grow([3, 4, 5].map((ago) => dayName(today - ago * DAY)))).toBe(5);
  });

  it('waits for the database, and what was counted meanwhile is not lost', async () => {
    const ambar = server();
    await ambar.wait(1);
    await ambar.send(AUTH, failed(1, 'ana')).expect(200);
    await db.pool.query('ALTER TABLE ingest_streams RENAME TO away');
    await expect(ambar.wait(1)).rejects.toThrow();
    await db.pool.query('ALTER TABLE away RENAME TO ingest_streams');
    await ambar.wait(1);
    expect((await ambar.status()).ingest.events).toBe(1);
  });
});

describe('GET /api/metrics', () => {
  const TOKEN = 'metrics-token-of-the-tests';
  const ask = (app: ReturnType<typeof server>['app']) => request(app).get('/api/metrics');

  it('says that there are none without a token in the configuration', async () => {
    const { app } = createTestApp({ pool: db.pool, signedIn: false });
    const answer = await request(app).get('/api/metrics').expect(404);
    expect((answer.body as { detail: string }).detail).toContain('METRICS_TOKEN');
  });

  it('gives them to who has it, and to nobody else', async () => {
    const ambar = server({
      env: { METRICS_TOKEN: TOKEN, RATE_LIMIT_AUTH_PER_MINUTE: '3' },
      signedIn: false,
      pipeline: { reorder: { windowMs: 0 } },
    });
    await ambar.send(AUTH, [failed(3, 'ana'), 'not a line'].join('\n')).expect(200);
    ambar.disk({ free: GB, total: 100 * GB });
    const answer = await ask(ambar.app).set('Authorization', `Bearer ${TOKEN}`).expect(200);
    expect(answer.headers['content-type']).toBe('text/plain; version=0.0.4; charset=utf-8');
    const lines = answer.text.split('\n');
    expect(lines).toContain('centinela_events_total 1');
    expect(lines).toContain('centinela_lines_rejected_total 1');
    expect(lines).toContain('centinela_events_evaluated_total 1');
    expect(lines).toContain('centinela_hosts{status="ok"} 1');
    expect(lines).toContain('centinela_disk_free_bytes 1000000000');
    expect(lines).toContain('centinela_problem{code="disk_low"} 1');
    for (const code of STATUS_PROBLEM_CODES) {
      if (code !== 'disk_low') expect(lines).toContain(`centinela_problem{code="${code}"} 0`);
    }
    // Every metric is told once, and has what it is before it.
    const names = lines
      .filter((line) => line.startsWith('# TYPE '))
      .map((line) => line.split(' ')[2]);
    expect(new Set(names).size).toBe(names.length);

    await ask(ambar.app).expect(401);
    const wrong = await ask(ambar.app).set('Authorization', `Bearer ${DEV_INGEST_TOKEN}`);
    expect(wrong.status).toBe(401);
    expect(wrong.headers['www-authenticate']).toBe('Bearer realm="centinela-metrics"');
    await ask(ambar.app).set('Authorization', 'Bearer x').expect(401);
    // Whoever guesses is stopped, also with the right one.
    await ask(ambar.app).set('Authorization', `Bearer ${TOKEN}`).expect(429);
  });

  it('says that there is no database, with what it knows without one', async () => {
    const ambar = server({ env: { METRICS_TOKEN: TOKEN }, signedIn: false });
    await ambar.send(AUTH, failed(3, 'ana')).expect(200);
    const read = async () =>
      (await ask(ambar.app).set('Authorization', `Bearer ${TOKEN}`).expect(200)).text.split('\n');
    expect(await read()).toContain('centinela_database_up 1');
    const query = db.pool.query.bind(db.pool);
    db.pool.query = () => Promise.reject(new Error('Connection terminated unexpectedly'));
    try {
      const lines = await read();
      expect(lines).toContain('centinela_database_up 0');
      expect(lines).toContain('centinela_events_total 1');
      expect(lines).toContain(`centinela_disk_free_bytes ${ROOMY.free}`);
      expect(lines.filter((line) => line.includes('centinela_problem'))).toEqual([]);
    } finally {
      db.pool.query = query;
    }
  });
});
