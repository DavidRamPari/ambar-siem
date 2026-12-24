import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  archiveResponseSchema,
  auditPageSchema,
  MAX_RESTORE_DAYS,
  problemSchema,
  type ArchivedDay,
} from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createEventDay, DAY_MS, dayName, startOfDay } from '../../src/db/event-days.js';
import { createEventStore } from '../../src/db/events-write.js';
import { createLogger } from '../../src/logger.js';
import { createRetentionRunner } from '../../src/retention.js';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { testEvent } from '../helpers/seed.js';

const today = startOfDay(Date.now());
const daysAgo = (n: number) => today - n * DAY_MS;
const nameOf = (n: number) => dayName(daysAgo(n));

describe('/api/archive', () => {
  let db: TestDatabase;
  let dir: string;
  let app: ReturnType<typeof createTestApp>['app'];
  let deps: ReturnType<typeof createTestApp>['deps'];
  let plain: ReturnType<typeof createTestApp>['app'];
  beforeAll(async () => {
    db = await createTestDatabase();
    dir = await mkdtemp(join(tmpdir(), 'archive-'));
    ({ app, deps } = createTestApp({ pool: db.pool, env: { EVENT_ARCHIVE_DIR: dir } }));
    ({ app: plain } = createTestApp({ pool: db.pool }));

    // Two days that left, in a server that has run for a while.
    for (const n of [31, 30, 3, 2, 1, 0]) await createEventDay(db.pool, daysAgo(n));
    const ts = (n: number) => new Date(daysAgo(n) + 1000).toISOString();
    const events = [31, 30, 30, 1].map((n) => testEvent({ ts: ts(n) }));
    await createEventStore(db.pool).insertMany(events);
    await createRetentionRunner({
      pool: db.pool,
      policy: { days: 10, maxBytes: null },
      archive: deps.archive,
      log: createLogger(deps.config),
    }).runOnce();
  });
  afterAll(async () => {
    await deps.archive.stop();
    await db.cleanup();
    await rm(dir, { recursive: true, force: true });
  });
  beforeEach(async () => {
    await db.pool.query('TRUNCATE audit_log');
  });

  const read = async (query: Record<string, string> = {}): Promise<ArchivedDay[]> => {
    const answer = await request(app).get('/api/archive').query(query).expect(200);
    return archiveResponseSchema.parse(answer.body).days;
  };
  const audit = async () =>
    auditPageSchema.parse((await request(app).get('/api/audit').expect(200)).body).items;

  it('says which days left, all of them or those of a range', async () => {
    expect(await read()).toMatchObject([
      { day: nameOf(31), events: 1, state: 'archived', until: null, problem: null },
      { day: nameOf(30), events: 2, state: 'archived', until: null, problem: null },
    ]);
    expect(await read({ from: nameOf(30) })).toHaveLength(1);
    expect(await read({ to: nameOf(31) })).toHaveLength(1);
    expect(await read({ from: nameOf(29), to: nameOf(20) })).toEqual([]);
    await request(app)
      .get('/api/archive')
      .query({ from: nameOf(20), to: nameOf(29) })
      .expect(400);
    await request(app).get('/api/archive').query({ from: '2026-02-30' }).expect(400);
  });

  it('answers 400 for a day that PostgreSQL has no name for (S18-S31 review)', async () => {
    await request(app).get('/api/archive').query({ from: '0000-01-01' }).expect(400);
    const range = { from: '0000-01-01', to: '0000-12-31' };
    await request(app)
      .post('/api/archive/restore')
      .send({ ...range, keepDays: 7 })
      .expect(400);
    await request(app).post('/api/archive/release').send(range).expect(400);
  });

  it('brings back the days of a range and lets them go, and the audit log has who did it', async () => {
    const range = { from: nameOf(30), to: nameOf(30) };
    const answer = await request(app)
      .post('/api/archive/restore')
      .send({ ...range, keepDays: 3 })
      .expect(202);
    expect(archiveResponseSchema.parse(answer.body)).toMatchObject({
      enabled: true,
      problem: null,
      days: [{ day: nameOf(30) }],
    });
    const [back] = await vi.waitFor(async () => {
      const days = await read(range);
      expect(days).toMatchObject([{ state: 'restored' }]);
      return days;
    }, 10_000);
    const left = Date.parse(back?.until ?? '') - Date.now();
    expect(left / DAY_MS).toBeCloseTo(3, 1);
    const found = await request(app)
      .get('/api/events')
      .query({ from: new Date(daysAgo(40)).toISOString(), to: new Date(daysAgo(20)).toISOString() })
      .expect(200);
    expect(found.body).toMatchObject({ items: [{}, {}] });

    const released = await request(app).post('/api/archive/release').send(range).expect(200);
    const [leaving] = archiveResponseSchema.parse(released.body).days;
    expect(Date.parse(leaving?.until ?? '')).toBeLessThanOrEqual(Date.now());
    expect(await audit()).toMatchObject([
      { action: 'events.release', actor: TEST_USERNAME, details: { ...range, days: 1 } },
      {
        action: 'events.restore',
        actor: TEST_USERNAME,
        details: { ...range, days: 1, keepDays: 3 },
      },
    ]);
  }, 20_000);

  it('refuses what it cannot do, and says why', async () => {
    const restore = (body: object) => request(app).post('/api/archive/restore').send(body);
    const detail = (body: unknown) => problemSchema.parse(body).detail;
    const none = await restore({ from: nameOf(9), to: nameOf(5), keepDays: 7 }).expect(404);
    expect(detail(none.body)).toBe('No day of that range is in the archive');
    for (const body of [
      {},
      { from: nameOf(30), to: nameOf(30) },
      { from: nameOf(30), to: nameOf(31), keepDays: 7 },
      { from: nameOf(30), to: nameOf(30), keepDays: 0 },
      { from: nameOf(30), to: nameOf(30), keepDays: 366 },
      { from: nameOf(MAX_RESTORE_DAYS), to: nameOf(0), keepDays: 7 },
      { from: nameOf(30), to: nameOf(30), keepDays: 7, dir: '/etc' },
      { from: '../../etc/passwd', to: nameOf(30), keepDays: 7 },
    ]) {
      await restore(body).expect(400);
    }
    await request(app)
      .post('/api/archive/release')
      .send({ from: nameOf(30) })
      .expect(400);
    // What is not there is let go without a word.
    await request(app)
      .post('/api/archive/release')
      .send({ from: nameOf(9), to: nameOf(5) })
      .expect(200);
    expect(await audit()).toEqual([]);
  });

  it('keeps what it had to say when the server has no folder any more', async () => {
    const answer = await request(plain).get('/api/archive').expect(200);
    expect(archiveResponseSchema.parse(answer.body)).toMatchObject({
      enabled: false,
      problem: null,
    });
    const asked = { from: nameOf(31), to: nameOf(31), keepDays: 7 };
    const refused = await request(plain).post('/api/archive/restore').send(asked).expect(409);
    expect(problemSchema.parse(refused.body).detail).toBe('The server keeps no archive');
  });

  it('is for whoever signed in', async () => {
    const { app: open } = createTestApp({ pool: db.pool, signedIn: false });
    await request(open).get('/api/archive').expect(401);
    await request(open).post('/api/archive/restore').send({}).expect(401);
    await request(open).post('/api/archive/release').send({}).expect(401);
  });
});
