/** What keeps the disk from filling with events (S41, ARCHITECTURE §7.7). */
import {
  archiveResponseSchema,
  ingestTokenCreatedSchema,
  problemSchema,
  statusSchema,
  type StatusProblem,
} from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEV_INGEST_TOKEN } from '../../src/config.js';
import { putAside } from '../../src/db/set-aside.js';
import type { DiskRoom } from '../../src/health/disk.js';
import { createRoom, type RoomOptions } from '../../src/health/room.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const GB = 1e9;
const HOUR = 60 * 60_000;

function roomOf(options: Partial<RoomOptions> = {}) {
  let clock = Date.parse('2026-12-25T10:00:00.000Z');
  let disk: DiskRoom | null = { free: 50 * GB, total: 100 * GB };
  let reads = 0;
  const room = createRoom({
    path: '/',
    reserveBytes: GB,
    tokenBytesPerDay: 1_000,
    now: () => new Date(clock),
    readDisk: () => {
      reads += 1;
      return Promise.resolve(disk);
    },
    ...options,
  });
  return {
    room,
    wait: (ms: number) => (clock += ms),
    disk: (free: number | null) => (disk = free === null ? null : { free, total: 100 * GB }),
    reads: () => reads,
  };
}

describe('the room of the disk', () => {
  it('is over when only the part that is not for events is left', async () => {
    const { room, wait, disk } = roomOf();
    expect(await room.isFull()).toBe(false);
    disk(GB - 1);
    wait(5_000);
    expect(await room.isFull()).toBe(true);
    disk(GB);
    wait(5_000);
    expect(await room.isFull()).toBe(false);
  });

  it('is not read for each request', async () => {
    const { room, wait, reads } = roomOf();
    await Promise.all(Array.from({ length: 20 }, () => room.isFull()));
    expect(reads()).toBe(1);
    wait(4_999);
    await room.isFull();
    expect(reads()).toBe(1);
    // A clock that somebody turned back does not leave it with what it knew then.
    wait(-HOUR);
    await room.isFull();
    expect(reads()).toBe(2);
  });

  it('is never over where nobody can say it, nor without a reserve', async () => {
    const unknown = roomOf();
    unknown.disk(null);
    expect(await unknown.room.isFull()).toBe(false);
    const none = roomOf({ reserveBytes: 0 });
    none.disk(0);
    expect(await none.room.isFull()).toBe(false);
  });
});

describe('what a token brings in a day', () => {
  it('has a limit until the day ends', () => {
    const { room, wait } = roomOf();
    room.add('one', 999);
    room.add('other', 10);
    expect(room.wait('one')).toBe(0);
    room.add('one', 1);
    // 14 hours are left, and it asks again each hour.
    expect(room.wait('one')).toBe(3_600);
    expect(room.wait('other')).toBe(0);
    expect(room.spent()).toEqual(['one']);
    wait(13.5 * HOUR);
    expect(room.wait('one')).toBe(1_800);
    wait(0.5 * HOUR);
    expect(room.wait('one')).toBe(0);
    expect(room.spent()).toEqual([]);
  });

  it('has none when nobody asks for it', () => {
    const { room } = roomOf({ tokenBytesPerDay: null });
    room.add('one', Number.MAX_SAFE_INTEGER);
    expect(room.wait('one')).toBe(0);
  });
});

describe('without room', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  const line = (n: number) =>
    `${new Date().toISOString()} web-01 sshd[1]: Failed password for root from 203.0.113.${n} port 4000 ssh2`;
  function server(options: Partial<RoomOptions>, disk: DiskRoom | null = null) {
    const { app, deps } = createTestApp({
      pool: db.pool,
      room: options,
      health: { readDisk: () => Promise.resolve(disk) },
    });
    return {
      app,
      send: (token = DEV_INGEST_TOKEN, body = line(1)) =>
        request(app)
          .post('/api/ingest?source=linux_auth')
          .set('Authorization', `Bearer ${token}`)
          .type('text/plain')
          .send(body),
      async problems(): Promise<StatusProblem[]> {
        await deps.health.sampleOnce();
        const res = await request(app).get('/api/status').expect(200);
        return statusSchema.parse(res.body).problems;
      },
      signs: async () => {
        const { rows } = await db.pool.query<{ signs: string[] }>(
          'SELECT signs FROM health_samples ORDER BY at DESC LIMIT 1',
        );
        return rows[0]?.signs;
      },
    };
  }
  const events = async () => {
    const { rows } = await db.pool.query<{ n: number }>('SELECT count(*)::int AS n FROM events');
    return rows[0]?.n;
  };

  it('no event is taken, whoever sends it, and those who send are told when to come back', async () => {
    const disk = { free: 0.9 * GB, total: 100 * GB };
    const ambar = server({ readDisk: () => Promise.resolve(disk) }, disk);
    const before = await events();
    const res = await ambar.send().expect(503);
    expect(res.headers['retry-after']).toBe('60');
    expect(problemSchema.parse(res.body).detail).toMatch(/no room left in the disk/);
    await request(ambar.app)
      .post('/api/ingest/upload?source=linux_auth')
      .type('text/plain')
      .send(line(1))
      .expect(503);
    expect(await events()).toBe(before);
    // It is one problem, and not also that there is little left.
    expect(await ambar.problems()).toEqual([
      { code: 'disk_full', disk: { ...disk, daysLeft: null } },
    ]);
    expect(await ambar.signs()).toEqual(['disk_full']);
    // What says who sends too much, and the alerts that there are, go on.
    await request(ambar.app).get('/api/alerts').expect(200);
  });

  it('no day comes back from the archive', async () => {
    const { app } = createTestApp({
      pool: db.pool,
      env: { EVENT_ARCHIVE_DIR: '/tmp' },
      room: { readDisk: () => Promise.resolve({ free: 0, total: GB }) },
    });
    const range = { from: '2026-12-01', to: '2026-12-02' };
    await request(app)
      .post('/api/archive/restore')
      .send({ ...range, keepDays: 7 })
      .expect(503);
    const list = await request(app).get('/api/archive?from=2026-12-01&to=2026-12-02').expect(200);
    expect(archiveResponseSchema.parse(list.body).days).toEqual([]);
  });

  it('what left the server stuck is said, with the log that it was of', async () => {
    const ambar = server({});
    const now = new Date();
    const line = {
      what: 'line',
      source: 'caddy_access',
      length: 1,
      digest: 'x',
      sample: '{',
    } as const;
    const ago = (minutes: number) => new Date(now.getTime() - minutes * 60_000);
    // One of two days ago is over.
    await putAside(db.pool, { ...line, host: 'web-09' }, '0.0.1', ago(2 * 24 * 60));
    await putAside(db.pool, { ...line, host: 'web-01' }, '0.0.1', ago(5 * 60));
    await putAside(db.pool, { ...line, host: 'web-01' }, '0.0.1', ago(4 * 60));
    await putAside(db.pool, { what: 'nothing' }, '0.0.1', ago(3 * 60));
    const logs = [{ host: 'web-01', source: 'caddy_access' }];
    expect(await ambar.problems()).toEqual([
      { code: 'set_aside', times: 3, at: ago(3 * 60).toISOString(), logs, more: 0 },
    ]);
    // The page goes on saying it for a day, and an alert is of the last hour.
    expect(await ambar.signs()).toEqual([]);
    await putAside(db.pool, { ...line, host: 'web-02' }, '0.0.1', ago(1));
    await putAside(db.pool, { what: 'nothing' }, '0.0.1', ago(1));
    expect(await ambar.problems()).toMatchObject([
      { times: 5, logs: [{ host: 'web-02', source: 'caddy_access' }, ...logs] },
    ]);
    expect((await ambar.signs())?.sort()).toEqual(['set_aside', 'set_aside|caddy_access|web-02']);
    await db.pool.query('TRUNCATE set_aside');
    expect(await ambar.problems()).toEqual([]);
  });

  it('a token that brought all it can waits, and the others go on', async () => {
    const ambar = server({ tokenBytesPerDay: 150 });
    const made = await request(ambar.app).post('/api/tokens').send({ label: 'web-01' }).expect(201);
    const { secret } = ingestTokenCreatedSchema.parse(made.body);
    await ambar.send(secret, line(1)).expect(200);
    expect(await ambar.problems()).toEqual([]);
    await ambar.send(secret, line(2)).expect(200);
    const res = await ambar.send(secret, line(3)).expect(429);
    expect(Number(res.headers['retry-after'])).toBeGreaterThan(0);
    expect(Number(res.headers['retry-after'])).toBeLessThanOrEqual(3_600);
    expect(problemSchema.parse(res.body).detail).toMatch(/all that it can in a day/);
    expect(await ambar.problems()).toEqual([{ code: 'token_spent', names: ['web-01'] }]);
    expect(await ambar.signs()).toEqual(['token_spent']);

    await ambar.send(DEV_INGEST_TOKEN, `${line(4)}\n${line(5)}`).expect(200);
    await ambar.send(DEV_INGEST_TOKEN, line(6)).expect(429);
    expect(await ambar.problems()).toEqual([
      { code: 'token_spent', names: ['INGEST_TOKEN', 'web-01'] },
    ]);
  });
});
