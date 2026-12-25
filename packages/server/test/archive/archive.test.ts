/** Days of events that leave for the archive and come back (S22, `src/archive/index.ts`). */
import { execFileSync } from 'node:child_process';
import {
  cp,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rename,
  rm,
  stat,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  archiveResponseSchema,
  normalizedEventSchema,
  type ArchivedDay,
  type NormalizedEvent,
} from '@centinela/shared';
import { v7 as uuidv7 } from 'uuid';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { mulberry32 } from '../../../loggen/src/prng.js';
import { readArchiveFile, writeArchiveFile } from '../../src/archive/files.js';
import { createEventArchive, type EventArchive } from '../../src/archive/index.js';
import { listAudit } from '../../src/auth/audit.js';
import { DEV_SESSION_SECRET } from '../../src/config.js';
import { readStoredEvents } from '../../src/db/archived-events.js';
import {
  createEventDay,
  createEventDays,
  DAY_MS,
  dayName,
  daysToRebuild,
  dayTable,
  isLockFailure,
  readEventDays,
  type RemovedDay,
  type RetentionPolicy,
} from '../../src/db/event-days.js';
import { eventsForAlert, listEvents } from '../../src/db/events-read.js';
import { createEventStore } from '../../src/db/events-write.js';
import { sealRecordsOf } from '../../src/records/links.js';
import { createRetentionRunner } from '../../src/retention.js';
import { confusingEvents, corpus } from '../db/event-corpus.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { testEvent } from '../helpers/seed.js';

const NOW = new Date('2026-12-22T12:00:00Z');
const MIDNIGHT = Date.parse('2026-12-22T00:00:00Z');
/** The start of the day `n` days before the 22nd. */
const daysAgo = (n: number) => MIDNIGHT - n * DAY_MS;
const nameOf = (n: number) => dayName(daysAgo(n));
const ASKER = { actor: 'ana', origin: { ip: '203.0.113.9', key: null } };
/** Of what happens to the days at random; `ARCHIVE_SEEDS=200` tries that many more. */
const SEEDS = Array.from({ length: Number(process.env.ARCHIVE_SEEDS ?? 3) }, (_, n) => n + 1);

let db: TestDatabase;
let dir: string;
let clock: Date;
beforeAll(async () => {
  db = await createTestDatabase();
});
afterAll(() => db.cleanup());

const lines: Array<{ level: string; fields: unknown; message: string }> = [];
const write = (level: string) => (fields: unknown, message?: string) => {
  lines.push({ level, fields, message: message ?? '' });
};
const log = { info: write('info'), warn: write('warn'), error: write('error') };
const said = (part: string) => lines.filter((line) => line.message.includes(part));

const archives: EventArchive[] = [];
function open(options: { pool?: TestDatabase['pool'] } = {}): EventArchive {
  const archive = createEventArchive({
    pool: options.pool ?? db.pool,
    dir,
    log,
    now: () => clock,
    busyRetryMs: 50,
  });
  archives.push(archive);
  return archive;
}
let archive: EventArchive;
/** The server stops and another one starts: there is never more than one. */
async function another(pool?: TestDatabase['pool']): Promise<void> {
  await archive.stop();
  // One that stands in for another writes in the audit log too.
  if (pool !== undefined) sealRecordsOf(pool, DEV_SESSION_SECRET);
  archive = open(pool === undefined ? {} : { pool });
  await archive.start();
}

/** One run of the retention, with the archive. */
const retain = (policy: Partial<RetentionPolicy>): Promise<RemovedDay[]> =>
  createRetentionRunner({
    pool: db.pool,
    policy: { days: null, maxBytes: null, ...policy },
    archive,
    log,
    now: () => clock,
  }).runOnce();

/**
 * Every test starts with no events, no files, an empty audit log and the days of a server that
 * has run for a while, which removes at once what is past its retention.
 */
beforeEach(async () => {
  lines.length = 0;
  clock = NOW;
  dir = await mkdtemp(join(tmpdir(), 'archive-'));
  await db.pool.query(
    'TRUNCATE case_alerts, alert_events, alerts, events, audit_log, event_archives, event_restores',
  );
  for (const { startMs } of await readEventDays(db.pool)) {
    await db.pool.query(`DROP TABLE ${dayTable(startMs)}`);
  }
  for (const n of [3, 2, 1, 0]) await createEventDay(db.pool, daysAgo(n));
  archive = open();
  await archive.start();
});
afterEach(async () => {
  for (const each of archives.splice(0)) await each.stop();
  await rm(dir, { recursive: true, force: true });
});

const store = () =>
  createEventStore(db.pool, createEventDays(db.pool, { now: () => clock.getTime() }));
/** An event `ms` into the day `n` days ago, which arrived when it happened. */
const event = (n: number, ms = 0, overrides: Partial<NormalizedEvent> = {}): NormalizedEvent => {
  const at = daysAgo(n) + ms;
  const ts = new Date(at).toISOString();
  return testEvent({ id: uuidv7({ msecs: at }), ts, ingestedAt: ts, ...overrides });
};
const someEvents = (n: number, count: number) =>
  Array.from({ length: count }, (_, i) => event(n, i * 1000));

/** The rows of `events`, as they are. */
async function stored(pool = db.pool): Promise<string[]> {
  const { rows } = await pool.query<{ row: string }>(
    'SELECT to_jsonb(e)::text AS row FROM events e ORDER BY ts, id',
  );
  return rows.map(({ row }) => row);
}
const days = async () => (await readEventDays(db.pool)).map((day) => dayName(day.startMs));
const files = async () => (await readdir(dir)).filter((name) => name.endsWith('.gz')).sort();
const stateOf = async (day: string): Promise<ArchivedDay | undefined> =>
  (await archive.read({ from: day, to: day })).days[0];

/** Ask for a day and wait until it is back, or cannot be. */
async function bringBack(day: string, keepDays = 7): Promise<ArchivedDay | undefined> {
  expect(await archive.restore({ from: day, to: day }, keepDays, ASKER)).toBe(1);
  await vi.waitFor(async () => {
    expect((await stateOf(day))?.state).toMatch(/^(restored|failed)$/);
  }, 10_000);
  return stateOf(day);
}

/** An alert that holds these events. */
async function alertWith(events: readonly NormalizedEvent[]): Promise<string> {
  const id = uuidv7();
  const times = events.map((e) => e.ts).sort();
  await db.pool.query(
    `INSERT INTO alerts (id, rule_id, rule_title, rule_type, level, dedup_key, first_seen, last_seen)
     VALUES ($1, 'r', 't', 'sigma', 'high', 'k', $2, $3)`,
    [id, times[0], times.at(-1)],
  );
  await db.pool.query(
    'INSERT INTO alert_events (alert_id, event_id) SELECT $1, * FROM unnest($2::uuid[])',
    [id, events.map((e) => e.id)],
  );
  return id;
}

describe('a day that leaves and comes back', () => {
  it('has the same events, of every kind there is', async () => {
    const day = nameOf(20);
    // The same day for all of them; the time each one says stays.
    const events = [...[...corpus().values()].flat(), ...confusingEvents(500)]
      // What no parser makes the API does not give either.
      .filter((e) => normalizedEventSchema.safeParse(e).success)
      .map((e) => ({ ...e, ts: `${day}${new Date(e.ts).toISOString().slice(10)}` }));
    await store().insertMany(events, { streamId: '01a2a16f-7012-7000-8000-000000000001' });
    await store().insertMany([event(20, 500)]);
    const before = await stored();
    expect(before.length).toBeGreaterThan(1500);

    const [removed] = await retain({ days: 10 });
    expect(removed).toMatchObject({ day, reason: 'age', events: before.length, kept: 0 });
    expect(await stored()).toEqual([]);
    expect(await files()).toEqual([`events-${day}.1.ndjson.gz`]);
    expect(await stateOf(day)).toMatchObject({
      day,
      events: before.length,
      storedBytes: removed?.bytes,
      state: 'archived',
      until: null,
      problem: null,
    });

    expect(await bringBack(day)).toMatchObject({
      state: 'restored',
      until: '2026-12-29T12:00:00.000Z',
    });
    expect(await stored()).toEqual(before);
    expect(await days()).toContain(day);
  }, 60_000);

  it('is searched like the others, with the same indexes, and nothing of the load is left', async () => {
    await store().insertMany([...someEvents(20, 50), event(1)]);
    const range = { from: new Date(daysAgo(30)), to: NOW, limit: 100 };
    const before = await listEvents(db.pool, range);
    const indexes = async (n: number) => {
      const { rows } = await db.pool.query<{ parent: string; valid: boolean }>(
        `SELECT p.inhparent::regclass::text AS parent, i.indisvalid AS valid
           FROM pg_index i LEFT JOIN pg_inherits p ON p.inhrelid = i.indexrelid
          WHERE i.indrelid = $1::regclass ORDER BY 1`,
        [dayTable(daysAgo(n))],
      );
      return rows;
    };
    const like = await indexes(20);
    expect(like.length).toBeGreaterThan(4);
    await retain({ days: 10 });
    await bringBack(nameOf(20));
    expect(await listEvents(db.pool, range)).toEqual(before);
    expect(await indexes(20)).toEqual(like);
    const { rows } = await db.pool.query(
      `SELECT relname FROM pg_class
        WHERE relnamespace = current_schema()::regnamespace AND relname LIKE 'loading%'
          AND relkind IN ('r', 'p')`,
    );
    expect(rows).toEqual([]);
    const constraints = await db.pool.query(
      `SELECT conname FROM pg_constraint WHERE conrelid = $1::regclass AND contype = 'c'`,
      [dayTable(daysAgo(20))],
    );
    expect(constraints.rows).toEqual([]);
    // Its indexes were just built.
    expect(await daysToRebuild(db.pool, NOW)).not.toContain(daysAgo(20));
  }, 30_000);

  it('leaves without a file when it has no events', async () => {
    await createEventDay(db.pool, daysAgo(20));
    expect(await retain({ days: 10 })).toMatchObject([{ day: nameOf(20), events: 0 }]);
    expect(await files()).toEqual([]);
    expect((await archive.read()).days).toEqual([]);
  });

  it('leaves again when its time is over, whatever the policy, and is not written twice', async () => {
    await store().insertMany(someEvents(20, 30));
    await retain({ days: 10 });
    const path = join(dir, `events-${nameOf(20)}.1.ndjson.gz`);
    const { mtimeMs } = await stat(path);
    await bringBack(nameOf(20), 7);
    // Much older than the policy keeps, and still there.
    expect(await retain({ days: 10 })).toEqual([]);
    clock = new Date(NOW.getTime() + 7 * DAY_MS - 1);
    expect((await retain({ days: 10 })).map(({ day }) => day)).not.toContain(nameOf(20));
    clock = new Date(NOW.getTime() + 7 * DAY_MS);
    expect(await retain({})).toMatchObject([{ day: nameOf(20), reason: 'restored', events: 30 }]);
    expect(await files()).toEqual([`events-${nameOf(20)}.1.ndjson.gz`]);
    expect((await stat(path)).mtimeMs).toBe(mtimeMs);
    expect(await stateOf(nameOf(20))).toMatchObject({ state: 'archived', events: 30, until: null });
    // And comes back as many times as it is asked for.
    expect(await bringBack(nameOf(20))).toMatchObject({ state: 'restored' });
    expect(await stored()).toHaveLength(30);
  }, 30_000);

  it.each(['the file', 'what the database knows of it'])(
    'is written again when somebody removed %s while it was back',
    async (removed) => {
      await store().insertMany([...someEvents(20, 30), ...someEvents(19, 3)]);
      const before = await stored();
      await retain({ days: 10 });
      await bringBack(nameOf(20), 3);
      if (removed === 'the file') await rm(join(dir, `events-${nameOf(20)}.1.ndjson.gz`));
      else await db.pool.query('DELETE FROM event_archives WHERE day = $1', [nameOf(20)]);
      await archive.release({ from: nameOf(20), to: nameOf(20) }, ASKER);
      expect(await retain({})).toMatchObject([{ day: nameOf(20), reason: 'restored' }]);
      expect(await stored()).toEqual([]);
      await bringBack(nameOf(20));
      await bringBack(nameOf(19));
      expect(await stored()).toEqual(before);
    },
    30_000,
  );

  it('is written again when its file was changed while it was back (S18-S31 review)', async () => {
    await store().insertMany(someEvents(20, 30));
    const before = await stored();
    await retain({ days: 10 });
    await bringBack(nameOf(20), 3);
    // The disk, or somebody, changed it: the database is the only place that has the day now.
    await writeFile(join(dir, `events-${nameOf(20)}.1.ndjson.gz`), 'not what was written');
    await archive.release({ from: nameOf(20), to: nameOf(20) }, ASKER);
    expect(await retain({})).toMatchObject([{ day: nameOf(20), reason: 'restored', events: 30 }]);
    expect(await files()).toEqual([`events-${nameOf(20)}.2.ndjson.gz`]);
    expect(await bringBack(nameOf(20))).toMatchObject({ state: 'restored', problem: null });
    expect(await stored()).toEqual(before);
  }, 30_000);

  it('takes with it the events that it got while it was back', async () => {
    await store().insertMany(someEvents(20, 30));
    await retain({ days: 10 });
    await bringBack(nameOf(20));
    await store().insertMany([event(20, 500, { host: 'late' })]);
    const before = await stored();
    expect(before).toHaveLength(31);
    await archive.release({ from: nameOf(20), to: nameOf(20) }, ASKER);
    expect(await retain({})).toMatchObject([{ day: nameOf(20), reason: 'restored', events: 31 }]);
    // One file with all of them in the place of the first one.
    expect(await files()).toEqual([`events-${nameOf(20)}.2.ndjson.gz`]);
    expect(await stateOf(nameOf(20))).toMatchObject({ events: 31 });
    await bringBack(nameOf(20));
    expect(await stored()).toEqual(before);
  }, 30_000);

  it('says so in the audit log, with who asked for it', async () => {
    await store().insertMany(someEvents(20, 3));
    await retain({ days: 10 });
    await bringBack(nameOf(20), 30);
    await archive.release({ from: nameOf(25), to: nameOf(15) }, ASKER);
    const { items } = await listAudit(db.pool, { limit: 10 });
    const range = { from: nameOf(20), to: nameOf(20) };
    expect(items.map(({ action, actor, ip, details }) => [action, actor, ip, details])).toEqual([
      ['events.release', 'ana', '203.0.113.9', { from: nameOf(25), to: nameOf(15), days: 1 }],
      ['events.restore', 'ana', '203.0.113.9', { ...range, days: 1, keepDays: 30 }],
      [
        'events.expire',
        null,
        null,
        expect.objectContaining({ reason: 'age', events: 3, kept: 0, archived: true }),
      ],
    ]);
  }, 30_000);
});

describe('events of a day that had left', () => {
  it('go to a file of their own, and the day comes back from both', async () => {
    const events = someEvents(20, 30);
    await store().insertMany(events);
    await retain({ days: 10 });
    // A laptop that was off for weeks: its day gets a table, which is past the retention.
    const late = [event(20, 500, { host: 'laptop' }), event(20, 90_000, { host: 'laptop' })];
    await store().insertMany(late);
    expect(await retain({ days: 10 })).toMatchObject([{ day: nameOf(20), events: 2 }]);
    expect(await files()).toEqual([
      `events-${nameOf(20)}.1.ndjson.gz`,
      `events-${nameOf(20)}.2.ndjson.gz`,
    ]);
    await bringBack(nameOf(20));
    const { items } = await listEvents(db.pool, { from: new Date(0), to: NOW, limit: 100 });
    expect(items).toHaveLength(32);
    expect(items).toEqual(expect.arrayContaining([...events, ...late]));
    // It has nothing that its files do not have.
    clock = new Date(NOW.getTime() + 30 * DAY_MS);
    await retain({});
    expect(await files()).toHaveLength(2);
  }, 30_000);

  it('are there with the others when it comes back before they leave', async () => {
    await store().insertMany(someEvents(20, 30));
    await retain({ days: 10 });
    await store().insertMany([event(20, 500, { host: 'laptop' })]);
    await bringBack(nameOf(20));
    expect(await stored()).toHaveLength(31);
    clock = new Date(NOW.getTime() + 30 * DAY_MS);
    await retain({});
    expect(await files()).toEqual([`events-${nameOf(20)}.2.ndjson.gz`]);
    expect(await stateOf(nameOf(20))).toMatchObject({ events: 31 });
  }, 30_000);

  it('do not leave while the day is on its way', async () => {
    await store().insertMany(someEvents(20, 3));
    await retain({ days: 10 });
    await store().insertMany([event(20, 500)]);
    await db.pool.query(
      `INSERT INTO event_restores (day, state, keep_days) VALUES ($1, 'waiting', 7)`,
      [nameOf(20)],
    );
    expect(await retain({ days: 10 })).toEqual([]);
    await vi.waitFor(async () => {
      expect((await stateOf(nameOf(20)))?.state).toBe('restored');
    }, 10_000);
    expect(await stored()).toHaveLength(4);
  }, 30_000);
});

describe('events that an alert holds', () => {
  it('stay when their day leaves, and are there once when it comes back', async () => {
    const events = someEvents(20, 30);
    await store().insertMany(events);
    const held = events.slice(3, 5);
    const alertId = await alertWith(held);
    expect(await retain({ days: 10 })).toMatchObject([{ events: 28, kept: 2 }]);
    expect(await eventsForAlert(db.pool, alertId, 10)).toEqual(held);
    await bringBack(nameOf(20));
    expect(await stored()).toHaveLength(30);
    expect(await eventsForAlert(db.pool, alertId, 10)).toEqual(held);
    clock = new Date(NOW.getTime() + 30 * DAY_MS);
    expect(await retain({})).toMatchObject([{ events: 28, kept: 2 }]);
    expect(await files()).toHaveLength(1);
    expect(await eventsForAlert(db.pool, alertId, 10)).toEqual(held);
  }, 30_000);
});

describe('events without a day of their own', () => {
  it('are written by days before they are deleted, and come back with theirs', async () => {
    const old = (ts: string, arrived: number, host: string) =>
      event(0, 0, { id: uuidv7({ msecs: daysAgo(arrived) }), ts, host });
    const held = old('2019-03-01T10:00:00.000Z', 40, 'held');
    await store().insertMany([
      old('2019-03-01T10:00:00.000Z', 40, 'clock-of-2019'),
      old('2019-03-02T10:00:00.000Z', 40, 'clock-of-2019'),
      old('2019-03-02T11:00:00.000Z', 31, 'clock-of-2019'),
      old('2019-03-02T12:00:00.000Z', 29, 'arrived-later'),
      held,
    ]);
    await alertWith([held]);
    await retain({ days: 30 });
    expect(await files()).toEqual([
      'events-2019-03-01.1.ndjson.gz',
      'events-2019-03-02.1.ndjson.gz',
    ]);
    const hosts = async () => {
      const { items } = await listEvents(db.pool, { from: new Date(0), to: NOW, limit: 10 });
      return items.map((e) => `${e.ts} ${e.host}`);
    };
    expect(await hosts()).toEqual([
      '2019-03-02T12:00:00.000Z arrived-later',
      '2019-03-01T10:00:00.000Z held',
    ]);
    // Nothing more leaves until the next day of arrival is past.
    await retain({ days: 30 });
    expect(await files()).toHaveLength(2);

    const day = await bringBack('2019-03-02');
    expect(day?.storedBytes).toBeGreaterThan(0);
    expect(await hosts()).toEqual([
      '2019-03-02T12:00:00.000Z arrived-later',
      '2019-03-02T11:00:00.000Z clock-of-2019',
      '2019-03-02T10:00:00.000Z clock-of-2019',
      '2019-03-01T10:00:00.000Z held',
    ]);
  }, 30_000);
});

describe('days that were brought back', () => {
  it('do not count for the disk that the events may take, nor hide a clock that jumped', async () => {
    await store().insertMany([...someEvents(20, 500), ...someEvents(3, 5), ...someEvents(1, 5)]);
    await retain({ days: 10 });
    await bringBack(nameOf(20));
    const others = async () =>
      (await readEventDays(db.pool))
        .filter((day) => day.startMs !== daysAgo(20))
        .reduce((sum, day) => sum + day.bytes, 0);
    expect(await retain({ maxBytes: await others() })).toEqual([]);
    expect(await days()).toEqual(expect.arrayContaining([nameOf(20), nameOf(3)]));
    expect(await retain({ maxBytes: (await others()) - 1 })).toMatchObject([
      { day: nameOf(3), reason: 'size' },
    ]);
    expect(await days()).toContain(nameOf(20));
  }, 30_000);
});

describe('an archive that cannot be written', () => {
  it('keeps the days in the database, says why, and lets them go when it can', async () => {
    await store().insertMany(someEvents(20, 3));
    await rm(dir, { recursive: true });
    await expect(retain({ days: 10 })).rejects.toThrow('ENOENT');
    expect(await days()).toContain(nameOf(20));
    expect(await archive.read()).toEqual({ enabled: true, problem: 'missing', days: [] });
    expect(archive.failingSince()).toEqual(NOW);
    clock = new Date(NOW.getTime() + 10 * 60_000);
    await expect(retain({ days: 10 })).rejects.toThrow('ENOENT');
    expect(archive.failingSince()).toEqual(NOW);
    await mkdir(dir);
    expect(await retain({ days: 10 })).toHaveLength(1);
    expect(await archive.read()).toMatchObject({ problem: null });
    expect(archive.failingSince()).toBeNull();
  });

  it('is not the empty folder that a disk leaves when it is not mounted', async () => {
    await store().insertMany([...someEvents(20, 3), ...someEvents(19, 3)]);
    await retain({ days: 19 });
    expect(await files()).toEqual([`events-${nameOf(20)}.1.ndjson.gz`]);
    await rename(dir, `${dir}-disk`);
    await mkdir(dir);
    await expect(retain({ days: 10 })).rejects.toThrow(
      `does not have events-${nameOf(20)}.1.ndjson.gz`,
    );
    expect(await days()).toContain(nameOf(19));
    expect(await files()).toEqual([]);
    await another();
    expect(said('the archive cannot be used')).toHaveLength(1);
    await rm(dir, { recursive: true });
    await rename(`${dir}-disk`, dir);
    expect(await retain({ days: 10 })).toHaveLength(1);
  });

  it('can be on a disk that is ready after the server', async () => {
    await store().insertMany(someEvents(20, 30));
    const before = await stored();
    await retain({ days: 10 });
    const file = (await files())[0] ?? '';
    // As a server with another database, which does not know what the folder has.
    await db.pool.query('TRUNCATE event_archives');
    await rename(dir, `${dir}-disk`);
    await another();
    await retain({});
    await retain({});
    expect(await archive.read()).toEqual({ enabled: true, problem: 'missing', days: [] });
    expect(archive.failingSince()).toEqual(NOW);
    expect(said('the archive cannot be used')).toHaveLength(1);
    await rename(`${dir}-disk`, dir);
    await retain({});
    await vi.waitFor(async () => {
      expect(await archive.read()).toMatchObject({ problem: null, days: [{ day: nameOf(20) }] });
    });
    expect(said('the archive can be used now')).toHaveLength(1);
    expect(await bringBack(nameOf(20))).toMatchObject({ state: 'restored' });
    expect(await stored()).toEqual(before);
    expect(await files()).toEqual([file]);
  }, 30_000);

  it('leaves in the database a day with an event that cannot be read, and lets the others go', async () => {
    await store().insertMany([...someEvents(21, 3), ...someEvents(20, 3), ...someEvents(19, 3)]);
    const wrong = event(20, 500).id;
    await db.pool.query(
      `INSERT INTO events (id, ts, source, host, category, action, outcome, message)
       VALUES ($1, $2, 'syslog', 'by-hand', 'other', '', 'unknown', 'm')`,
      [wrong, new Date(daysAgo(20) + 500)],
    );
    expect((await retain({ days: 10 })).map(({ day }) => day)).toEqual([nameOf(21), nameOf(19)]);
    expect(await days()).toContain(nameOf(20));
    expect(await files()).toHaveLength(2);
    expect(await archive.read()).toMatchObject({ problem: 'unreadable' });
    expect(archive.failingSince()).toBeNull();
    // Once, not every ten minutes.
    await retain({ days: 10 });
    const errors = said('a day cannot be archived');
    expect(errors).toMatchObject([{ level: 'error', fields: { day: nameOf(20) } }]);
    expect(String((errors[0]?.fields as { err: unknown }).err)).toContain(wrong);
    // The next start tries again.
    await db.pool.query('DELETE FROM events WHERE id = $1', [wrong]);
    await another();
    expect(await retain({ days: 10 })).toMatchObject([{ day: nameOf(20), events: 3 }]);
    expect(await archive.read()).toMatchObject({ problem: null });
  }, 30_000);

  it('keeps a file when it is not known whether the day left', async () => {
    await store().insertMany(someEvents(20, 3));
    // The connection is lost once PostgreSQL has removed it and before it says so.
    let lost = false;
    const lossyClient = async () => {
      const client = await db.pool.connect();
      const lossy = Object.create(client) as typeof client;
      const commit = async (): Promise<unknown> => {
        const result: unknown = await client.query('COMMIT');
        if (lost || (await days()).includes(nameOf(20))) return result;
        lost = true;
        throw new Error('Connection terminated unexpectedly');
      };
      lossy.query = ((...args: Parameters<typeof client.query>) =>
        (args[0] as unknown) === 'COMMIT'
          ? commit()
          : client.query(...args)) as typeof client.query;
      return lossy;
    };
    const lossy = Object.create(db.pool) as TestDatabase['pool'];
    // `pool.query` takes its connection with a callback.
    lossy.connect = ((...args: [] | Parameters<typeof db.pool.connect>) =>
      args.length === 0 ? lossyClient() : db.pool.connect(...args)) as typeof lossy.connect;
    await another(lossy);
    await expect(retain({ days: 10 })).rejects.toThrow('Connection terminated');
    expect(lost).toBe(true);
    expect(await days()).not.toContain(nameOf(20));
    expect(await files()).toEqual([`events-${nameOf(20)}.1.ndjson.gz`]);
    await bringBack(nameOf(20));
    expect(await stored()).toHaveLength(3);
  }, 30_000);

  it('does not lose what arrives while a day is being written', async () => {
    await store().insertMany(someEvents(20, 2500));
    const removing = retain({ days: 10 });
    // Behind the page that is being read.
    await vi.waitFor(async () => {
      expect((await readdir(dir)).some((name) => name.endsWith('.partial'))).toBe(true);
    });
    await store().insertMany([event(20, 1)]);
    const removed = await removing;
    if (removed.length === 0) {
      expect(said('got events while it was archived')).toHaveLength(1);
      expect(await files()).toEqual([]);
      expect(await stored()).toHaveLength(2501);
      expect(await retain({ days: 10 })).toMatchObject([{ events: 2501 }]);
    } else {
      expect(removed).toMatchObject([{ events: 2501 }]);
    }
    expect(await files()).toEqual([`events-${nameOf(20)}.1.ndjson.gz`]);
    expect(await stateOf(nameOf(20))).toMatchObject({ events: 2501 });
  }, 30_000);
});

describe('asking for days', () => {
  it('brings them back one after another, the newest first, and one that cannot be is left', async () => {
    await store().insertMany([22, 21, 20, 19].flatMap((n) => someEvents(n, 5)));
    await retain({ days: 10 });
    await writeFile(join(dir, `events-${nameOf(20)}.1.ndjson.gz`), 'not what was written');
    await rm(join(dir, `events-${nameOf(21)}.1.ndjson.gz`));
    const asked = await archive.restore({ from: nameOf(400), to: nameOf(11) }, 3, ASKER);
    expect(asked).toBe(4);
    await vi.waitFor(async () => {
      expect(
        (await archive.read()).days.map(({ day, state, problem }) => [day, state, problem]),
      ).toEqual([
        [nameOf(22), 'restored', null],
        [nameOf(21), 'failed', 'missing'],
        [nameOf(20), 'failed', 'changed'],
        [nameOf(19), 'restored', null],
      ]);
    }, 10_000);
    expect(said('came back from the archive').map(({ fields }) => fields)).toMatchObject([
      { day: nameOf(19), events: 5 },
      { day: nameOf(22), events: 5 },
    ]);
    expect(said('could not be brought back')).toHaveLength(2);
    expect(await stored()).toHaveLength(10);
  }, 30_000);

  /**
   * A database that fails when the events of a day are going to be loaded, and then `more`
   * times when that is written down.
   */
  function failing(code: string, more = 0) {
    const pool = Object.create(db.pool) as TestDatabase['pool'];
    const state = { broken: true, more, taken: false };
    const query = db.pool.query.bind(db.pool) as (
      ...args: unknown[]
    ) => Promise<{ rowCount: number | null }>;
    pool.query = (async (...args: unknown[]) => {
      const text = String(args[0]);
      const loads = state.taken && text.includes("relname ~ '^loading_");
      const notes = text.includes("SET state = 'failed'") && state.more > 0;
      if (loads) state.taken = false;
      if (notes) state.more -= 1;
      if (state.broken && (loads || notes)) throw Object.assign(new Error('failed'), { code });
      const result = await query(...args);
      if (text.includes("SET state = 'restoring'")) state.taken = result.rowCount === 1;
      return result;
    }) as typeof pool.query;
    return { pool, state };
  }
  const three = { from: nameOf(21), to: nameOf(19) };
  const states = async () =>
    (await archive.read()).days.map(({ state, problem }) => [state, problem]);

  it.each([
    { what: 'the disk is full', code: '53100', more: 0, problem: 'no_space' },
    { what: 'the database went away', code: '57P01', more: 3, problem: 'error' },
  ])('stops at the first one when $what, and says so', async ({ code, more, problem }) => {
    await store().insertMany([21, 20, 19].flatMap((n) => someEvents(n, 5)));
    await retain({ days: 10 });
    const { pool, state } = failing(code, more);
    await another(pool);
    await archive.restore(three, 7, ASKER);
    await vi.waitFor(async () => {
      expect(await states()).toEqual(Array.from({ length: 3 }, () => ['failed', problem]));
    }, 10_000);
    expect(said('could not be brought back')).toMatchObject([{ fields: { day: nameOf(19) } }]);
    expect(state.more).toBe(0);
    const { rows } = await db.pool.query(
      `SELECT 1 FROM pg_class WHERE relnamespace = current_schema()::regnamespace
          AND relname LIKE 'loading%'`,
    );
    expect(rows).toEqual([]);
    // They come when it is right again.
    state.broken = false;
    expect(await archive.restore(three, 7, ASKER)).toBe(3);
    await vi.waitFor(async () => {
      expect(await states()).toEqual(Array.from({ length: 3 }, () => ['restored', null]));
    }, 10_000);
    expect(await stored()).toHaveLength(15);
  });

  it('goes on later with the one that was coming when the database went away for long', async () => {
    await store().insertMany(someEvents(20, 5));
    await retain({ days: 10 });
    const { pool, state } = failing('57P01', Infinity);
    await another(pool);
    await archive.restore({ from: nameOf(20), to: nameOf(20) }, 7, ASKER);
    await vi.waitFor(() => {
      expect(said('it goes on later')).toHaveLength(1);
    }, 10_000);
    expect(await states()).toEqual([['restoring', null]]);
    state.broken = false;
    // What the retention does in each run.
    archive.resume();
    await vi.waitFor(async () => {
      expect(await states()).toEqual([['restored', null]]);
    }, 10_000);
    expect(await stored()).toHaveLength(5);
  }, 30_000);

  it('keeps one that is back for longer, and tries again one that failed', async () => {
    await store().insertMany([...someEvents(20, 5), ...someEvents(19, 5)]);
    await retain({ days: 10 });
    await bringBack(nameOf(20), 3);
    const path = join(dir, `events-${nameOf(19)}.1.ndjson.gz`);
    await rename(path, `${path}.elsewhere`);
    expect(await bringBack(nameOf(19), 3)).toMatchObject({ state: 'failed', problem: 'missing' });
    await rename(`${path}.elsewhere`, path);
    clock = new Date(NOW.getTime() + DAY_MS);
    await archive.restore({ from: nameOf(20), to: nameOf(19) }, 30, ASKER);
    await vi.waitFor(async () => {
      expect((await archive.read()).days).toMatchObject([
        { day: nameOf(20), state: 'restored', until: '2027-01-22T12:00:00.000Z' },
        { day: nameOf(19), state: 'restored', until: '2027-01-22T12:00:00.000Z', problem: null },
      ]);
    }, 10_000);
    // Asked for a shorter time by somebody else, they stay for whoever asked first.
    await archive.restore({ from: nameOf(20), to: nameOf(19) }, 1, ASKER);
    expect((await stateOf(nameOf(19)))?.until).toBe('2027-01-22T12:00:00.000Z');
  }, 30_000);

  it('finds none where there is none, and does not write it down', async () => {
    expect(await archive.restore({ from: nameOf(5), to: nameOf(1) }, 7, ASKER)).toBe(0);
    expect(await archive.release({ from: nameOf(5), to: nameOf(1) }, ASKER)).toBe(0);
    expect((await listAudit(db.pool, { limit: 10 })).items).toEqual([]);
  });

  it('waits for a long search to end, and can be taken back meanwhile', async () => {
    await store().insertMany([...someEvents(20, 5), event(1)]);
    await retain({ days: 10 });
    const reader = await db.pool.connect();
    try {
      await reader.query('BEGIN');
      await reader.query('SELECT count(*) FROM events');
      await archive.restore({ from: nameOf(20), to: nameOf(20) }, 7, ASKER);
      await new Promise((resolve) => setTimeout(resolve, 3500));
      expect((await stateOf(nameOf(20)))?.state).toBe('restoring');
      await archive.release({ from: nameOf(20), to: nameOf(20) }, ASKER);
      expect((await stateOf(nameOf(20)))?.state).toBe('archived');
    } finally {
      await reader.query('ROLLBACK');
      reader.release();
    }
    await vi.waitFor(async () => {
      const { rows } = await db.pool.query(
        `SELECT 1 FROM pg_class WHERE relnamespace = current_schema()::regnamespace
            AND relname = 'loading_20261202'`,
      );
      expect(rows).toEqual([]);
    }, 10_000);
    expect(await days()).not.toContain(nameOf(20));
    expect(said('could not be brought back')).toEqual([]);
    expect(await bringBack(nameOf(20))).toMatchObject({ state: 'restored' });
  }, 40_000);
});

describe('somebody who has what a day needs', () => {
  it('does not stop it from coming back, even when each one waits for the other', async () => {
    await store().insertMany(someEvents(20, 5));
    await retain({ days: 10 });
    // Events that arrived later, in a table that is not free: its indexes are being rebuilt.
    await store().insertMany([event(20, 500)]);
    const rebuilding = await db.pool.connect();
    try {
      await rebuilding.query('BEGIN');
      await rebuilding.query('LOCK TABLE events_20261202 IN SHARE UPDATE EXCLUSIVE MODE');
      await archive.restore({ from: nameOf(20), to: nameOf(20) }, 7, ASKER);
      await vi.waitFor(async () => {
        const { rows } = await db.pool.query(
          `SELECT 1 FROM pg_locks WHERE relation = 'events_20261202'::regclass AND NOT granted`,
        );
        expect(rows).toHaveLength(1);
      }, 10_000);
      // Now it waits for the day, which waits for it. PostgreSQL ends one of the two.
      await rebuilding.query('UPDATE event_restores SET keep_days = keep_days').catch(() => null);
    } finally {
      await rebuilding.query('ROLLBACK');
      rebuilding.release();
    }
    await vi.waitFor(async () => {
      expect((await stateOf(nameOf(20)))?.state).toBe('restored');
    }, 10_000);
    expect(said('could not be brought back')).toEqual([]);
    expect(await stored()).toHaveLength(6);
  }, 30_000);

  it('does not make a day that is written already be written again', async () => {
    await store().insertMany(someEvents(20, 5));
    // The days ahead are made already, which a reader would not let be made.
    await retain({});
    const reader = await db.pool.connect();
    await reader.query('BEGIN');
    await reader.query('SELECT count(*) FROM events');
    const removing = retain({ days: 10 });
    await vi.waitFor(async () => expect(await files()).toHaveLength(1), 10_000);
    const written = await stat(join(dir, `events-${nameOf(20)}.1.ndjson.gz`));
    // Longer than PostgreSQL waits for the reader.
    await new Promise((resolve) => setTimeout(resolve, 3500));
    await reader.query('ROLLBACK');
    reader.release();
    expect(await removing).toMatchObject([{ day: nameOf(20), events: 5 }]);
    expect((await stat(join(dir, `events-${nameOf(20)}.1.ndjson.gz`))).ino).toBe(written.ino);
  }, 30_000);
});

describe('a server that stops', () => {
  it('leaves nothing wrong, whatever it was doing with the files', async () => {
    const day = nameOf(20);
    const name = (part: number, end: string) => join(dir, `events-${day}.${part}.${end}`);
    await store().insertMany(someEvents(20, 30));
    // It was writing them.
    await writeFile(name(1, 'ndjson.gz.partial'), 'half of it');
    await writeFile(name(1, 'json.partial'), '{');
    await another();
    // They were written, and the day was still there.
    const table = dayTable(daysAgo(20));
    const pages = readStoredEvents(db.pool, table, new AbortController().signal);
    await writeArchiveFile(dir, { day, part: 1, storedBytes: 1 }, pages, clock);
    await another();
    const before = await stored();
    expect(await retain({ days: 10 })).toMatchObject([{ day, events: 30 }]);
    expect(await files()).toHaveLength(2);
    await bringBack(day, 1);
    expect(await stored()).toEqual(before);
    // The day had left with one event more, and the files that the new one replaces were there.
    await cp(dir, `${dir}-before`, { recursive: true });
    await store().insertMany([event(20, 40_000)]);
    const after = await stored();
    await archive.release({ from: day, to: day }, ASKER);
    expect(await retain({})).toMatchObject([{ day, events: 31 }]);
    expect(await files()).toHaveLength(1);
    await cp(`${dir}-before`, dir, { recursive: true });
    await rm(`${dir}-before`, { recursive: true });
    await another();
    await bringBack(day);
    expect(await stored()).toEqual(after);
  }, 30_000);

  it('leaves a day halfway, and the next one brings it back', async () => {
    await store().insertMany(someEvents(20, 3000));
    await retain({ days: 10 });
    await archive.restore({ from: nameOf(20), to: nameOf(20) }, 7, ASKER);
    await archive.stop();
    const left = (await stateOf(nameOf(20)))?.state;
    expect(left === 'restoring' || left === 'waiting' || left === 'restored').toBe(true);
    // As one that was killed in the middle of it.
    await db.pool.query(`UPDATE event_restores SET state = 'restoring' WHERE state <> 'restored'`);
    await db.pool.query('CREATE TABLE IF NOT EXISTS loading_20261202 (id uuid)');
    await another();
    await vi.waitFor(async () => {
      expect((await stateOf(nameOf(20)))?.state).toBe('restored');
    }, 10_000);
    expect(await stored()).toHaveLength(3000);
  }, 30_000);
});

describe('another server with the same folder', () => {
  it('knows what is in it, and brings it back', async () => {
    await store().insertMany(someEvents(20, 30));
    const before = await stored();
    await retain({ days: 10 });
    const other = await createTestDatabase();
    try {
      const theirs = open({ pool: other.pool });
      await writeFile(join(dir, 'events-2026-01-01.1.json'), '{}');
      await theirs.start();
      expect(said('files of the archive that were not known')).toMatchObject([
        { fields: { files: 1 } },
      ]);
      expect(said('cannot be read')).toMatchObject([
        { fields: { name: 'events-2026-01-01.1.json' } },
      ]);
      await theirs.restore({ from: nameOf(20), to: nameOf(20) }, 7, ASKER);
      await vi.waitFor(async () => {
        expect((await theirs.read()).days).toMatchObject([{ state: 'restored' }]);
      }, 10_000);
      expect(await stored(other.pool)).toEqual(before);
      await theirs.stop();
    } finally {
      await other.cleanup();
    }
  }, 30_000);
});

describe('whatever happens to the days', () => {
  /** The events that the database has, and those that its files have. */
  async function everywhere(): Promise<Set<string>> {
    const { rows } = await db.pool.query<{ id: string }>('SELECT id FROM events');
    const ids = new Set(rows.map(({ id }) => id));
    const noted = await db.pool.query<{ day: string; part: number }>(
      'SELECT day::text AS day, part FROM event_archives',
    );
    for (const file of noted.rows) {
      for await (const page of readArchiveFile(dir, file)) for (const { id } of page) ids.add(id);
    }
    return ids;
  }

  it.each(SEEDS)(
    'no event is lost, and all of them can be back at once (%i)',
    async (seed) => {
      const random = mulberry32(seed);
      const upTo = (n: number) => Math.floor(random() * n);
      const all = new Map<string, NormalizedEvent>();
      const range = () => {
        const from = 12 + upTo(12);
        return { from: nameOf(from), to: nameOf(from - upTo(6)) };
      };
      const steps: Record<string, () => Promise<unknown>> = {
        arrive: async () => {
          // Some of them are of days that have no table of their own, older than a month.
          const events = Array.from({ length: 1 + upTo(20) }, () => {
            const arrived = uuidv7({ msecs: clock.getTime() - upTo(20) * DAY_MS });
            return event(random() < 0.2 ? 40 + upTo(3) : upTo(24), upTo(DAY_MS), { id: arrived });
          });
          for (const each of events) all.set(each.id, each);
          await store().insertMany(events);
          if (random() < 0.3) await alertWith(events.slice(0, 2));
        },
        leaveByAge: () => retain({ days: 8 + upTo(8) }),
        leaveBySize: () => retain({ maxBytes: 1 + upTo(2_000_000) }),
        ask: () => archive.restore(range(), 1 + upTo(3), ASKER),
        release: () => archive.release(range(), ASKER),
        wait: () => new Promise((resolve) => setTimeout(resolve, upTo(200))),
        restart: async () => {
          await another();
        },
        nextDay: async () => {
          clock = new Date(clock.getTime() + upTo(DAY_MS));
          await retain({});
        },
      };
      const names = Object.keys(steps);
      for (let n = 0; n < 40; n += 1) {
        const name = random() < 0.3 ? 'arrive' : (names[upTo(names.length)] ?? 'arrive');
        // A day that is taking its place makes the retention wait until its next run.
        await steps[name]?.().catch((err: unknown) => {
          if (!isLockFailure(err)) throw err;
        });
      }
      expect(said('failed').concat(said('could not'), said('cannot'))).toEqual([]);
      expect([...(await everywhere())].sort()).toEqual([...all.keys()].sort());

      const everything = { from: nameOf(60), to: nameOf(-60) };
      await archive.release(everything, ASKER);
      await archive.restore(everything, 30, ASKER);
      await vi.waitFor(async () => {
        const waiting = (await archive.read()).days.filter(({ state }) => state !== 'restored');
        expect(waiting).toEqual([]);
      }, 20_000);
      const { items } = await listEvents(db.pool, {
        from: new Date(0),
        to: new Date(clock.getTime() + 9 * DAY_MS),
        limit: 5000,
      });
      const byId = (a: NormalizedEvent, b: NormalizedEvent) => (a.id < b.id ? -1 : 1);
      expect([...items].sort(byId)).toEqual([...all.values()].sort(byId));
    },
    60_000,
  );
});

describe('somebody else who writes in the folder (S18-S31 review)', () => {
  it('cannot hold a day, nor the server when it stops, with a pipe in the place of a file', async () => {
    await store().insertMany([...someEvents(20, 30), ...someEvents(19, 3)]);
    await retain({ days: 10 });
    await rm(join(dir, `events-${nameOf(20)}.1.ndjson.gz`));
    execFileSync('mkfifo', [join(dir, `events-${nameOf(20)}.1.ndjson.gz`)]);
    expect(await bringBack(nameOf(20))).toMatchObject({ state: 'failed', problem: 'changed' });
    // The others come, and the server stops when it is told to.
    expect(await bringBack(nameOf(19))).toMatchObject({ state: 'restored' });
    await archive.stop();
  }, 15_000);

  it('cannot take an event out of a day by changing its file once it was checked', async () => {
    const day = nameOf(20);
    const name = `events-${day}.1.ndjson.gz`;
    await store().insertMany([...someEvents(20, 30), event(20, 500, { host: 'intruder' })]);
    await retain({ days: 10 });
    // The same day without the event that tells on him, written as the server writes.
    const other = await mkdtemp(join(tmpdir(), 'other-'));
    async function* without() {
      for await (const page of readArchiveFile(dir, { day, part: 1 })) {
        yield page.filter((one) => one.host !== 'intruder');
      }
    }
    await writeArchiveFile(other, { day, part: 1, storedBytes: 1 }, without(), NOW);
    // It takes the place of the file when the load begins, which is after the check.
    let waiting = false;
    const pool = new Proxy(db.pool, {
      get(target, key, receiver): unknown {
        if (key !== 'query') return Reflect.get(target, key, receiver);
        return async (...args: Parameters<typeof target.query>) => {
          if (waiting && typeof args[0] === 'string' && args[0].includes("'^loading_")) {
            waiting = false;
            await rename(join(other, name), join(dir, name));
          }
          return target.query(...args);
        };
      },
    });
    await another(pool);
    waiting = true;
    expect(await bringBack(day)).toMatchObject({ state: 'failed', problem: 'changed' });
    expect(waiting).toBe(false);
    expect(await stored()).toEqual([]);
    await rm(other, { recursive: true, force: true });
  }, 30_000);

  it('cannot keep the server from knowing the folder with one manifest', async () => {
    await store().insertMany(someEvents(20, 3));
    await retain({ days: 10 });
    const manifest = join(dir, `events-${nameOf(20)}.1.json`);
    const said = JSON.parse(await readFile(manifest, 'utf8')) as Record<string, unknown>;
    await writeFile(
      join(dir, 'events-0000-01-01.1.json'),
      JSON.stringify({ ...said, day: '0000-01-01' }),
    );
    // Another server, which knows nothing of the folder: an archive that moved.
    await db.pool.query('TRUNCATE event_archives');
    await another();
    expect(await archive.read()).toMatchObject({ problem: null, days: [{ day: nameOf(20) }] });
    expect(archive.failingSince()).toBeNull();
  });

  it('cannot break the list of the archive with numbers that are not counts', async () => {
    const sha256 = 'a'.repeat(64);
    const huge = Number.MAX_SAFE_INTEGER;
    for (const part of [1, 2]) {
      const said = { format: 1, day: nameOf(20), part, events: huge, bytes: huge, sha256 };
      await writeFile(
        join(dir, `events-${nameOf(20)}.${part}.json`),
        JSON.stringify({ ...said, storedBytes: huge, archivedAt: NOW.toISOString() }),
      );
      await writeFile(join(dir, `events-${nameOf(20)}.${part}.ndjson.gz`), '');
    }
    await another();
    // What the dashboard reads the answer with.
    const { days: listed } = archiveResponseSchema.parse(await archive.read());
    expect(listed).toMatchObject([{ day: nameOf(20), events: huge, bytes: huge }]);
  });

  /** A file with its manifest, as whoever writes in the folder can make them. */
  const plant = (day: string, part: number, events: readonly NormalizedEvent[]) =>
    writeArchiveFile(
      dir,
      { day, part, storedBytes: 1 },
      (async function* () {
        yield await Promise.resolve(events.map((one) => ({ ...one, streamId: null })));
      })(),
      NOW,
    );

  it('cannot tell an event another way with a file of his own beside the one that has it', async () => {
    const day = nameOf(20);
    const attack = event(20, 7000, { host: 'web-01', message: 'the attack' });
    await store().insertMany([...someEvents(20, 5), attack]);
    await alertWith([attack]);
    await retain({ days: 10 });
    // The day came back once and got one more event: its file is the second one since then.
    await bringBack(day);
    await store().insertMany([event(20, 9000, { host: 'late' })]);
    await archive.release({ from: day, to: day }, ASKER);
    await retain({});
    expect(await files()).toEqual([`events-${day}.2.ndjson.gz`]);
    // What an alert holds stays in the database.
    const before = await stored();
    expect(before).toHaveLength(1);

    await plant(day, 1, [{ ...attack, message: 'nothing to see' }]);
    // The server takes for its own what it finds in the folder when it starts.
    await another();
    expect(await bringBack(day)).toMatchObject({ state: 'failed', problem: 'changed' });
    expect(await stored()).toEqual(before);
  }, 30_000);

  it.each(['its day', 'no day of its own'])(
    'cannot change an event that the database has, in %s',
    async (where) => {
      const day = nameOf(20);
      await store().insertMany(someEvents(20, 5));
      await retain({ days: 10 });
      // An event of the day that arrives when it has left: the database has it, and no file.
      const late = event(20, 500, { host: 'laptop', message: 'what happened' });
      const retentionDays = where === 'its day' ? null : 10;
      const kept = createEventDays(db.pool, { now: () => clock.getTime(), retentionDays });
      await createEventStore(db.pool, kept).insertMany([late]);
      const before = await stored();
      expect(before).toHaveLength(1);
      expect((await days()).includes(day)).toBe(where === 'its day');

      await plant(day, 2, [{ ...late, message: 'nothing happened' }]);
      await another();
      expect(await bringBack(day)).toMatchObject({ state: 'restored' });
      const after = await stored();
      expect(after).toHaveLength(6);
      expect(after).toEqual(expect.arrayContaining(before));
    },
    30_000,
  );
});

describe('without an archive', () => {
  it('nothing is written, and nothing comes back', async () => {
    await store().insertMany(someEvents(20, 3));
    archive = createEventArchive({ pool: db.pool, dir: null, log });
    await archive.start();
    expect(await retain({ days: 10 })).toHaveLength(1);
    expect(await archive.read()).toEqual({ enabled: false, problem: null, days: [] });
    expect(await files()).toEqual([]);
  });
});
