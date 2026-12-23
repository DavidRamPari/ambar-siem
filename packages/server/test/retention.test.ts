/** The task that keeps the days of `events` while the server runs (S19, `src/retention.ts`). */
import { v7 as uuidv7 } from 'uuid';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createEventArchive } from '../src/archive/index.js';
import {
  createEventDay,
  DAY_MS,
  dayName,
  dayTable,
  EVENT_DAYS_LOCK_KEY,
  readEventDays,
  type RetentionPolicy,
} from '../src/db/event-days.js';
import { createRetentionRunner, locksToRaise, type RetentionRunner } from '../src/retention.js';
import { createTestDatabase, type TestDatabase } from './helpers/db.js';

const NOW = new Date('2026-12-22T12:00:00Z');
const MIDNIGHT = Date.parse('2026-12-22T00:00:00Z');

let db: TestDatabase;
beforeAll(async () => {
  db = await createTestDatabase();
});
afterAll(() => db.cleanup());

const lines: Array<{ level: string; fields: unknown; message: string }> = [];
const write =
  (level: string) =>
  (...args: unknown[]) => {
    const [first, message] = args.length === 1 ? [{}, args[0]] : args;
    lines.push({ level, fields: first, message: String(message) });
  };
const log = { info: write('info'), warn: write('warn'), error: write('error') };
const said = (part: string) => lines.filter((line) => line.message.includes(part));

let runner: RetentionRunner | undefined;
function make(policy: Partial<RetentionPolicy>, intervalMs?: number): RetentionRunner {
  runner = createRetentionRunner({
    pool: db.pool,
    policy: { days: null, maxBytes: null, ...policy },
    archive: createEventArchive({ pool: db.pool, dir: null, log }),
    log,
    now: () => NOW,
    ...(intervalMs === undefined ? {} : { intervalMs }),
  });
  return runner;
}

/** Days `from` to `to` before today, each with an event. */
async function fill(from: number, to: number): Promise<void> {
  for (let n = from; n >= to; n -= 1) {
    const startMs = MIDNIGHT - n * DAY_MS;
    await createEventDay(db.pool, startMs);
    await db.pool.query(
      `INSERT INTO events (id, ts, source, host, category, action, outcome, message)
       VALUES ($1, $2, 'nginx_access', 'web-01', 'web', 'http_request', 'success', 'm')`,
      [uuidv7({ msecs: startMs }), new Date(startMs)],
    );
  }
}
const names = async () => (await readEventDays(db.pool)).map((day) => dayName(day.startMs));

beforeEach(async () => {
  lines.length = 0;
  await db.pool.query('TRUNCATE alert_events, alerts, events, audit_log');
  for (const { startMs } of await readEventDays(db.pool)) {
    await db.pool.query(`DROP TABLE ${dayTable(startMs)}`);
  }
});
afterEach(async () => {
  await runner?.stop();
  runner = undefined;
});

describe('the retention runner', () => {
  it('removes the days past the policy and makes the next ones', async () => {
    await fill(5, 0);
    const removed = await make({ days: 2 }).runOnce();
    expect(removed.map(({ day, events, reason }) => [day, events, reason])).toEqual([
      ['2026-12-17', 1, 'age'],
      ['2026-12-18', 1, 'age'],
      ['2026-12-19', 1, 'age'],
    ]);
    // The 19th ended two and a half days ago, and the 20th a day and a half ago.
    expect(await names()).toEqual([
      '2026-12-20',
      '2026-12-21',
      '2026-12-22',
      '2026-12-23',
      '2026-12-24',
    ]);
    expect(said('a day of events was removed')).toHaveLength(3);
  });

  it('keeps every day without a policy', async () => {
    await fill(400, 400);
    await fill(3, 0);
    expect(await make({}).runOnce()).toEqual([]);
    expect(await names()).toContain('2025-11-17');
  });

  it('keeps the last two days and says so when they alone take more than the limit', async () => {
    await fill(3, 0);
    const task = make({ maxBytes: 1 });
    expect((await task.runOnce()).map(({ day, reason }) => [day, reason])).toEqual([
      ['2026-12-19', 'size'],
      ['2026-12-20', 'size'],
    ]);
    await task.runOnce();
    expect(await names()).toEqual(['2026-12-21', '2026-12-22', '2026-12-23', '2026-12-24']);
    // Once, not every ten minutes.
    expect(said('take more than EVENT_RETENTION_GB')).toHaveLength(1);
  });

  it('says at the start what it is going to remove, and removes nothing until later', async () => {
    await fill(5, 0);
    const task = make({ days: 2 }, 3_600_000);
    task.start();
    await vi.waitFor(() => expect(said('will be removed')).toHaveLength(1));
    expect(said('will be removed')[0]).toMatchObject({
      level: 'warn',
      fields: { days: 3, from: '2026-12-17', to: '2026-12-19', minutes: 60 },
    });
    await task.stop();
    expect(await names()).toEqual([
      '2026-12-17',
      '2026-12-18',
      '2026-12-19',
      '2026-12-20',
      '2026-12-21',
      '2026-12-22',
      '2026-12-23',
      '2026-12-24',
    ]);
  });

  it('erases nothing when its clock jumps past the retention of everything, and says why', async () => {
    await fill(2402, 2400);
    const stray = uuidv7({ msecs: MIDNIGHT - 2401 * DAY_MS });
    await db.pool.query(
      `INSERT INTO events (id, ts, source, host, category, action, outcome, message)
       VALUES ($1, '2019-03-01T10:00:00Z', 'nginx_access', 'old-file', 'web', 'http_request', 'success', 'm')`,
      [stray],
    );
    const task = make({ days: 90 });
    expect(await task.runOnce()).toEqual([]);
    expect(await task.runOnce()).toEqual([]);
    expect(said('its clock is wrong')).toHaveLength(1);
    expect(said('its clock is wrong')[0]).toMatchObject({
      level: 'warn',
      fields: { days: 3, from: '2020-05-25', to: '2020-05-27', runsForDays: 3 },
    });
    const { rows } = await db.pool.query<{ n: string }>('SELECT count(*) AS n FROM events');
    expect(rows[0]?.n).toBe('4');
  });

  it('runs every interval, and a failure waits for the next one', async () => {
    await fill(4, 0);
    const other = await db.pool.connect();
    await other.query('SELECT pg_advisory_lock($1)', [EVENT_DAYS_LOCK_KEY.toString()]);
    try {
      make({ days: 2 }, 50).start();
      await vi.waitFor(() => expect(said('in use by a long search').length).toBeGreaterThan(0), {
        timeout: 10_000,
      });
      expect(await names()).toContain('2026-12-18');
    } finally {
      await other.query('SELECT pg_advisory_unlock($1)', [EVENT_DAYS_LOCK_KEY.toString()]);
      other.release();
    }
    await vi.waitFor(async () => expect(await names()).not.toContain('2026-12-18'), {
      timeout: 10_000,
    });
    expect(lines.filter((line) => line.level === 'error')).toEqual([]);
  }, 30_000);
});

describe('the days that ended', () => {
  it('have their indexes rebuilt, one in each run', async () => {
    await fill(3, 0);
    const task = make({});
    for (let i = 0; i < 4; i += 1) await task.runOnce();
    expect(said('indexes of a day').map(({ fields }) => (fields as { day: string }).day)).toEqual([
      '2026-12-21',
      '2026-12-20',
      '2026-12-19',
    ]);
  });

  it('do not hold the server when it stops', async () => {
    await fill(1, 0);
    const reader = await db.pool.connect();
    try {
      await reader.query('BEGIN ISOLATION LEVEL REPEATABLE READ');
      await reader.query(`SELECT count(*) FROM ${dayTable(MIDNIGHT - DAY_MS)}`);
      const task = make({});
      const running = task.runOnce();
      // It has begun: there is an index beside the one in use.
      await vi.waitFor(async () => {
        const { rowCount } = await db.pool.query('SELECT 1 FROM pg_index WHERE NOT indisvalid');
        expect(rowCount).toBeGreaterThan(0);
      });
      const asked = performance.now();
      await task.stop();
      expect(performance.now() - asked).toBeLessThan(2000);
      expect(await running).toEqual([]);
    } finally {
      await reader.query('ROLLBACK');
      reader.release();
    }
    expect(said('failed')).toEqual([]);
    // The next start does it.
    await make({}).runOnce();
    expect(said('indexes of a day')).toHaveLength(1);
  }, 30_000);
});

describe("PostgreSQL's lock table", () => {
  it('is enough for a few days and has to grow for a year of them', async () => {
    const { rows } = await db.pool.query<{ slots: number }>(
      `SELECT current_setting('max_locks_per_transaction')::int *
              (current_setting('max_connections')::int +
               current_setting('max_prepared_transactions')::int) AS slots`,
    );
    const slots = rows[0]?.slots ?? 0;
    // Six locks a day, for its table and its indexes, and for every connection of the pool.
    const fits = Math.floor(slots / (db.pool.options.max * 6)) - 1;
    expect(await locksToRaise(db.pool, fits)).toBeNull();
    const raise = await locksToRaise(db.pool, fits * 3);
    expect(raise).toBeGreaterThan(rows[0]?.slots ? 64 : 0);
    expect(Math.log2(raise ?? 0) % 1).toBe(0);
  });

  it('is looked at in every run, since days can come back, and what is missing is said once', async () => {
    // So many connections that two days or three are too many already.
    const pool = Object.create(db.pool, {
      options: { value: { ...db.pool.options, max: 5000 } },
    }) as TestDatabase['pool'];
    runner = createRetentionRunner({
      pool,
      policy: { days: null, maxBytes: null },
      archive: createEventArchive({ pool, dir: null, log }),
      log,
      now: () => NOW,
    });
    await runner.runOnce();
    await runner.runOnce();
    expect(said('lock table')).toHaveLength(1);
    await fill(12, 1);
    await runner.runOnce();
    await runner.runOnce();
    expect(said('lock table')).toMatchObject([{ fields: { days: 3 } }, { fields: { days: 15 } }]);
  });
});
