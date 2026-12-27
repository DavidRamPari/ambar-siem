/** Events on their way to a file of the archive and back (S22, `src/db/archived-events.ts`). */
import type { ArchivedEvent } from '@centinela/shared';
import { v7 as uuidv7 } from 'uuid';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  dropLoading,
  loadDay,
  placeDay,
  readStoredEvents,
  readStrayDays,
} from '../../src/db/archived-events.js';
import { noteFiles, readArchivedDays, readAskedDays } from '../../src/db/event-archives.js';
import { DAY_MS, dayName, dayTable, readEventDays } from '../../src/db/event-days.js';
import { createEventStore } from '../../src/db/events-write.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { testEvent } from '../helpers/seed.js';

const START = Date.parse('2026-09-23T00:00:00Z');
const DAY = dayName(START);
const NOW = new Date('2026-12-22T12:00:00Z');
const never = new AbortController().signal;

let db: TestDatabase;
beforeAll(async () => {
  db = await createTestDatabase();
});
afterAll(() => db.cleanup());
beforeEach(async () => {
  await dropLoading(db.pool);
  await db.pool.query('TRUNCATE alert_events, events, event_archives, event_restores');
  for (const { startMs } of await readEventDays(db.pool)) {
    await db.pool.query(`DROP TABLE ${dayTable(startMs)}`);
  }
});

const event = (ms: number, id = uuidv7({ msecs: START + ms })): ArchivedEvent => ({
  ...testEvent({ id, ts: new Date(START + ms).toISOString() }),
  streamId: null,
});
async function* pages(...all: ArchivedEvent[][]) {
  for (const page of all) yield await Promise.resolve(page);
}
const tables = async () => {
  const { rows } = await db.pool.query<{ name: string }>(
    `SELECT relname AS name FROM pg_class WHERE relnamespace = current_schema()::regnamespace
        AND relkind IN ('r', 'p') AND relname LIKE 'loading%'`,
  );
  return rows.map(({ name }) => name);
};

describe('the events of a table', () => {
  it('are all there once and in order, also when thousands are of the same moment', async () => {
    const events = Array.from({ length: 2500 }, (_, i) => event(i < 1500 ? 7 : i));
    await createEventStore(db.pool).insertMany(events);
    const read: ArchivedEvent[] = [];
    let sizes = '';
    for await (const page of readStoredEvents(db.pool, 'events_other', never)) {
      sizes += `${page.length} `;
      read.push(...page);
    }
    expect(sizes).toBe('1000 1000 500 ');
    const order = (a: ArchivedEvent, b: ArchivedEvent) =>
      a.ts === b.ts ? (a.id < b.id ? -1 : 1) : a.ts < b.ts ? -1 : 1;
    expect(read).toEqual([...events].sort(order));
  });

  it('stop being read when nobody wants them any more', async () => {
    await createEventStore(db.pool).insertMany(Array.from({ length: 1500 }, (_, i) => event(i)));
    const stopping = new AbortController();
    const reading = async () => {
      for await (const _ of readStoredEvents(db.pool, 'events_other', stopping.signal)) {
        stopping.abort(new Error('enough'));
      }
    };
    await expect(reading()).rejects.toThrow('enough');
  });
});

describe('a day that is loaded', () => {
  it('has each event once, and is not read by anybody until it is in its place', async () => {
    const [a, b, c] = [event(0), event(1), event(2)];
    // Two files can have the same one.
    expect(await loadDay(db.pool, START, pages([a, b], [], [b, c, a]), never)).toBe(3);
    expect(await tables()).toEqual(['loading_20260923']);
    const { rows } = await db.pool.query('SELECT count(*)::int AS n FROM events');
    expect(rows).toEqual([{ n: 0 }]);
    // A load that begins drops what another one left.
    expect(await loadDay(db.pool, START + DAY_MS, pages(), never)).toBe(0);
    expect(await tables()).toEqual(['loading_20260924']);
  });

  it('refuses an event of another day', async () => {
    await expect(loadDay(db.pool, START, pages([event(DAY_MS)]), never)).rejects.toThrow(
      'violates check constraint',
    );
  });

  it.each(['its events are read', 'its indexes are built'])(
    'stops when nobody wants it any more while %s, in PostgreSQL too',
    async (moment) => {
      const stopping = new AbortController();
      const reader = await db.pool.connect();
      try {
        await reader.query('BEGIN');
        const asked = { at: 0 };
        const stop = () => {
          asked.at = performance.now();
          stopping.abort();
        };
        async function* events() {
          yield [event(0), event(1)];
          if (moment === 'its events are read') return stop();
          // Whoever reads the table, which nobody does, makes the indexes wait.
          await reader.query('LOCK TABLE loading_20260923 IN ACCESS SHARE MODE');
          setTimeout(stop, 300);
        }
        await expect(loadDay(db.pool, START, events(), stopping.signal)).rejects.toThrow();
        expect(performance.now() - asked.at).toBeLessThan(2000);
        // PostgreSQL says that it stopped before it writes down that it does nothing more.
        await vi.waitFor(async () => {
          const { rows } = await reader.query<{ n: number }>(
            `SELECT count(*)::int AS n FROM pg_stat_activity
              WHERE application_name = $1 AND state = 'active' AND query LIKE '%loading_%'
                AND pid <> pg_backend_pid()`,
            [db.schema],
          );
          expect(rows).toEqual([{ n: 0 }]);
        }, 30_000);
      } finally {
        await reader.query('ROLLBACK');
        reader.release();
      }
      // The connection serves whoever comes next, and so does the name.
      expect(db.pool.idleCount).toBe(db.pool.totalCount);
      expect(await loadDay(db.pool, START, pages([event(0)]), never)).toBe(1);
    },
  );

  it('is put in its place only if it is still wanted and has all the files of the day', async () => {
    const file = {
      day: DAY,
      part: 1,
      events: 1,
      bytes: 100,
      sha256: 'a'.repeat(64),
      storedBytes: 5000,
      archivedAt: NOW.toISOString(),
    };
    await noteFiles(db.pool, [file]);
    await loadDay(db.pool, START, pages([event(0)]), never);
    const place = (parts: number[]) => placeDay(db.pool, START, { events: 1, parts }, NOW);
    const days = async () => (await readEventDays(db.pool)).map(({ startMs }) => dayName(startMs));

    expect(await place([1])).toBe('unwanted');
    await db.pool.query(
      `INSERT INTO event_restores (day, state, keep_days) VALUES ($1, 'restoring', 7)`,
      [DAY],
    );
    // Some events of the day left while it was being loaded.
    await noteFiles(db.pool, [{ ...file, part: 2 }]);
    expect(await place([1])).toBe('incomplete');
    expect(await readAskedDays(db.pool)).toEqual([{ day: DAY, until: null, events: 0 }]);
    expect(await days()).toEqual([]);

    expect(await place([1, 2])).toBe('placed');
    expect(await days()).toEqual([DAY]);
    expect(await tables()).toEqual([]);
    expect(await readArchivedDays(db.pool)).toMatchObject([
      { state: 'restored', until: '2026-12-29T12:00:00.000Z' },
    ]);
  });
});

describe('the days of the events that have none', () => {
  it('are those of what arrived before, with a share of the disk each', async () => {
    const arrived = (day: number, msecs: number) => event(day * DAY_MS, uuidv7({ msecs }));
    const old = NOW.getTime() - 40 * DAY_MS;
    await createEventStore(db.pool).insertMany([
      arrived(-1000, old),
      arrived(-1000, old),
      arrived(-2000, old),
      arrived(-3000, NOW.getTime()),
    ]);
    const found = await readStrayDays(db.pool, new Date(NOW.getTime() - 30 * DAY_MS));
    expect(found.map(({ startMs }) => (startMs - START) / DAY_MS)).toEqual([-2000, -1000]);
    const [one, two] = found.map(({ bytes }) => bytes);
    expect(one).toBeGreaterThan(1000);
    expect(two).toBeCloseTo((one ?? 0) * 2, -1);
  });
});
