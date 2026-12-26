/**
 * Which way a search goes to the events (S20-13): from the newest, asking each one, or
 * through the index of words. Whatever the way, it finds the same; what changes is how many
 * events it reads. PostgreSQL chose it before, by how common it believed a word to be, and
 * read half a million events one by one to find what its index had in a few pages.
 */
import { parseSearch, type EventHistogram, type NormalizedEvent } from '@centinela/shared';
import { v7 as uuidv7 } from 'uuid';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { readDayParts, readPlan, recordStatements } from '../../src/capacity/measure.js';
import { readNewest, wayToAll, type Sought, type Way } from '../../src/db/event-search.js';
import { eventHistogram, frequentValues, listEvents } from '../../src/db/events-read.js';
import { createEventStore } from '../../src/db/events-write.js';
import type { Reader } from '../../src/db/search-reader.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { testEvent } from '../helpers/seed.js';

const DAY = 24 * 60 * 60 * 1000;
const START = Date.parse('2026-10-01T00:00:00Z');

const written = (text: string) => {
  const parsed = parseSearch(text);
  if (!parsed.ok) throw new Error(parsed.error.code);
  return { search: parsed.search };
};

describe('the part of the period that a search reads', () => {
  const NOW = START + 90 * DAY;
  const period = { from: new Date(START), to: new Date(NOW), ...written('needle') };

  /** Reads as if the newest thousand events said this, and tells the way and the days of each part. */
  async function parts(
    look: { events?: number; found: number; minutes: number },
    wanted: number,
    foundIn: (days: number) => number,
    sought: Sought = period,
  ) {
    const db: Reader = {
      query: () =>
        Promise.resolve({
          rows: [
            {
              events: String(look.events ?? 1000),
              found: String(look.found),
              oldest: new Date(NOW - look.minutes * 60_000),
              newest: new Date(NOW),
            },
          ],
        } as never),
    };
    const read: { way: Way; days: number }[] = [];
    const value = await readNewest(db, sought, wanted, (way, part) => {
      const days = (NOW - part.from.getTime()) / DAY;
      read.push({ way, days: Math.round(days * 1000) / 1000 });
      return Promise.resolve({ found: Math.min(wanted, foundIn(days)), value: read.length });
    });
    // What it gives is what the last statement found.
    expect(value).toBe(read.length);
    return read;
  }

  it('is all of it, from the newest, when the newest ones already have them', async () => {
    expect(await parts({ found: 51, minutes: 5 }, 51, () => 51)).toEqual([
      { way: 'each', days: 90 },
    ]);
  });

  it('is all of it when there are not as many events as are looked at first', async () => {
    const few = { events: 999, found: 0, minutes: 5 };
    expect(await parts(few, 51, () => 0)).toEqual([{ way: 'each', days: 90 }]);
  });

  it('is all of it when no index helps', async () => {
    const sought = { ...period, ...written('*needle*') };
    const read = await parts({ found: 0, minutes: 5 }, 51, () => 0, sought);
    expect(read).toEqual([{ way: 'each', days: 90 }]);
  });

  it('is what it takes for them, by how many the newest events had', async () => {
    // Ten in a day of events, so 51 are in 5.1 days, and half as much is added to be sure.
    const read = await parts({ found: 10, minutes: 24 * 60 }, 51, (days) => Math.floor(days * 10));
    expect(read).toEqual([{ way: 'index', days: 7.65 }]);
  });

  it('grows until it has them, and never more than eight times', async () => {
    const read = await parts({ found: 0, minutes: 60 }, 51, (days) => (days > 60 ? 51 : 0));
    expect(read).toEqual([
      { way: 'index', days: 0.333 },
      { way: 'index', days: 2.667 },
      { way: 'index', days: 21.333 },
      { way: 'index', days: 90 },
    ]);
  });

  it('ends with the period when there are fewer', async () => {
    const read = await parts({ found: 1, minutes: 60 }, 51, () => 3);
    expect(read.at(-1)).toEqual({ way: 'index', days: 90 });
  });

  it('grows also when a thousand events are of the same instant', async () => {
    const read = await parts({ found: 0, minutes: 0 }, 51, () => 0);
    expect(read.length).toBeLessThan(8);
    expect(read.at(-1)).toEqual({ way: 'index', days: 90 });
  });
});

describe('the way of a search', () => {
  /** Ten days with five hundred events each. */
  const DAYS = 10;
  const A_DAY = 500;
  const period = { from: new Date(START), to: new Date(START + DAYS * DAY) };
  let db: TestDatabase;

  const event = (n: number): NormalizedEvent => {
    const day = Math.floor(n / A_DAY);
    return testEvent({
      id: uuidv7(),
      ts: new Date(START + (n * DAY) / A_DAY).toISOString(),
      host: n % 100 === 7 ? 'db-01' : 'web-01',
      user: `user-${n % 3}`,
      outcome: n % 10 === 0 ? 'failure' : 'success',
      message: [
        'session opened',
        // A flood on the second day, which PostgreSQL believes to be of every day.
        ...(day === 1 ? ['flood'] : []),
        ...(n === 600 ? ['needle'] : []),
        ...(n % 40 === 0 ? ['sometimes'] : []),
        // The newest thousand, as during an attack.
        ...(n >= DAYS * A_DAY - 1000 ? ['burst'] : []),
      ].join(' '),
      fields: { 'process.name': 'sshd', LogonType: String(n % 7) },
    });
  };

  beforeAll(async () => {
    db = await createTestDatabase();
    const events = Array.from({ length: DAYS * A_DAY }, (_, n) => event(n));
    expect(await createEventStore(db.pool).insertMany(events)).toBeUndefined();
    // The index keeps the newest entries in a list, until a vacuum puts them in their place.
    await db.pool.query('VACUUM ANALYZE events');
  }, 60_000);
  afterAll(() => db.cleanup());

  /** Runs a search and says what each of its statements read. */
  async function plansOf<T>(search: (reader: Reader) => Promise<T>) {
    const { pool, statements } = recordStatements(db.pool);
    const value = await search(pool);
    const parts = await readDayParts(db.pool);
    const plans = [];
    for (const { text, values } of statements) {
      const { rows } = await db.pool.query<{ 'QUERY PLAN': unknown }>(
        `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ${text}`,
        values,
      );
      plans.push({ ...readPlan(rows[0]?.['QUERY PLAN'], parts), text });
    }
    return { value, plans };
  }

  it('takes a page of what is common from the newest events', async () => {
    const asked = { ...period, limit: 20, ...written('session') };
    const { value, plans } = await plansOf((reader) => listEvents(reader, asked));
    expect(value.items).toHaveLength(20);
    // A look at them, and the page. Neither works out the words of an event.
    expect(plans).toHaveLength(2);
    for (const { text } of plans) expect(text).not.toContain('event_words');
  });

  it('goes by the index for what is rare, and reads no other event', async () => {
    const asked = { ...period, limit: 20, ...written('needle') };
    const { value, plans } = await plansOf((reader) => listEvents(reader, asked));
    expect(value.items).toHaveLength(1);
    const [, ...byIndex] = plans;
    expect(byIndex.length).toBeGreaterThan(0);
    for (const { scans, discarded } of byIndex) {
      expect(scans.join(' ')).toContain('events_words');
      expect(discarded).toBe(0);
    }
  });

  it('goes by it even when PostgreSQL believes that it is common', async () => {
    const other = await createTestDatabase();
    try {
      const events = Array.from({ length: 3000 }, (_, n) =>
        testEvent({
          id: uuidv7(),
          ts: new Date(START + n * 1000).toISOString(),
          fields: { LogonType: n % 2 === 0 ? '7' : '3' },
        }),
      );
      await createEventStore(other.pool).insertMany(events);
      await other.pool.query('VACUUM ANALYZE events');
      // What it knows of the words stays as it was, and only the oldest of half of them.
      const { rowCount } = await other.pool.query(
        `DELETE FROM events e WHERE e.ts > $1 AND date_part('second', e.ts)::int % 2 = 0`,
        [new Date(START)],
      );
      expect(rowCount).toBe(1499);
      const { pool, statements } = recordStatements(other.pool);
      const asked = { from: new Date(START), to: new Date(START + DAY), ...written('LogonType:7') };
      // For one event it would read from the newest, sure to have it at once.
      const { items } = await listEvents(pool, { ...asked, limit: 1 });
      expect(items.map(({ ts }) => ts)).toEqual([new Date(START).toISOString()]);
      const last = statements.at(-1);
      const { rows } = await other.pool.query<{ 'QUERY PLAN': unknown }>(
        `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ${last?.text ?? ''}`,
        last?.values,
      );
      const plan = readPlan(rows[0]?.['QUERY PLAN'], await readDayParts(other.pool));
      expect(plan.scans.join(' ')).toContain('events_words');
      expect(plan.discarded).toBe(0);
    } finally {
      await other.cleanup();
    }
  });

  it('finds the same events in the same order, whatever way it goes', async () => {
    const texts = ['needle', 'flood', 'burst', 'sometimes', 'LogonType:3', 'host:db-01 flood'];
    for (const text of [...texts, 'session not flood', 'nowhere', '*eedle*']) {
      const asked = { ...period, limit: 30, ...written(text) };
      const pages = async (lookAt: number) => {
        const ids: string[] = [];
        let after: Sought['after'];
        for (;;) {
          const page = await listEvents(db.pool, { ...asked, after }, lookAt);
          ids.push(...page.items.map(({ id }) => id));
          const last = page.items.at(-1);
          if (page.nextCursor === null || last === undefined) return ids;
          after = { ts: last.ts, id: last.id };
        }
      };
      // The first looks at all of them, so it reads them from the newest.
      const each = await pages(DAYS * A_DAY + 1);
      expect(await pages(1), text).toEqual(each);
      expect(await pages(50), text).toEqual(each);
    }
  });

  it('counts the same values, whatever way it goes', async () => {
    for (const text of ['needle', 'flood', 'sometimes', 'session', 'nowhere']) {
      const count = (lookAt: number) =>
        frequentValues(db.pool, ['host', 'user'], { ...period, ...written(text) }, 5, 100, lookAt);
      const each = await count(DAYS * A_DAY + 1);
      expect(await count(1), text).toEqual(each);
      expect(await count(50), text).toEqual(each);
    }
  });

  it('counts by reading every event only what is most of the period', async () => {
    const way = (text: string) => wayToAll(db.pool, { ...period, ...written(text) });
    expect(await way('session')).toBe('each');
    expect(await way('outcome:success')).toBe('each');
    expect(await way('needle')).toBe('index');
    expect(await way('sometimes')).toBe('index');
    // The newest events are all of it, and the rest of the period is not.
    expect(await way('burst')).toBe('index');
    expect(await way('*eedle*')).toBe('each');
    const nothing = { from: new Date(0), to: new Date(DAY), ...written('needle') };
    expect(await wayToAll(db.pool, nothing)).toBe('each');
  });

  it('gives the same chart either way', async () => {
    const steps = { bucket: '1d', utcOffset: 0 } as const;
    const chart = (text: string): Promise<EventHistogram> =>
      eventHistogram(db.pool, { ...period, ...written(text) }, steps);
    expect((await chart('session')).overTime.map(({ count }) => count)).toEqual(
      Array.from({ length: DAYS }, () => A_DAY),
    );
    expect(await chart('flood')).toEqual({
      events: A_DAY,
      overTime: [{ t: new Date(START + DAY).toISOString(), count: A_DAY }],
    });
  });
});
