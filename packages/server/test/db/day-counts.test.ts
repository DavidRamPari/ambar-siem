/** What the events of the days that ended add up to, counted once (S53, ARCHITECTURE §8.23). */
import type { Bucket, NormalizedEvent } from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { pino } from 'pino';
import { v7 as uuidv7 } from 'uuid';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { countDay, countedBetween, daysToCount } from '../../src/db/day-counts.js';
import {
  createEventDay,
  createEventDays,
  DAY_MS,
  dayName,
  dayTable,
  readEventDays,
  removeEventDay,
  SETTLED_MS,
} from '../../src/db/event-days.js';
import { countEvents, eventTotals, without } from '../../src/db/event-totals.js';
import { createEventStore, insertEventsInTransaction } from '../../src/db/events-write.js';
import { withTransaction } from '../../src/db/sql.js';
import { stepOfTime, type Steps } from '../../src/db/time-series.js';
import { createRetentionRunner } from '../../src/retention.js';
import { mulberry32 } from '../../../loggen/src/prng.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { testEvent } from '../helpers/seed.js';

/** The store looks at the clock to know which days ended, so these days are before today. */
const TODAY = Math.floor(Date.now() / DAY_MS) * DAY_MS;
const daysAgo = (n: number) => TODAY - n * DAY_MS;
const NOW = new Date(TODAY + 12 * 60 * 60_000);
const HOUR = 60 * 60_000;

let db: TestDatabase;
beforeAll(async () => {
  db = await createTestDatabase();
});
afterAll(() => db.cleanup());
beforeEach(async () => {
  await db.pool.query(
    'TRUNCATE alert_events, case_alerts, alerts, events, event_day_counts, event_day_addresses, event_day_users',
  );
  for (const { startMs } of await readEventDays(db.pool)) {
    await db.pool.query(`DROP TABLE ${dayTable(startMs)}`);
  }
});

const event = (ms: number, overrides: Partial<NormalizedEvent> = {}): NormalizedEvent => {
  const ts = new Date(ms).toISOString();
  return testEvent({ id: uuidv7({ msecs: ms }), ts, ingestedAt: ts, ...overrides });
};
const store = (events: readonly NormalizedEvent[]) =>
  createEventStore(db.pool, createEventDays(db.pool)).insertMany(events);
const countAll = async () => {
  for (const startMs of await daysToCount(db.pool, NOW)) await countDay(db.pool, startMs, NOW);
};
const counted = async () =>
  (await countedBetween(db.pool, new Date(daysAgo(30)), NOW)).map(({ startMs }) =>
    dayName(startMs),
  );

/** The same numbers, one event after another. */
function slowly(
  events: readonly NormalizedEvent[],
  { from, to }: { from: Date; to: Date },
  steps: Steps,
  limit: number,
) {
  const inside = events.filter(({ ts }) => Date.parse(ts) >= +from && Date.parse(ts) <= +to);
  const most = (values: (string | undefined)[], compare: (a: string, b: string) => number) => {
    const counts = new Map<string, number>();
    for (const value of values) if (value) counts.set(value, (counts.get(value) ?? 0) + 1);
    return [...counts]
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count || compare(a.name, b.name))
      .slice(0, limit);
  };
  const series = new Map<number, number>();
  for (const { ts } of inside) {
    const step = stepOfTime(Date.parse(ts), steps);
    series.set(step, (series.get(step) ?? 0) + 1);
  }
  const last = (ip: string) => Number(ip.split('.')[3]);
  return {
    total: inside.length,
    overTime: [...series]
      .sort(([a], [b]) => a - b)
      .map(([t, count]) => ({ t: new Date(t).toISOString(), count })),
    addresses: most(
      inside.map(({ srcIp }) => srcIp),
      (a, b) => last(a) - last(b),
    ),
    users: most(
      inside.map(({ user }) => user),
      (a, b) => (a < b ? -1 : 1),
    ),
  };
}

describe('the numbers of a range', () => {
  it('are the same with its days counted, for any range, step and clock', async () => {
    const random = mulberry32(53);
    const pick = <T>(values: readonly T[]) => values[Math.floor(random() * values.length)] as T;
    const edges = [0, 1, SETTLED_MS, DAY_MS - 1, DAY_MS / 2, 5 * 60_000];
    const moment = () => daysAgo(6) + Math.floor(random() * 6.5 * DAY_MS);
    const events = Array.from({ length: 900 }, () =>
      event(random() < 0.2 ? daysAgo(1 + Math.floor(random() * 6)) + pick(edges) : moment(), {
        srcIp: random() < 0.2 ? undefined : `203.0.113.${Math.floor(random() ** 2 * 25)}`,
        user: random() < 0.4 ? undefined : `user${Math.floor(random() ** 2 * 12)}`,
      }),
    );
    await store(events);
    await countAll();
    expect(await counted()).toHaveLength(6);
    // One of them changed after it was counted, so it is read among those that are.
    const late = event(daysAgo(3) + HOUR, { srcIp: '203.0.113.9' });
    await store([late]);
    events.push(late);
    expect(await counted()).toHaveLength(5);

    for (let i = 0; i < 60; i += 1) {
      const [a, b] = [moment(), moment()].sort((x, y) => x - y) as [number, number];
      const whole = random() < 0.3;
      const range = {
        from: new Date(whole ? Math.floor(a / DAY_MS) * DAY_MS : a),
        to: new Date(whole ? Math.floor(b / DAY_MS) * DAY_MS + pick([0, DAY_MS - 1]) : b),
      };
      const steps: Steps = {
        bucket: pick<Bucket>(['5m', '1h', '1d']),
        utcOffset: pick([0, -300, 330, 345, 840, -720, 7]),
      };
      const what = { ...range, ...steps };
      const totals = await eventTotals(db.pool, range, steps, 5);
      expect({ what, ...totals }).toEqual({ what, ...slowly(events, range, steps, 5) });

      const between = events.filter(
        ({ ts }) => Date.parse(ts) >= +range.from && Date.parse(ts) < +range.to,
      );
      const said = await withTransaction(db.pool, (client) =>
        countEvents(client, range.from, range.to),
      );
      expect({ what, said }).toEqual({ what, said: between.length });
    }
  });

  it('reads the events of what is left, and nothing twice', () => {
    const at = (day: number, hour = 0) => new Date(daysAgo(day) + hour * HOUR);
    const days = [2, 3, 5].map((n) => ({ startMs: daysAgo(n) })).reverse();
    expect(without({ from: at(6, 7), to: at(0, 9), closed: true }, days)).toEqual([
      { from: at(6, 7), to: at(5), closed: false },
      { from: at(4), to: at(3), closed: false },
      { from: at(1), to: at(0, 9), closed: true },
    ]);
    // The first moment of the next day is of a range that is closed there, and of no other.
    const whole = { from: at(5), to: at(4) };
    expect(without({ ...whole, closed: true }, days.slice(0, 1))).toEqual([
      { from: at(4), to: at(4), closed: true },
    ]);
    expect(without({ ...whole, closed: false }, days.slice(0, 1))).toEqual([]);
  });
});

describe('the count of a day', () => {
  it('is made once the day ended and its last events came', async () => {
    await store([event(daysAgo(1)), event(daysAgo(2)), event(daysAgo(0))]);
    expect(await daysToCount(db.pool, new Date(TODAY + SETTLED_MS - 1))).toEqual([daysAgo(2)]);
    const settled = new Date(TODAY + SETTLED_MS);
    expect(await daysToCount(db.pool, settled)).toEqual([daysAgo(1), daysAgo(2)]);
    expect(await countDay(db.pool, daysAgo(1), settled)).toEqual({
      day: dayName(daysAgo(1)),
      events: 1,
      addresses: 1,
      users: 1,
    });
    expect(await daysToCount(db.pool, settled)).toEqual([daysAgo(2)]);
    expect(await countDay(db.pool, daysAgo(9), settled)).toBeNull();
  });

  it('is made again when the clock ran ahead, since the day had not ended', async () => {
    await store([event(daysAgo(1))]);
    await countDay(db.pool, daysAgo(1), new Date(TODAY + 5 * DAY_MS));
    expect(await daysToCount(db.pool, NOW)).toEqual([daysAgo(1)]);
  });

  it('goes with the events that come late, whoever brings them', async () => {
    await store([event(daysAgo(1)), event(daysAgo(2)), event(daysAgo(3))]);
    await countAll();
    await store([event(daysAgo(0)), event(daysAgo(1) + HOUR)]);
    expect(await counted()).toEqual([dayName(daysAgo(3)), dayName(daysAgo(2))]);
    // A connector, whose events are stored with its position.
    await withTransaction(db.pool, (client) =>
      insertEventsInTransaction(client, [event(daysAgo(2) + HOUR)], null),
    );
    expect(await counted()).toEqual([dayName(daysAgo(3))]);
    // A batch in which PostgreSQL takes one event and not the other.
    const refused = event(daysAgo(3) + HOUR, { srcIp: 'not an address' });
    expect(await store([refused, event(daysAgo(3) + 2 * HOUR)])).toHaveLength(1);
    expect(await counted()).toEqual([]);

    await countAll();
    const day = { from: new Date(daysAgo(3)), to: new Date(daysAgo(0)) };
    const steps: Steps = { bucket: '1d', utcOffset: 0 };
    expect((await eventTotals(db.pool, day, steps, 5)).overTime.map(({ count }) => count)).toEqual([
      2, 2, 2, 1,
    ]);
  });

  it('is not kept when events came while it was made', async () => {
    await store([event(daysAgo(1))]);
    let connections = 0;
    // The first one says that the day is being counted, and the second one counts.
    const pool = Object.assign(Object.create(db.pool) as Pool, {
      connect: async (): Promise<PoolClient> => {
        connections += 1;
        const client = await db.pool.connect();
        if (connections === 2) await store([event(daysAgo(1) + HOUR)]);
        return client;
      },
    });
    expect(await countDay(pool, daysAgo(1), NOW)).toBeNull();
    expect(connections).toBe(2);
    expect(await counted()).toEqual([]);
    const lists = await db.pool.query('SELECT FROM event_day_addresses');
    expect(lists.rowCount).toBe(0);
    expect(await countDay(db.pool, daysAgo(1), NOW)).toMatchObject({ events: 2 });
  });

  it('waits for whoever is storing events of the day', async () => {
    await store([event(daysAgo(1))]);
    let counting: Promise<unknown> | undefined;
    await withTransaction(db.pool, async (client) => {
      await insertEventsInTransaction(client, [event(daysAgo(1) + HOUR)], null);
      counting = countDay(db.pool, daysAgo(1), NOW);
      // Until it waits for the lock of this transaction.
      for (let waits = 0; waits === 0;) {
        const { rows } = await db.pool.query<{ waits: number }>(
          `SELECT count(*)::int AS waits FROM pg_locks l JOIN pg_class c ON c.oid = l.relation
            WHERE NOT l.granted AND c.relname = $1`,
          [dayTable(daysAgo(1))],
        );
        waits = rows[0]?.waits ?? 0;
      }
    });
    expect(await counting).toMatchObject({ events: 2 });
    expect(await counted()).toEqual([dayName(daysAgo(1))]);
  });

  it('leaves out a list with more names than can be kept, and the numbers are the same', async () => {
    const events = ['a', 'b', 'c', 'c'].map((user, i) =>
      event(daysAgo(1) + i * HOUR, { user, srcIp: '203.0.113.1' }),
    );
    await store(events);
    expect(await countDay(db.pool, daysAgo(1), NOW, 2)).toMatchObject({
      addresses: 1,
      users: null,
    });
    const range = { from: new Date(daysAgo(1)), to: new Date(daysAgo(0)) };
    const steps: Steps = { bucket: '1h', utcOffset: 0 };
    expect(await eventTotals(db.pool, range, steps, 5)).toEqual(slowly(events, range, steps, 5));
    const { rowCount } = await db.pool.query('SELECT FROM event_day_users');
    expect(rowCount).toBe(0);
  });

  it('leaves with the day', async () => {
    await store([event(daysAgo(4)), event(daysAgo(5))]);
    await countAll();
    const day = { startMs: daysAgo(5), bytes: 1 };
    await removeEventDay(db.pool, { day, reason: 'age' }, NOW);
    for (const table of ['event_day_counts', 'event_day_addresses', 'event_day_users']) {
      const { rows } = await db.pool.query<{ day: string }>(`SELECT day::text FROM ${table}`);
      expect(rows).toEqual([{ day: dayName(daysAgo(4)) }]);
    }
  });

  it('is made by whoever looks after the days, some in each turn', async () => {
    for (let i = 1; i <= 12; i += 1) {
      await createEventDay(db.pool, daysAgo(i));
      await store([event(daysAgo(i))]);
    }
    const runner = createRetentionRunner({
      pool: db.pool,
      policy: { days: null, maxBytes: null },
      archive: {
        dir: null,
        askedDays: () => Promise.resolve([]),
        resume: () => undefined,
      } as never,
      log: pino({ level: 'silent' }),
      now: () => NOW,
    });
    await runner.runOnce();
    expect(await counted()).toEqual(Array.from({ length: 10 }, (_, i) => dayName(daysAgo(10 - i))));
    await runner.runOnce();
    expect(await counted()).toHaveLength(12);
    await runner.stop();
  });
});
