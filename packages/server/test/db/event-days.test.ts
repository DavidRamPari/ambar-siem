/** The days `events` is divided into and their retention (S19, ARCHITECTURE §8.5). */
import type { NormalizedEvent } from '@centinela/shared';
import { v7 as uuidv7 } from 'uuid';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { listAudit } from '../../src/auth/audit.js';
import {
  createEventDay,
  createEventDays,
  DAY_MS,
  dayName,
  daysToRebuild,
  dayTable,
  ensureEventDays,
  EVENT_DAYS_LOCK,
  isLockFailure,
  planRemovals,
  readEventDays,
  rebuildEventDay,
  removeEventDay,
  removeOldStrays,
  type EventDay,
  type RetentionPolicy,
} from '../../src/db/event-days.js';
import { eventsForAlert, getEvent, listEvents } from '../../src/db/events-read.js';
import { createEventStore } from '../../src/db/events-write.js';
import { mulberry32 } from '../../../loggen/src/prng.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const NOON = Date.parse('2026-12-22T12:00:00Z');
const NOW = new Date(NOON);
const MIDNIGHT = Date.parse('2026-12-22T00:00:00Z');
/** The start of the day `n` days before the 22nd. */
const daysAgo = (n: number) => MIDNIGHT - n * DAY_MS;

let db: TestDatabase;
beforeAll(async () => {
  db = await createTestDatabase();
});
afterAll(() => db.cleanup());

/** Every test starts with no events, no days and an empty audit log. */
beforeEach(async () => {
  await db.pool.query('TRUNCATE case_alerts, alert_events, alerts, events, audit_log');
  for (const { startMs } of await readEventDays(db.pool)) {
    await db.pool.query(`DROP TABLE ${dayTable(startMs)}`);
  }
});

function event(ts: number | string, overrides: Partial<NormalizedEvent> = {}): NormalizedEvent {
  const at = new Date(ts).toISOString();
  return {
    id: uuidv7({ msecs: Date.parse(at) }),
    ts: at,
    ingestedAt: at,
    source: 'nginx_access',
    host: 'web-01',
    logsources: [{ category: 'webserver' }, { service: 'nginx' }],
    category: 'web',
    action: 'http_request',
    outcome: 'success',
    message: 'GET / HTTP/1.1',
    fields: { 'event.action': 'http_request' },
    ...overrides,
  };
}

/** Which table holds each event, by host. */
async function tables(): Promise<Record<string, string>> {
  const { rows } = await db.pool.query<{ host: string; name: string }>(
    `SELECT e.host, c.relname AS name FROM events e JOIN pg_class c ON c.oid = e.tableoid`,
  );
  return Object.fromEntries(rows.map((row) => [row.host, row.name]));
}

const names = async () => (await readEventDays(db.pool)).map((day) => dayName(day.startMs));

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

describe('the days of events', () => {
  it('are made for today and the next two, once, with every index of `events`', async () => {
    expect(await ensureEventDays(db.pool, NOW)).toEqual(['2026-12-22', '2026-12-23', '2026-12-24']);
    expect(await ensureEventDays(db.pool, NOW)).toEqual([]);
    expect(await ensureEventDays(db.pool, new Date(NOON + DAY_MS))).toEqual(['2026-12-25']);
    const { rows } = await db.pool.query<{ whole: string; day: string }>(
      `SELECT (SELECT count(*) FROM pg_index WHERE indrelid = 'events'::regclass) AS whole,
              (SELECT count(*) FROM pg_index WHERE indrelid = 'events_20261222'::regclass) AS day`,
    );
    expect(rows[0]).toEqual({ whole: '5', day: '5' });
  });

  it('are made once when several processes ask at the same time', async () => {
    const made = await Promise.all([1, 2, 3, 4].map(() => ensureEventDays(db.pool, NOW)));
    expect(made.flat().sort()).toEqual(['2026-12-22', '2026-12-23', '2026-12-24']);
  });

  it('begin at midnight in UTC, whatever the time zone of the session', async () => {
    const client = await db.pool.connect();
    try {
      await client.query(`SET TIME ZONE 'America/Lima'`);
    } finally {
      client.release();
    }
    await ensureEventDays(db.pool, NOW, 0);
    await createEventStore(db.pool).insertMany([
      event(MIDNIGHT - 1, { host: 'last-of-21' }),
      event(MIDNIGHT, { host: 'first-of-22' }),
      event(MIDNIGHT + DAY_MS - 1, { host: 'last-of-22' }),
    ]);
    expect(await tables()).toEqual({
      'last-of-21': 'events_other',
      'first-of-22': 'events_20261222',
      'last-of-22': 'events_20261222',
    });
    await db.pool.query('RESET TIME ZONE');
  });

  it('take in the events of their day that were stored before the table was there', async () => {
    const early = [event(daysAgo(1)), event(daysAgo(1) + 1000), event(daysAgo(2))];
    await createEventStore(db.pool).insertMany(early);
    expect(await createEventDay(db.pool, daysAgo(1))).toBe(true);
    const { rows } = await db.pool.query<{ name: string; n: string }>(
      `SELECT c.relname AS name, count(*) AS n FROM events e JOIN pg_class c ON c.oid = e.tableoid
        GROUP BY 1 ORDER BY 1`,
    );
    expect(rows).toEqual([
      { name: 'events_20261221', n: '2' },
      { name: 'events_other', n: '1' },
    ]);
    for (const e of early) expect(await getEvent(db.pool, e.id)).toEqual(e);
  });

  it('are asked for by the events that arrive, and only the recent ones get a table', async () => {
    const errors: unknown[] = [];
    const days = createEventDays(db.pool, {
      retentionDays: 30,
      now: () => NOON,
      onError: (err) => errors.push(err),
    });
    await createEventStore(db.pool, days).insertMany([
      event(NOON, { host: 'today' }),
      event(daysAgo(3), { host: 'last-week' }),
      event(daysAgo(30), { host: 'oldest-kept' }),
      event(daysAgo(30) - 1, { host: 'too-old' }),
      event(NOON + DAY_MS, { host: 'clock-ahead' }),
      event(NOON + 5 * DAY_MS, { host: 'clock-far-ahead' }),
      event('2019-03-01T10:00:00Z', { host: 'archive' }),
    ]);
    expect(await tables()).toEqual({
      today: 'events_20261222',
      'last-week': 'events_20261219',
      'oldest-kept': 'events_20261122',
      'too-old': 'events_other',
      'clock-ahead': 'events_20261223',
      'clock-far-ahead': 'events_other',
      archive: 'events_other',
    });
    expect(errors).toEqual([]);
  });

  it('do not wait for those of another schema', async () => {
    const neighbour = await createTestDatabase();
    const other = await neighbour.pool.connect();
    await other.query(`SELECT pg_advisory_lock(${EVENT_DAYS_LOCK})`);
    try {
      await createEventDay(db.pool, daysAgo(5));
      expect((await readEventDays(db.pool)).map(({ startMs }) => startMs)).toContain(daysAgo(5));
      await expect(createEventDay(neighbour.pool, daysAgo(5))).rejects.toSatisfy(isLockFailure);
    } finally {
      other.release(true);
      await neighbour.cleanup();
    }
  }, 30_000);

  it('do not stop an event from being stored when their table cannot be made', async () => {
    const errors: Array<{ day: string; timeout: boolean }> = [];
    const clock = { ms: NOON };
    const days = createEventDays(db.pool, {
      now: () => clock.ms,
      onError: (err, day) => errors.push({ day, timeout: isLockFailure(err) }),
    });
    const store = createEventStore(db.pool, days);
    // Another process is in the middle of changing the days, and takes long.
    const other = await db.pool.connect();
    await other.query(`SELECT pg_advisory_lock(${EVENT_DAYS_LOCK})`);
    try {
      await store.insertMany([event(NOON, { host: 'first' })]);
      expect(errors).toEqual([{ day: '2026-12-22', timeout: true }]);
      // The next batch does not wait again.
      const started = performance.now();
      await store.insertMany([event(NOON + 1, { host: 'second' })]);
      expect(performance.now() - started).toBeLessThan(1000);
    } finally {
      await other.query(`SELECT pg_advisory_unlock(${EVENT_DAYS_LOCK})`);
      other.release();
    }
    expect(await tables()).toEqual({ first: 'events_other', second: 'events_other' });
    // A minute later the table is made, and the two move into it.
    clock.ms += 61_000;
    await store.insertMany([event(NOON + 2, { host: 'third' })]);
    expect(new Set(Object.values(await tables()))).toEqual(new Set(['events_20261222']));
    expect(errors).toHaveLength(1);
  });

  it('are the only ones a search reads, newest first', async () => {
    const store = createEventStore(db.pool, createEventDays(db.pool, { now: () => NOON }));
    const events = Array.from({ length: 40 }, (_, i) => event(NOON - i * 6 * 60 * 60_000));
    await store.insertMany(events);
    const range = { from: new Date(NOON - 36 * 60 * 60_000), to: NOW };
    const page = await listEvents(db.pool, { ...range, limit: 50 });
    expect(page.items.map((e) => e.id)).toEqual(events.slice(0, 7).map((e) => e.id));
    const { rows } = await db.pool.query<{ 'QUERY PLAN': string }>(
      `EXPLAIN SELECT * FROM events e WHERE e.ts >= $1 AND e.ts <= $2
        ORDER BY e.ts DESC, e.id DESC LIMIT 51`,
      [range.from, range.to],
    );
    const plan = rows.map((row) => row['QUERY PLAN']).join('\n');
    expect(plan.match(/events_\d{8}/g)?.at(0)).toBe('events_20261222');
    expect(plan).not.toMatch(/events_20261220|events_other|Sort/);
  });
});

describe('the days a policy removes', () => {
  const day = (n: number, bytes = 10): EventDay => ({ startMs: daysAgo(n), bytes });
  const plan = (days: EventDay[], policy: Partial<RetentionPolicy>, now = NOW) => {
    const { due, waiting } = planRemovals(days, { days: null, maxBytes: null, ...policy }, now);
    const names = (removals: typeof due) =>
      removals.map(({ day: { startMs }, reason }) => `${dayName(startMs)} ${reason}`);
    return { due: names(due), waiting: names(waiting) };
  };
  /** What leaves at once; nothing waits in these. */
  const removed = (...args: Parameters<typeof plan>) => {
    const { due, waiting } = plan(...args);
    expect(waiting).toEqual([]);
    return due;
  };

  it('are none without a policy', () => {
    expect(removed([day(400), day(1), day(0)], {})).toEqual([]);
  });

  it('are those that ended more than the days kept ago, to the minute', () => {
    const days = [day(9), day(8), day(7), day(0)];
    // The 14th ends at the midnight of the 15th, seven days before the midnight of the 22nd.
    expect(removed(days, { days: 7 }, new Date(MIDNIGHT))).toEqual([
      '2026-12-13 age',
      '2026-12-14 age',
    ]);
    expect(removed(days, { days: 7 }, new Date(MIDNIGHT - 1))).toEqual(['2026-12-13 age']);
  });

  it('are the oldest while all of them take more than the limit', () => {
    const days = [day(5), day(4), day(3), day(2), day(1), day(0)];
    expect(removed(days, { maxBytes: 60 })).toEqual([]);
    expect(removed(days, { maxBytes: 59 })).toEqual(['2026-12-17 size']);
    expect(removed(days, { maxBytes: 35 })).toEqual([
      '2026-12-17 size',
      '2026-12-18 size',
      '2026-12-19 size',
    ]);
  });

  it('never include yesterday, today or the days made ahead', () => {
    const days = [day(2), day(1, 1000), day(0, 1000), day(-1)];
    expect(removed(days, { days: 1, maxBytes: 1 })).toEqual(['2026-12-20 age']);
  });

  it('count for the limit after those past their age have left', () => {
    const days = [day(9), day(8), day(3), day(2), day(1), day(0)];
    expect(removed(days, { days: 7, maxBytes: 40 })).toEqual(['2026-12-13 age', '2026-12-14 age']);
    expect(removed(days, { days: 7, maxBytes: 39 })).toEqual([
      '2026-12-13 age',
      '2026-12-14 age',
      '2026-12-19 size',
    ]);
  });
});

describe('a history that is past the retention all at once', () => {
  const day = (n: number, bytes = 10): EventDay => ({ startMs: daysAgo(n), bytes });
  const plan = (days: EventDay[], policy: Partial<RetentionPolicy>, now = NOW) => {
    const { due, waiting } = planRemovals(days, { days: null, maxBytes: null, ...policy }, now);
    return { due: due.length, waiting: waiting.length };
  };
  // Three days of ten years ago, by a clock that jumped: today and the days made ahead.
  const old = [day(3652), day(3651), day(3650)];
  const jumped = [...old, day(0), day(-1), day(-2)];

  it('waits until the server has had three days in a row', () => {
    expect(plan(jumped, { days: 90 })).toEqual({ due: 0, waiting: 3 });
    const later = [...jumped, day(-3), day(-4), day(-5)];
    expect(plan(later, { days: 90 }, new Date(daysAgo(-3) - 1))).toEqual({ due: 0, waiting: 3 });
    expect(plan(later, { days: 90 }, new Date(daysAgo(-3)))).toEqual({ due: 3, waiting: 0 });
  });

  it('does not wait when part of it stays, or when there was no gap', () => {
    // Stopped for a week, with the retention between the days it had.
    expect(plan([day(12), day(11), day(9), day(0)], { days: 10 })).toEqual({ due: 2, waiting: 0 });
    const everyDay = Array.from({ length: 40 }, (_, i) => day(39 - i));
    expect(plan(everyDay, { days: 5 })).toEqual({ due: 34, waiting: 0 });
  });

  it('still gives way to the disk, which no clock changes', () => {
    expect(plan(jumped, { days: 90, maxBytes: 45 })).toEqual({ due: 2, waiting: 1 });
  });
});

describe('removing a day', () => {
  it('drops its table, keeps the events an alert holds and says so in the audit log', async () => {
    const store = createEventStore(db.pool, createEventDays(db.pool, { now: () => NOON }));
    const old = Array.from({ length: 20 }, (_, i) => event(daysAgo(10) + i * 1000));
    const recent = event(daysAgo(1));
    await store.insertMany([...old, recent]);
    const held = [old[3], old[4]].filter((e) => e !== undefined);
    const alertId = await alertWith([...held, recent]);

    const removal = { day: { startMs: daysAgo(10), bytes: 123_456 }, reason: 'age' as const };
    expect(await removeEventDay(db.pool, removal, NOW)).toEqual({
      day: '2026-12-12',
      reason: 'age',
      events: 18,
      kept: 2,
      bytes: 123_456,
    });
    // Another process that decided the same a moment later finds it gone.
    expect(await removeEventDay(db.pool, removal, NOW)).toBeNull();

    expect(await names()).toEqual(['2026-12-21']);
    expect(await eventsForAlert(db.pool, alertId, 100)).toEqual([...held, recent]);
    expect(await getEvent(db.pool, held[0]?.id ?? '')).toEqual(held[0]);
    expect(await getEvent(db.pool, old[0]?.id ?? '')).toBeUndefined();
    const all = await listEvents(db.pool, { from: new Date(daysAgo(30)), to: NOW, limit: 100 });
    expect(all.items.map((e) => e.id)).toEqual([recent, ...held.toReversed()].map((e) => e.id));

    const audit = await listAudit(db.pool, { limit: 10 });
    expect(audit.items).toEqual([
      expect.objectContaining({
        at: NOW.toISOString(),
        actor: null,
        action: 'events.expire',
        target: '2026-12-12',
        details: { reason: 'age', events: 18, kept: 2, bytes: 123_456 },
      }),
    ]);
  });

  it('leaves an alert the events dated after it: by a week, which is the most the pipeline takes', async () => {
    const days = createEventDays(db.pool, { now: () => NOON });
    const ahead = event(NOON + 7 * DAY_MS, { id: uuidv7({ msecs: NOON }) });
    const before = event(NOON - 30 * 60_000);
    await createEventStore(db.pool, days).insertMany([before, ahead]);
    const alertId = await alertWith([before, ahead]);
    // Detection runs on the time an event arrived when it is dated later (§6.2).
    await db.pool.query('UPDATE alerts SET last_seen = $2 WHERE id = $1', [alertId, NOW]);
    expect(await eventsForAlert(db.pool, alertId, 100)).toEqual([before, ahead]);
    expect(await eventsForAlert(db.pool, alertId, 1)).toEqual([before]);
    expect(await eventsForAlert(db.pool, uuidv7(), 100)).toEqual([]);
  });

  it('takes the events it kept back in if the day gets a table again', async () => {
    const days = createEventDays(db.pool, { now: () => NOON });
    const held = event(daysAgo(10));
    await createEventStore(db.pool, days).insertMany([held]);
    await alertWith([held]);
    const [day] = await readEventDays(db.pool);
    if (!day) throw new Error('no day');
    await removeEventDay(db.pool, { day, reason: 'size' }, NOW);
    expect(await tables()).toEqual({ 'web-01': 'events_other' });
    await createEventDay(db.pool, daysAgo(10));
    expect(await tables()).toEqual({ 'web-01': 'events_20261212' });
  });

  it('gives up when a search holds the day, and leaves everything as it was', async () => {
    await createEventStore(db.pool, createEventDays(db.pool, { now: () => NOON })).insertMany([
      event(daysAgo(10)),
    ]);
    const [day] = await readEventDays(db.pool);
    if (!day) throw new Error('no day');
    const reader = await db.pool.connect();
    try {
      await reader.query('BEGIN');
      await reader.query('SELECT count(*) FROM events');
      const failure = await removeEventDay(db.pool, { day, reason: 'age' }, NOW).then(
        () => undefined,
        (err: unknown) => err,
      );
      expect(isLockFailure(failure)).toBe(true);
    } finally {
      await reader.query('ROLLBACK');
      reader.release();
    }
    expect(await names()).toEqual(['2026-12-12']);
    expect(await tables()).toEqual({ 'web-01': 'events_20261212' });
    expect((await listAudit(db.pool, { limit: 10 })).items).toEqual([]);
  }, 15_000);

  it('loses no event that arrives meanwhile', async () => {
    const store = createEventStore(db.pool, createEventDays(db.pool, { now: () => NOON }));
    await store.insertMany(Array.from({ length: 500 }, (_, i) => event(daysAgo(10) + i)));
    const [day] = await readEventDays(db.pool);
    if (!day) throw new Error('no day');
    let stored = 0;
    let removing = true;
    const arriving = (async () => {
      while (removing) {
        await store.insertMany(Array.from({ length: 50 }, (_, i) => event(NOON + stored + i)));
        stored += 50;
      }
    })();
    const removed = await removeEventDay(db.pool, { day, reason: 'age' }, NOW);
    removing = false;
    await arriving;
    expect(removed).toMatchObject({ events: 500, kept: 0 });
    const { rows } = await db.pool.query<{ n: string }>('SELECT count(*) AS n FROM events');
    expect(Number(rows[0]?.n)).toBe(stored);
  });
});

describe('rebuilding the indexes of a day', () => {
  const store = () => createEventStore(db.pool, createEventDays(db.pool, { now: () => NOON }));
  /** As many events of a day, each with words of its own, stored a few at a time. */
  async function fill(startMs: number, count: number): Promise<void> {
    const random = mulberry32(count);
    const word = () => random().toString(36).slice(2, 10);
    for (let n = 0; n < count; n += 500) {
      await store().insertMany(
        Array.from({ length: 500 }, (_, i) =>
          event(startMs + n + i, { message: `GET /${word()}/${word()} by ${word()}` }),
        ),
      );
    }
  }
  const due = async (now = NOW) => (await daysToRebuild(db.pool, now)).map(dayName);
  const indexes = async (startMs: number) =>
    (
      await db.pool.query<{ name: string; valid: boolean }>(
        `SELECT c.relname AS name, i.indisvalid AS valid FROM pg_index i
           JOIN pg_class c ON c.oid = i.indexrelid WHERE i.indrelid = $1::regclass ORDER BY 1`,
        [dayTable(startMs)],
      )
    ).rows;

  it('is for the days that ended two hours ago, once, the newest first', async () => {
    await store().insertMany([2, 1, 0].map((n) => event(daysAgo(n) + 1000)));
    await createEventDay(db.pool, daysAgo(3));
    expect(await due()).toEqual(['2026-12-21', '2026-12-20']);
    expect(await due(new Date(MIDNIGHT + 2 * 60 * 60 * 1000 - 1))).toEqual(['2026-12-20']);
    expect(await rebuildEventDay(db.pool, daysAgo(1))).toMatchObject({ day: '2026-12-21' });
    expect(await due()).toEqual(['2026-12-20']);
    expect(await rebuildEventDay(db.pool, daysAgo(9))).toBeNull();
  });

  it('leaves them smaller, and what a search finds is the same', async () => {
    await fill(daysAgo(1), 5000);
    const range = { from: new Date(daysAgo(1)), to: new Date(daysAgo(0)), limit: 5001 };
    const before = await listEvents(db.pool, range);
    const names = await indexes(daysAgo(1));
    const rebuilt = await rebuildEventDay(db.pool, daysAgo(1));
    expect(rebuilt?.after).toBeLessThan((rebuilt?.before ?? 0) * 0.9);
    expect(await indexes(daysAgo(1))).toEqual(names);
    expect(names.every(({ valid }) => valid)).toBe(true);
    expect(await listEvents(db.pool, range)).toEqual(before);
    // The parts still belong to the indexes of `events`, so one more day does not lose them.
    const { rows } = await db.pool.query<{ parts: string }>(
      `SELECT count(*) AS parts FROM pg_inherits i JOIN pg_index x ON x.indexrelid = i.inhrelid
        WHERE x.indrelid = $1::regclass`,
      [dayTable(daysAgo(1))],
    );
    expect(Number(rows[0]?.parts)).toBe(names.length);
  });

  it('is done again for a day that grew a fifth since', async () => {
    await fill(daysAgo(5), 5000);
    await rebuildEventDay(db.pool, daysAgo(5));
    await fill(daysAgo(5) + 60_000, 500);
    await db.pool.query(`ANALYZE ${dayTable(daysAgo(5))}`);
    expect(await due()).toEqual([]);
    await fill(daysAgo(5) + 120_000, 1000);
    await db.pool.query(`ANALYZE ${dayTable(daysAgo(5))}`);
    expect(await due()).toEqual(['2026-12-17']);
  });

  it('can be stopped, and the next time removes what was left halfway', async () => {
    await fill(daysAgo(1), 500);
    const names = await indexes(daysAgo(1));
    const reader = await db.pool.connect();
    try {
      // Whoever reads the day with the old indexes makes it wait before it takes them away.
      await reader.query('BEGIN ISOLATION LEVEL REPEATABLE READ');
      await reader.query(`SELECT count(*) FROM ${dayTable(daysAgo(1))}`);
      const stopping = new AbortController();
      const rebuilding = rebuildEventDay(db.pool, daysAgo(1), stopping.signal);
      const outcome = expect(rebuilding).rejects.toThrow(/cancel/);
      while ((await indexes(daysAgo(1))).length === names.length) {
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      stopping.abort();
      await outcome;
    } finally {
      await reader.query('ROLLBACK');
      reader.release();
    }
    expect((await indexes(daysAgo(1))).some(({ valid }) => !valid)).toBe(true);
    expect(await due()).toEqual(['2026-12-21']);
    await rebuildEventDay(db.pool, daysAgo(1));
    expect(await indexes(daysAgo(1))).toEqual(names);
    // The connection goes back to the pool as it was.
    const { rows } = await db.pool.query('SHOW statement_timeout');
    expect(rows).toEqual([{ statement_timeout: '0' }]);
  }, 30_000);
});

describe('events without a day', () => {
  it('leave when they arrived longer ago than the days kept, unless an alert holds them', async () => {
    const arrived = (n: number, host: string) =>
      event('2019-03-01T10:00:00Z', { id: uuidv7({ msecs: NOON - n * DAY_MS }), host });
    const held = arrived(40, 'held');
    await createEventStore(db.pool).insertMany([
      arrived(31, 'old-upload'),
      arrived(29, 'recent-upload'),
      held,
    ]);
    await alertWith([held]);
    expect(await removeOldStrays(db.pool, 30, NOW)).toBe(1);
    expect(Object.keys(await tables()).sort()).toEqual(['held', 'recent-upload']);
    expect(await removeOldStrays(db.pool, 30, NOW)).toBe(0);
  });
});
