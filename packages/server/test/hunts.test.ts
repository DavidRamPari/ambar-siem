/** Running a rule over the stored events (S21, `src/hunts.ts`): one at a time, and it can stop. */
import { randomUUID } from 'node:crypto';
import { MAX_HUNT_FOUND, type Hunt, type NormalizedEvent } from '@centinela/shared';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createEventDays } from '../src/db/event-days.js';
import { createEventStore } from '../src/db/events-write.js';
import { readHunt } from '../src/db/hunts.js';
import { createEngine } from '../src/detection/engine.js';
import { createHunts, type HuntRequest, type Hunts } from '../src/hunts.js';
import { createMemoryAlertSink } from '../src/pipeline/memory-sink.js';
import type { AlertCandidate } from '../src/pipeline/types.js';
import { mulberry32 } from '../../loggen/src/prng.js';
import { correlationRule, makeEvent, ruleSetFrom, sigmaRule } from './detection/helpers.js';
import { createTestDatabase, type TestDatabase } from './helpers/db.js';

const HOUR = 60 * 60 * 1000;
const MIDNIGHT = Date.parse('2026-12-20T00:00:00Z');
const FAILED = '11111111-1111-4111-8111-111111111111';
const BURST = '22222222-2222-4222-8222-222222222222';
const BROKEN = '33333333-3333-4333-8333-333333333333';
const SILENCE = '44444444-4444-4444-8444-444444444444';
const FEW = '55555555-5555-4555-8555-555555555555';
const LOUD = '66666666-6666-4666-8666-666666666666';

const failed = {
  'centinela/failed.yml': sigmaRule({
    id: FAILED,
    name: 'failed',
    detection: { keywords: ['Failed password'], condition: 'keywords' },
  }),
};
const ruleSet = ruleSetFrom({
  ...failed,
  'centinela/broken.yml': sigmaRule({
    id: BROKEN,
    detection: { selection: { a: 1 }, condition: 'selection | count() > 5' },
  }),
  'correlation/burst.yml': correlationRule({
    id: BURST,
    name: 'burst',
    correlation: {
      type: 'event_count',
      rules: ['failed'],
      'group-by': ['source.ip'],
      timespan: '10m',
      condition: { gte: 3 },
    },
  }),
  // The one it counts raises its own alerts too.
  'correlation/loud.yml': correlationRule({
    id: LOUD,
    name: 'loud',
    correlation: {
      type: 'event_count',
      rules: ['failed'],
      generate: true,
      'group-by': ['source.ip'],
      timespan: '10m',
      condition: { gte: 3 },
    },
  }),
  'correlation/silence.yml': correlationRule({
    id: SILENCE,
    name: 'silence',
    correlation: {
      type: 'event_count',
      rules: ['failed'],
      'group-by': ['source.ip'],
      timespan: '1h',
      condition: { eq: 0 },
    },
  }),
  'correlation/few.yml': correlationRule({
    id: FEW,
    name: 'few',
    correlation: {
      type: 'event_count',
      rules: ['failed'],
      'group-by': ['source.ip'],
      timespan: '30m',
      condition: { lt: 3 },
    },
  }),
});

let db: TestDatabase;
beforeAll(async () => {
  db = await createTestDatabase();
});
afterAll(() => db.cleanup());

const log = { info: vi.fn(), error: vi.fn() };
let hunts: Hunts;
beforeEach(async () => {
  await db.pool.query('TRUNCATE events, hunts, audit_log');
  vi.clearAllMocks();
  hunts = createHunts({ pool: db.pool, ruleSet: () => ruleSet, log });
});
afterEach(() => hunts.close());

/** A sign-in `minutes` after midnight, failed unless it says otherwise. */
const signIn = (minutes: number, srcIp: string, verb = 'Failed'): NormalizedEvent => ({
  ...makeEvent({
    ts: new Date(MIDNIGHT + minutes * 60_000).toISOString(),
    user: 'root',
    srcIp,
    // What tells a line of sshd when it is read back.
    fields: { 'process.name': 'sshd' },
    message: `${verb} password for root from ${srcIp} port 22 ssh2`,
  }),
  id: randomUUID(),
});
const store = (events: readonly NormalizedEvent[]) =>
  createEventStore(
    db.pool,
    createEventDays(db.pool, { now: () => MIDNIGHT + 5 * 24 * HOUR }),
  ).insertMany([...events]);

const ask = (ruleId: string, fromMs = 0, toMs = 72 * HOUR): HuntRequest => ({
  ruleId,
  from: new Date(MIDNIGHT + fromMs),
  to: new Date(MIDNIGHT + toMs),
  utcOffset: 0,
  actor: 'ana',
  origin: { ip: '127.0.0.1', key: null },
});
/** What the hunt of a rule says once it ended. */
const ended = (ruleId: string): Promise<Hunt> =>
  vi.waitFor(async () => {
    const hunt = await readHunt(db.pool, ruleId);
    if (hunt === null || hunt.state === 'running') throw new Error('running');
    return hunt;
  }, 20_000);

/** Holds the events, so whoever reads them waits until the function it gives is called. */
async function holdEvents(): Promise<() => Promise<void>> {
  const client = await db.pool.connect();
  await client.query('BEGIN');
  await client.query('LOCK TABLE events IN ACCESS EXCLUSIVE MODE');
  return async () => {
    await client.query('ROLLBACK');
    client.release();
  };
}

describe('a hunt', () => {
  it('counts the matches of its period, says when they were and keeps the newest', async () => {
    const events = [
      signIn(1, '203.0.113.9'),
      signIn(2, '203.0.113.9', 'Accepted'),
      signIn(3, '203.0.113.9'),
      signIn(65, '203.0.113.7'),
      signIn(48 * 60 + 30, '203.0.113.9'),
    ];
    await store([...events, signIn(-1, '203.0.113.9'), signIn(72 * 60 + 1, '203.0.113.9')]);
    expect(await hunts.start(ask(FAILED))).toBe('started');
    const hunt = await ended(FAILED);
    const matched = events.filter(({ message }) => message.startsWith('Failed'));
    expect(hunt).toMatchObject({
      state: 'done',
      from: '2026-12-20T00:00:00.000Z',
      to: '2026-12-23T00:00:00.000Z',
      doneTo: '2026-12-23T00:00:00.000Z',
      // The one that was accepted says "password" too, so the rule was given it.
      events: 5,
      matches: 4,
      // The first two are one alert; two days later the same address is another.
      alerts: 3,
      firstMatch: matched[0]?.ts,
      lastMatch: matched[3]?.ts,
      bucket: '1h',
      overTime: [
        { t: '2026-12-20T00:00:00.000Z', count: 2 },
        { t: '2026-12-20T01:00:00.000Z', count: 1 },
        { t: '2026-12-22T00:00:00.000Z', count: 1 },
      ],
      startedBy: 'ana',
    });
    expect(hunt.endedAt).not.toBeNull();
    expect(hunt.found.map(({ event }) => event?.id)).toEqual(matched.map(({ id }) => id).reverse());
    expect(hunt.found[0]?.event).toMatchObject({
      message: matched[3]?.message,
      srcIp: '203.0.113.9',
    });
    expect(log.error).not.toHaveBeenCalled();
  });

  it('leaves out what the exceptions of the rule do, and says how many matches those are', async () => {
    const until = MIDNIGHT + 24 * HOUR;
    const conditions = [{ field: 'source.ip', kind: 'is' as const, values: ['203.0.113.9'] }];
    const asked: string[] = [];
    const careful = createHunts({
      pool: db.pool,
      ruleSet: () => ruleSet,
      exceptionsOf: (ruleId) => {
        asked.push(ruleId);
        return [{ id: 'for every rule', ruleId: null, conditions, until }];
      },
      log,
    });
    await store([
      // Before the period, which a correlation looks at to begin with.
      ...[-5, -4, -3].map((minute) => signIn(minute, '203.0.113.9')),
      ...[61, 62, 63].map((minute) => signIn(minute, '203.0.113.9')),
      ...[64, 65, 66].map((minute) => signIn(minute, '203.0.113.7')),
      // Once the exception is over.
      ...[1, 2, 3].map((minute) => signIn(25 * 60 + minute, '203.0.113.9')),
    ]);
    expect(await careful.start(ask(FAILED))).toBe('started');
    expect(await ended(FAILED)).toMatchObject({ matches: 6, alerts: 2, leftOut: 3 });
    // It is for the rule that is looked for: the ones that it counts are all there.
    for (const correlation of [BURST, LOUD]) {
      expect(await careful.start(ask(correlation))).toBe('started');
      expect(await ended(correlation)).toMatchObject({ matches: 2, alerts: 2, leftOut: 1 });
    }
    expect(asked).toEqual([FAILED, BURST, LOUD]);

    expect(await hunts.start(ask(BURST))).toBe('started');
    expect(await ended(BURST)).toMatchObject({ matches: 3, leftOut: 0 });
  });

  it('counts a long period by days, which begin at midnight for whoever asks', async () => {
    // In Lima, five hours behind, the third one is still of the 20th.
    await store([1, 6 * 60, 28 * 60, 30 * 60].map((minute) => signIn(minute, '203.0.113.9')));
    await hunts.start({ ...ask(FAILED, 0, 96 * HOUR), utcOffset: -300 });
    expect(await ended(FAILED)).toMatchObject({
      bucket: '1d',
      utcOffset: -300,
      overTime: [
        { t: '2026-12-19T05:00:00.000Z', count: 1 },
        { t: '2026-12-20T05:00:00.000Z', count: 2 },
        { t: '2026-12-21T05:00:00.000Z', count: 1 },
      ],
    });
  });

  it('counts the alerts that there would be, as when events arrive', async () => {
    // Attempts of four addresses along three days, with pauses around the time an alert lasts.
    const random = mulberry32(21);
    const pauses = [1, 1, 2, 3, 14, 15, 16, 40, 400];
    const events = ['203.0.113.7', '203.0.113.8', '203.0.113.9', '2001:db8::1'].flatMap((srcIp) => {
      const found: NormalizedEvent[] = [];
      for (let minute = 1; minute < 72 * 60;) {
        found.push(signIn(minute, srcIp));
        minute += pauses[Math.floor(random() * pauses.length)] ?? 1;
      }
      return found;
    });
    await store(events);
    const inOrder = events.toSorted((a, b) => (a.ts < b.ts ? -1 : 1));
    // A rule that feeds another raises nothing live, so the first one goes alone.
    const engines = [
      [FAILED, createEngine(ruleSetFrom(failed))],
      [BURST, createEngine(ruleSet)],
      [SILENCE, createEngine(ruleSet)],
      [FEW, createEngine(ruleSet)],
    ] as const;
    for (const [ruleId, engine] of engines) {
      const live = createMemoryAlertSink();
      const raise = (candidates: readonly AlertCandidate[]) =>
        live.upsert(candidates.filter(({ rule }) => rule.id === ruleId));
      for (const event of inOrder) await raise(engine.process(event));
      await raise(engine.flush(new Date(MIDNIGHT + 72 * HOUR)));
      const raised = live.list();
      expect(raised.length, ruleId).toBeGreaterThan(10);
      await hunts.start(ask(ruleId));
      expect(await ended(ruleId)).toMatchObject({
        matches: raised.reduce((sum, { count }) => sum + count, 0),
        alerts: raised.length,
      });
    }
  });

  it('keeps some of the matches when there are many, and an event that left as gone', async () => {
    const events = Array.from({ length: MAX_HUNT_FOUND + 20 }, (_, n) => signIn(n, '203.0.113.9'));
    await store(events);
    await hunts.start(ask(FAILED));
    const { matches, found } = await ended(FAILED);
    expect(matches).toBe(events.length);
    expect(found.map(({ event }) => event?.id)).toEqual(
      events
        .slice(20)
        .map(({ id }) => id)
        .reverse(),
    );
    await db.pool.query('DELETE FROM events WHERE id = $1', [found[0]?.event?.id]);
    const later = await readHunt(db.pool, FAILED);
    expect(later?.found[0]).toEqual({
      t: found[0]?.t,
      silentSince: null,
      events: 1,
      event: null,
    });
    expect(later?.found[1]).toEqual(found[1]);
  });

  it('of a correlation counts from before the period, and finds only what ends in it', async () => {
    // Three in ten minutes, the last one a minute into the period; and three before it.
    const burst = [signIn(52, '203.0.113.9'), signIn(56, '203.0.113.9'), signIn(61, '203.0.113.9')];
    const before = [10, 11, 12].map((minute) => signIn(minute, '203.0.113.7'));
    await store([...before, ...burst]);
    await hunts.start(ask(BURST, HOUR));
    const hunt = await ended(BURST);
    expect(hunt).toMatchObject({ matches: 1, alerts: 1, firstMatch: burst[2]?.ts });
    expect(hunt.found.map(({ t, events, event }) => [t, events, event?.id])).toEqual([
      [burst[2]?.ts, 3, burst[2]?.id],
    ]);
  });

  it('finds the silences that are complete in the period, and says since when', async () => {
    const events = [
      // Silent since half an hour before the period, and one that was before it.
      signIn(24 * 60 - 30, '203.0.113.1'),
      signIn(24 * 60 - 61, '203.0.113.2'),
      // Silent since the last hour of a day, which is complete in the next one.
      signIn(47 * 60, '203.0.113.3'),
      signIn(47 * 60 + 40, '203.0.113.3'),
      // Its hour is not over, or it is but for the minute that late events have.
      signIn(71 * 60 + 30, '203.0.113.4'),
      signIn(70 * 60 + 59.5, '203.0.113.5'),
    ];
    await store(events);
    await hunts.start(ask(SILENCE, 24 * HOUR));
    const hunt = await ended(SILENCE);
    const complete = (n: number) => ({
      t: new Date(Date.parse(events[n]?.ts ?? '') + HOUR).toISOString(),
      silentSince: events[n]?.ts,
      events: 1,
    });
    expect(hunt.found.map(({ event, ...found }) => ({ ...found, ip: event?.srcIp }))).toEqual([
      { ...complete(3), ip: '203.0.113.3' },
      { ...complete(0), ip: '203.0.113.1' },
    ]);
    expect(hunt).toMatchObject({
      matches: 2,
      firstMatch: complete(0).t,
      lastMatch: complete(3).t,
      overTime: [
        { t: '2026-12-21T00:00:00.000Z', count: 1 },
        { t: '2026-12-22T00:00:00.000Z', count: 1 },
      ],
    });
  });

  it('puts in their order the matches that are known later than others', async () => {
    await store([
      signIn(0, '203.0.113.1'),
      signIn(1, '203.0.113.2'),
      signIn(2, '203.0.113.2'),
      signIn(29, '203.0.113.1'),
    ]);
    await hunts.start(ask(FEW));
    const { found, firstMatch, lastMatch } = await ended(FEW);
    // The window of the first address ends before the other one, with a later event in it.
    expect(found.map(({ event }) => event?.srcIp)).toEqual(['203.0.113.1', '203.0.113.2']);
    expect([firstMatch, lastMatch]).toEqual([
      '2026-12-20T00:02:00.000Z',
      '2026-12-20T00:29:00.000Z',
    ]);
  });

  it('takes the place of the last one of its rule, and leaves those of others', async () => {
    await store([signIn(1, '203.0.113.9')]);
    await hunts.start(ask(FAILED));
    await ended(FAILED);
    await hunts.start(ask(BURST));
    await ended(BURST);
    await hunts.start(ask(FAILED, 24 * HOUR));
    expect(await ended(FAILED)).toMatchObject({ matches: 0, from: '2026-12-21T00:00:00.000Z' });
    expect(await readHunt(db.pool, BURST)).toMatchObject({ state: 'done' });
  });

  it('is not for a rule that is not there or that the engine cannot run', async () => {
    expect(await hunts.start(ask(randomUUID()))).toBe('unknown');
    expect(await hunts.start(ask(BROKEN))).toBe('unknown');
    const { rows } = await db.pool.query('SELECT 1 FROM hunts');
    expect(rows).toEqual([]);
  });
});

describe('one hunt at a time', () => {
  it('refuses another while one runs, also when both are asked at once', async () => {
    const release = await holdEvents();
    try {
      const both = await Promise.all([hunts.start(ask(FAILED)), hunts.start(ask(BURST))]);
      expect(both).toEqual(['started', 'busy']);
      expect(await hunts.start(ask(FAILED))).toBe('busy');
      expect(await readHunt(db.pool, FAILED)).toMatchObject({ state: 'running', endedAt: null });
      expect(await readHunt(db.pool, BURST)).toBeNull();
    } finally {
      await release();
    }
    await ended(FAILED);
    expect(await hunts.start(ask(BURST))).toBe('started');
    await ended(BURST);
  });

  it('stops at once, in the database too, and keeps what it found', async () => {
    const release = await holdEvents();
    try {
      await hunts.start(ask(FAILED));
      expect(await hunts.stop(BURST)).toBe(false);
      const asked = performance.now();
      expect(await hunts.stop(FAILED.toUpperCase())).toBe(true);
      expect(performance.now() - asked).toBeLessThan(2000);
      expect(await readHunt(db.pool, FAILED)).toMatchObject({
        state: 'stopped',
        doneTo: '2026-12-20T00:00:00.000Z',
        matches: 0,
      });
      const { rows } = await db.pool.query(
        `SELECT 1 FROM pg_stat_activity
          WHERE application_name = $1 AND state = 'active' AND query LIKE 'DECLARE wanted%'`,
        [db.schema],
      );
      expect(rows).toEqual([]);
      expect(await hunts.stop(FAILED)).toBe(false);
    } finally {
      await release();
    }
    expect(log.error).not.toHaveBeenCalled();
  });

  it('counts up to where it stopped, also in the middle of a day', async () => {
    const events = Array.from({ length: 6000 }, (_, n) =>
      signIn(1 + n / 6, `203.0.113.${n % 250}`),
    );
    await store(events);
    // Each time a little later, until it had found something.
    for (let [wait, matches] = [20, 0]; matches === 0; wait *= 1.5) {
      await hunts.start(ask(FAILED));
      await new Promise((resolve) => setTimeout(resolve, wait));
      await hunts.stop(FAILED);
      const hunt = await ended(FAILED);
      // Whenever that was: every event before it is a match, and none after it.
      const before = events.filter(({ ts }) => ts <= hunt.doneTo);
      const lastMatch = before.at(-1)?.ts ?? null;
      expect(hunt).toMatchObject({ matches: before.length, lastMatch });
      matches = hunt.matches;
    }
  });

  it('stops with the server, and what another server left running is ended', async () => {
    const release = await holdEvents();
    try {
      await hunts.start(ask(FAILED));
      await hunts.close();
      expect(await readHunt(db.pool, FAILED)).toMatchObject({ state: 'stopped' });
    } finally {
      await release();
    }
    const left = () => db.pool.query(`UPDATE hunts SET state = 'running', ended_at = NULL`);
    const another = () => createHunts({ pool: db.pool, ruleSet: () => ruleSet, log });
    await left();
    await another().recover();
    expect((await readHunt(db.pool, FAILED))?.state).toBe('stopped');
    // A server that could not do it when it started does it before the first one.
    await left();
    expect(await another().start(ask(BURST))).toBe('started');
    await ended(BURST);
    expect((await readHunt(db.pool, FAILED))?.state).toBe('stopped');
  });

  it('says that it failed when the database does, and another can begin', async () => {
    await db.pool.query('ALTER TABLE events RENAME TO events_away');
    try {
      await hunts.start(ask(FAILED));
      await vi.waitFor(() => expect(log.info).toHaveBeenCalled(), 20_000);
    } finally {
      await db.pool.query('ALTER TABLE events_away RENAME TO events');
    }
    expect(await ended(FAILED)).toMatchObject({ state: 'failed', matches: 0 });
    expect(log.error).toHaveBeenCalledTimes(1);
    expect(await hunts.start(ask(FAILED))).toBe('started');
    expect(await ended(FAILED)).toMatchObject({ state: 'done' });
  });
});
