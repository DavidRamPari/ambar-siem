/** Looking for what is new in a list among the stored events (S27, ARCHITECTURE §5.13). */
import { randomUUID } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { THREAT_FIELDS, type NormalizedEvent, type SourceType } from '@centinela/shared';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createEventDays } from '../../src/db/event-days.js';
import { createEventStore } from '../../src/db/events-write.js';
import { SOURCES_WITH_VALUES } from '../../src/db/indicator-events.js';
import {
  bringIndicators,
  createIndicatorList,
  listIndicatorLists,
  readIndicatorList,
  updateIndicatorList,
} from '../../src/db/indicators.js';
import { corpus } from '../db/event-corpus.js';
import { FIELDS, createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { withTransaction } from '../../src/db/sql.js';
import { createEngine } from '../../src/detection/engine.js';
import { lookBack, type LookBackOptions } from '../../src/indicators/look-back.js';
import { ListReader } from '../../src/indicators/read-list.js';
import { saysLessThan, VALUE_FIELDS, valuesOf } from '../../src/indicators/values.js';
import { createMemoryAlertSink } from '../../src/pipeline/memory-sink.js';
import { repoRoot } from '../../src/paths.js';
import { makeEvent, ruleSetFrom, type EventSpec } from '../detection/helpers.js';

const DAY = 24 * 60 * 60 * 1000;
/** Noon of the day of these tests. */
const NOW = new Date('2026-12-24T12:00:00.000Z');
const folder = join(repoRoot, 'rules', 'centinela', 'threat');
const ruleSet = ruleSetFrom(
  Object.fromEntries(
    readdirSync(folder).map((file) => {
      return [`centinela/threat/${file}`, readFileSync(join(folder, file), 'utf8')];
    }),
  ),
);

let db: TestDatabase;
beforeAll(async () => {
  db = await createTestDatabase();
});
afterAll(() => db.cleanup());

const log = { info: vi.fn(), warn: vi.fn() };
const published = vi.fn();
let sink: ReturnType<typeof createMemoryAlertSink>;
beforeEach(async () => {
  await db.pool.query('TRUNCATE events, indicators, indicator_lists');
  vi.clearAllMocks();
  sink = createMemoryAlertSink();
});

/** An event `days` before today at noon, as its source leaves it. */
const event = (days: number, source: SourceType, spec: Omit<EventSpec, 'ts'>): NormalizedEvent => ({
  ...makeEvent({ ...spec, ts: new Date(NOW.getTime() - days * DAY - 60_000).toISOString() }),
  id: randomUUID(),
  source,
});
const windows = (days: number, host: string, fields: EventSpec['fields']) =>
  event(days, 'sysmon', { host, ...(fields && { fields }) });
const signIn = (days: number, srcIp: string, outcome: 'success' | 'failure' = 'success') => ({
  ...event(days, 'linux_auth', {
    srcIp,
    user: 'ana',
    fields: { 'event.category': 'authentication', 'event.outcome': outcome },
  }),
  outcome,
});

const store = (...events: NormalizedEvent[]) =>
  createEventStore(db.pool, createEventDays(db.pool, { now: () => NOW.getTime() })).insertMany(
    events,
  );

/** What a file with these lines has, as it is read at `at`. */
async function* entriesOf(lines: readonly string[], at: Date) {
  const reader = new ListReader(at);
  yield* await Promise.resolve(lines.flatMap((line) => reader.read(line)));
}

/** A list with these lines in it, which waits to be looked for. */
const bring = (name: string, ...lines: string[]): Promise<string> =>
  bringAt({ name, at: NOW, days: null }, ...lines);

/** The same, brought at another moment and good for so many days. */
async function bringAt(
  { name, at, days }: { name: string; at: Date; days: number | null },
  ...lines: string[]
): Promise<string> {
  return withTransaction(db.pool, async (client) => {
    const draft = { name, origin: null, terms: null, days };
    const made = await createIndicatorList(client, draft, 'ana', at);
    if (typeof made === 'string') throw new Error(made);
    await bringIndicators(client, made.id, entriesOf(lines, at), {
      mode: 'replace',
      by: 'ana',
      at,
    });
    return made.id;
  });
}

/** Somebody brings the file of a list again. */
const bringAgain = (id: string, ...lines: string[]) =>
  withTransaction(db.pool, (client) =>
    bringIndicators(client, id, entriesOf(lines, NOW), { mode: 'replace', by: 'ana', at: NOW }),
  );

const look = (options: Partial<LookBackOptions> = {}, signal = new AbortController().signal) =>
  lookBack(
    {
      pool: db.pool,
      engine: () => createEngine(ruleSet),
      sink,
      publisher: { publish: published },
      log,
      now: () => NOW,
      ...options,
    },
    signal,
  );

/** What the stored events say that was found in them, the newest first. */
async function marks() {
  const { rows } = await db.pool.query<{ value: string; field: string; list: string }>(
    `SELECT f->>'${THREAT_FIELDS.value}' AS value, f->>'${THREAT_FIELDS.field}' AS field,
            f->>'${THREAT_FIELDS.list}' AS list
       FROM (SELECT ts, ${FIELDS} AS f FROM events) e
      WHERE f ? '${THREAT_FIELDS.value}' ORDER BY ts DESC, value`,
  );
  return rows.map(({ value, field, list }) => `${value} in ${field}, ${list}`);
}
const raised = () =>
  sink.list().map(({ ruleTitle, host, count }) => `${ruleTitle}, ${host}, ${count}`);
const stateOf = async (id: string) => (await readIndicatorList(db.pool, id, NOW))?.lookBack;

const FILE = 'ab'.repeat(32);

describe('what is new in a list', () => {
  it('is looked for in everything that an event can have it in', async () => {
    await store(
      windows(0, 'ws-01', { Hashes: `MD5=${'0'.repeat(32)},SHA256=${FILE.toUpperCase()}` }),
      windows(1, 'ws-01', { 'dns.question.name': 'cdn.evil.example' }),
      windows(1, 'ws-02', { 'dns.question.name': 'evil.example.org' }),
      windows(2, 'ws-02', { QueryResults: 'type:  5 a.example;::ffff:203.0.113.9;' }),
      windows(3, 'ws-03', { 'destination.ip': '203.0.113.77' }),
      event(4, 'fortigate', { host: 'fw-01', fields: { 'destination.ip': '2001:db8::9' } }),
      signIn(5, '203.0.113.9'),
      signIn(5, '203.0.113.9', 'failure'),
      signIn(5, '192.0.2.1'),
    );
    const id = await bring('Bad', FILE, 'evil.example', '203.0.113.0/24', '2001:db8::9');
    expect(await look()).toBe(false);

    expect(await marks()).toEqual([
      `${FILE} in Hashes, Bad`,
      'evil.example in dns.question.name, Bad',
      '203.0.113.0/24 in QueryResults, Bad',
      '203.0.113.0/24 in destination.ip, Bad',
      '2001:db8::9 in destination.ip, Bad',
      '203.0.113.0/24 in source.ip, Bad',
      '203.0.113.0/24 in source.ip, Bad',
    ]);
    expect(raised()).toEqual([
      'File of a threat list, ws-01, 1',
      'Name of a threat list looked up, ws-01, 1',
      'Connection to an address of a threat list, ws-02, 1',
      'Connection to an address of a threat list, ws-03, 1',
      'Connection to an address of a threat list, fw-01, 1',
      'Sign-in from an address of a threat list, bastion-01, 1',
    ]);
    expect(await stateOf(id)).toMatchObject({ state: 'done', events: 9, found: 7 });
  });

  it('ends in one alert for each host, that says when it began', async () => {
    const goes = { 'destination.ip': '203.0.113.9' };
    const days = [0, 1, 2, 5, 9];
    await store(...days.map((day) => windows(day, 'ws-01', goes)), windows(1, 'ws-02', goes));
    await bring('Bad', '203.0.113.9');
    await look();
    expect(raised().sort()).toEqual([
      'Connection to an address of a threat list, ws-01, 5',
      'Connection to an address of a threat list, ws-02, 1',
    ]);
    const [alert] = sink.list().filter(({ host }) => host === 'ws-01');
    expect(Date.parse(alert?.lastSeen ?? '') - Date.parse(alert?.firstSeen ?? '')).toBe(9 * DAY);
    // Whoever has the dashboard open sees them come.
    expect(published.mock.calls.length).toBeGreaterThan(1);
  });

  it('is not looked for in what was already found', async () => {
    const goes = { 'destination.ip': '203.0.113.9' };
    await store(windows(0, 'ws-01', goes), windows(1, 'ws-01', goes));
    await bring('One', '203.0.113.9');
    await look();
    const other = await bring('Other', '203.0.113.0/24');
    await look();
    expect(await marks()).toEqual([
      '203.0.113.9 in destination.ip, One',
      '203.0.113.9 in destination.ip, One',
    ]);
    expect(raised()).toEqual(['Connection to an address of a threat list, ws-01, 2']);
    expect(await stateOf(other)).toMatchObject({ state: 'done', found: 0 });
  });
});

describe('an event that a list had something of already (S55)', () => {
  it('says instead what a newer one has of its file, and raises its alert', async () => {
    const runs = { Hashes: `SHA256=${FILE}`, 'destination.ip': '203.0.113.9' };
    await store(
      windows(2, 'ws-01', runs),
      windows(3, 'ws-02', { 'destination.ip': '203.0.113.9' }),
    );
    await bring('Addresses', '203.0.113.9');
    await look();
    expect(raised()).toHaveLength(2);

    const files = await bring('Files', FILE);
    await look();
    expect(await marks()).toEqual([
      `${FILE} in Hashes, Files`,
      '203.0.113.9 in destination.ip, Addresses',
    ]);
    expect(raised().toSorted()).toEqual([
      'Connection to an address of a threat list, ws-01, 1',
      'Connection to an address of a threat list, ws-02, 1',
      'File of a threat list, ws-01, 1',
    ]);
    expect(await stateOf(files)).toMatchObject({ state: 'done', found: 1 });

    // Nothing says more than a file, so it is not looked at again.
    await bring('Everything', FILE, '203.0.113.0/24');
    await look();
    expect((await marks())[0]).toBe(`${FILE} in Hashes, Files`);
    expect(sink.list()).toHaveLength(3);
  });

  it('knows which fields say less than another one', () => {
    expect(saysLessThan('Hashes')).not.toContain('filehash');
    expect(saysLessThan('Hashes')).toContain('dns.question.name');
    expect(saysLessThan('destination.ip')).toEqual(['source.ip']);
    expect(saysLessThan('source.ip')).toEqual([]);
    for (const field of VALUE_FIELDS) expect(saysLessThan(field)).toContain('source.ip');
  });
});

describe('the events of every source', () => {
  it('are looked at when they can have something of a list', async () => {
    // Sysmon for Linux arrives through the journal, which is how the demo and the guide send it.
    await store(
      event(1, 'journald', { host: 'app-01', fields: { 'destination.ip': '203.0.113.9' } }),
      event(1, 'sysmon_linux', { host: 'app-02', fields: { 'destination.ip': '203.0.113.9' } }),
    );
    await bring('Bad', '203.0.113.9');
    await look();
    expect(raised().sort()).toEqual([
      'Connection to an address of a threat list, app-01, 1',
      'Connection to an address of a threat list, app-02, 1',
    ]);
  });

  it('are those of which the stored events are read: every kind of log that there is', () => {
    const left = new Set<SourceType>();
    for (const [source, events] of corpus()) {
      const has = events.some((one) => valuesOf(one).some(({ field }) => field !== 'source.ip'));
      if (has && !SOURCES_WITH_VALUES.includes(source)) left.add(source);
    }
    // A source in this list is compared when it arrives and never looked for afterwards.
    expect([...left]).toEqual([]);
  });
});

describe('what was past its date and comes back', () => {
  const TEN_DAYS_AGO = new Date(NOW.getTime() - 10 * DAY);
  const goes = { 'destination.ip': '203.0.113.9' };
  const then = () => TEN_DAYS_AGO;

  it('is looked for in what arrived meanwhile, when the list is brought again', async () => {
    // Brought ten days ago and good for three: nothing has been compared with it for a week.
    const id = await bringAt({ name: 'Daily', at: TEN_DAYS_AGO, days: 3 }, '203.0.113.9');
    await look({ now: then });
    await store(windows(2, 'ws-01', goes));
    expect(await look()).toBe(false);
    expect(raised()).toEqual([]);

    // The file of today has the same address in it: it is not new, and it is good again.
    await bringAgain(id, '203.0.113.9');
    expect(await stateOf(id)).toMatchObject({ state: 'waiting' });
    await look();
    expect(await marks()).toEqual(['203.0.113.9 in destination.ip, Daily']);
    expect(raised()).toEqual(['Connection to an address of a threat list, ws-01, 1']);
  });

  it('is looked for when somebody says that the list is good for longer', async () => {
    const id = await bringAt({ name: 'Daily', at: TEN_DAYS_AGO, days: 3 }, '203.0.113.9');
    await look({ now: then });
    await store(windows(2, 'ws-01', goes));
    const say = (days: number | null) =>
      withTransaction(db.pool, (client) =>
        updateIndicatorList(
          client,
          id,
          { name: 'Daily', origin: null, terms: null, days, enabled: true },
          NOW,
        ),
      );
    // Still past its date: there is nothing to look for.
    await say(5);
    expect(await look()).toBe(false);
    expect(raised()).toEqual([]);
    await say(null);
    await look();
    expect(raised()).toEqual(['Connection to an address of a threat list, ws-01, 1']);
    // What it says later of a list that is good changes nothing of what was looked for.
    await say(30);
    expect(await stateOf(id)).toMatchObject({ state: 'done' });
  });

  it('is looked for when it is one indicator that a newer file gives another date', async () => {
    const passed = new Date(NOW.getTime() - 5 * DAY).toISOString();
    const later = new Date(NOW.getTime() + 5 * DAY).toISOString();
    const id = await bringAt(
      { name: 'Dated', at: TEN_DAYS_AGO, days: null },
      'indicator,expires',
      `203.0.113.9,${passed}`,
      '203.0.113.10,',
    );
    await look({ now: then });
    // Its date passed five days ago, so this was compared with nothing.
    await store(windows(2, 'ws-01', goes));
    expect(await look()).toBe(false);
    expect(raised()).toEqual([]);

    await bringAgain(id, 'indicator,expires', `203.0.113.9,${later}`, '203.0.113.10,');
    await look();
    expect(await marks()).toEqual(['203.0.113.9 in destination.ip, Dated']);
    expect(raised()).toEqual(['Connection to an address of a threat list, ws-01, 1']);
    expect(await stateOf(id)).toMatchObject({ state: 'done', found: 1 });
  });
});

describe('a list with what is normal here', () => {
  it('is left when it is in too many events, and the others go on', async () => {
    const office = { 'destination.ip': '198.51.100.7' };
    const bad = { 'destination.ip': '203.0.113.9' };
    await store(
      windows(0, 'ws-01', bad),
      ...[0, 1, 1, 1, 2, 3].map((day) => windows(day, 'ws-01', office)),
      windows(1, 'ws-02', bad),
      windows(3, 'ws-03', bad),
    );
    const normal = await bring('Office', '198.51.100.7');
    const threats = await bring('Bad', '203.0.113.9');
    expect(await look({ maxMatches: 4 })).toBe(false);

    expect(await stateOf(normal)).toMatchObject({ state: 'too-many', found: 4 });
    expect(await stateOf(threats)).toMatchObject({ state: 'done', events: 9, found: 3 });
    expect((await marks()).filter((mark) => mark.endsWith('Office'))).toHaveLength(4);
    expect((await marks()).filter((mark) => mark.endsWith('Bad'))).toHaveLength(3);
    expect(log.warn).toHaveBeenCalledWith({ lists: ['Office'] }, expect.any(String));

    // It does not begin again on its own.
    expect(await look({ maxMatches: 4 })).toBe(false);
    expect(await stateOf(normal)).toMatchObject({ state: 'too-many', found: 4 });
  });
});

describe('a server that stops halfway', () => {
  it('goes on when it starts again, and counts nothing twice', async () => {
    const goes = { 'destination.ip': '203.0.113.9' };
    await store(...[0, 1, 2, 3].map((day) => windows(day, 'ws-01', goes)));
    const id = await bring('Bad', '203.0.113.9');
    const stop = new AbortController();
    published.mockImplementationOnce(() => stop.abort());
    await expect(look({}, stop.signal)).rejects.toThrow(/abort/i);
    expect(await marks()).toHaveLength(1);
    expect(await stateOf(id)).toMatchObject({ state: 'running' });

    expect(await look()).toBe(false);
    expect(await marks()).toHaveLength(4);
    expect(raised()).toEqual(['Connection to an address of a threat list, ws-01, 4']);
    expect(await listIndicatorLists(db.pool, NOW)).toMatchObject([{ matches: 4 }]);
  });
});
