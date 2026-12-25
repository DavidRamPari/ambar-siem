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
} from '../../src/db/indicators.js';
import { corpus } from '../db/event-corpus.js';
import { FIELDS, createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { withTransaction } from '../../src/db/sql.js';
import { createEngine } from '../../src/detection/engine.js';
import { lookBack, type LookBackOptions } from '../../src/indicators/look-back.js';
import { ListReader } from '../../src/indicators/read-list.js';
import { valuesOf } from '../../src/indicators/values.js';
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

/** A list with these lines in it, which waits to be looked for. */
async function bring(name: string, ...lines: string[]): Promise<string> {
  const reader = new ListReader(NOW);
  async function* entries() {
    yield* await Promise.resolve(lines.flatMap((line) => reader.read(line)));
  }
  return withTransaction(db.pool, async (client) => {
    const draft = { name, origin: null, terms: null, days: null };
    const made = await createIndicatorList(client, draft, 'ana', NOW);
    if (typeof made === 'string') throw new Error(made);
    await bringIndicators(client, made.id, entries(), { mode: 'replace', by: 'ana', at: NOW });
    return made.id;
  });
}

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
