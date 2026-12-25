import { join } from 'node:path';
import { deliveries } from '@centinela/loggen';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadDeliveries, type Delivery, type LoadStep } from '../../src/capacity/load.js';
import {
  measureStorage,
  median,
  pickValues,
  readPlan,
  SEARCHES,
  timeSearch,
} from '../../src/capacity/measure.js';
import { loadRuleSet } from '../../src/detection/index.js';
import { repoRoot } from '../../src/paths.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const HOUR_MS = 60 * 60 * 1000;
const START_MS = Date.parse('2026-10-20T00:00:00Z');
const LINES_PER_DELIVERY = 25;

/** A day of the demo with at most 25 lines per file and hour: enough for every search. */
function* smallDay(): Generator<Delivery> {
  for (const delivery of deliveries({ seed: 42, days: 1, sites: 1, startMs: START_MS })) {
    yield { ...delivery, lines: delivery.lines.slice(0, LINES_PER_DELIVERY) };
  }
}

describe('median', () => {
  it('is the middle value, or the average of the two in the middle', () => {
    expect(median([9, 1, 5])).toBe(5);
    expect(median([1, 2, 3, 10])).toBe(2.5);
    expect(() => median([])).toThrow(RangeError);
  });
});

describe('readPlan', () => {
  it('lists the scans from the inside out and counts the rows read in vain, per loop', () => {
    const plan = readPlan([
      {
        'Execution Time': 12.5,
        Plan: {
          'Node Type': 'Limit',
          'Shared Hit Blocks': 100,
          'Shared Read Blocks': 20,
          Plans: [
            {
              'Node Type': 'Nested Loop',
              Plans: [
                { 'Node Type': 'Seq Scan', 'Relation Name': 'alerts' },
                { 'Node Type': 'Function Scan' },
                {
                  'Node Type': 'Index Scan',
                  'Index Name': 'events_ts_idx',
                  'Relation Name': 'events',
                  'Rows Removed by Filter': 30,
                  'Rows Removed by Index Recheck': 5,
                  'Actual Loops': 2,
                },
              ],
            },
          ],
        },
      },
    ]);
    expect(plan).toEqual({
      scans: ['Seq Scan alerts', 'Index Scan events_ts_idx'],
      days: 0,
      discarded: 70,
      pages: 120,
      ms: 12.5,
    });
  });

  it('puts the days of `events` together and leaves out those it never had to read', () => {
    const day = (date: string, loops: number) => ({
      'Node Type': 'Index Scan',
      'Index Name': `events_${date}_pkey`,
      'Relation Name': `events_${date}`,
      'Rows Removed by Filter': 3,
      'Actual Loops': loops,
    });
    const parts = new Map(
      ['20261020', '20261021', '20261022'].flatMap((date) => [
        [`events_${date}`, 'events'],
        [`events_${date}_pkey`, 'events_pkey'],
      ]),
    );
    const plan = readPlan(
      [
        {
          'Execution Time': 1,
          Plan: {
            'Node Type': 'Append',
            Plans: [day('20261022', 1), day('20261021', 1), day('20261020', 0)],
          },
        },
      ],
      parts,
    );
    expect(plan).toMatchObject({ scans: ['Index Scan events_pkey'], days: 2, discarded: 6 });
  });

  it('refuses what is not a plan', () => {
    expect(() => readPlan([])).toThrow();
  });
});

describe('a loaded database', () => {
  let db: TestDatabase;
  let steps: LoadStep[];
  const progress: number[] = [];

  beforeAll(async () => {
    db = await createTestDatabase();
    steps = await loadDeliveries(db.pool, smallDay(), {
      startMs: START_MS,
      onProgress: (stored) => progress.push(stored),
    });
    await db.pool.query('ANALYZE');
  }, 120_000);
  afterAll(() => db.cleanup());

  it('holds every line, with the ids and arrival times of the day it was delivered', async () => {
    const { rows } = await db.pool.query<{ events: number; in_order: boolean; hours: number }>(
      `SELECT count(*)::int AS events, bool_and(in_order) AS in_order,
              count(DISTINCT ingested_at)::int AS hours
         FROM (SELECT ingested_at, ingested_at >= lag(ingested_at, 1, ingested_at) OVER (ORDER BY id) AS in_order
                 FROM events) AS e`,
    );
    const events = steps.reduce((sum, step) => sum + step.events, 0);
    expect(rows[0]).toMatchObject({ events, in_order: true });
    expect(rows[0]?.hours).toBeGreaterThanOrEqual(24);
    expect(progress.at(-1)).toBe(events);
    expect(steps.every((step) => step.storeSeconds > 0 && step.storeSeconds < step.seconds)).toBe(
      true,
    );
  });

  it('measures the days, each index and each source', async () => {
    const storage = await measureStorage(db.pool);
    expect(storage.events).toBe(steps.reduce((sum, step) => sum + step.events, 0));
    expect(storage.indexes.map((index) => index.name)).toContain('events_words');
    expect(storage.sources.map((source) => source.source).sort()).toEqual([
      'journald',
      'linux_auth',
      'nginx_access',
      'sysmon',
      'windows_event',
    ]);
    for (const source of storage.sources) {
      expect(source.rowBytes).toBeGreaterThan(source.messageBytes);
      expect(source.fieldsBytes).toBeGreaterThan(0);
    }
    const parts = storage.indexes.reduce((sum, index) => sum + index.bytes, storage.tableBytes);
    expect(storage.totalBytes).toBeGreaterThanOrEqual(parts);
  });

  it('times every search and says how each of its statements finds the rows', async () => {
    const now = new Date(START_MS + 25 * HOUR_MS);
    const rules = loadRuleSet(join(repoRoot, 'rules'));
    const picks = await pickValues(db.pool, now);
    const context = { now, start: new Date(START_MS), picks, rules };
    const statements: Record<string, readonly [number, number]> = {
      // One more to know which days are counted, and another one in their transaction (S53).
      overview: [6, 8],
      hunt: [0, 0],
    };
    for (const search of SEARCHES) {
      const result = await timeSearch(db.pool, search, context, 2);
      expect(result.medianMs, search.id).toBeGreaterThan(0);
      expect(result.slowestMs, search.id).toBeGreaterThanOrEqual(result.medianMs);
      // A rule reads through a cursor of its own, which is not one of the pool's statements, and
      // what is looked for among the events takes a few to find the shortest way (S20-13).
      const [least, most] = statements[search.id.split('-')[0] ?? ''] ?? [1, 6];
      expect(result.statements.length, search.id).toBeGreaterThanOrEqual(least);
      expect(result.statements.length, search.id).toBeLessThanOrEqual(most);
      expect(result.statements.every((plan) => plan.scans.length > 0)).toBe(true);
    }
  }, 60_000);
});
