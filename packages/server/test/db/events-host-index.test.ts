/**
 * Searching events by host reads an index (S18-04). The search ignores case, so an index on
 * the name as it is stored cannot answer it: a name with no events read the whole table.
 */
import { randomUUID } from 'node:crypto';
import type { NormalizedEvent } from '@centinela/shared';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { readDayParts, readPlan, recordStatements } from '../../src/capacity/measure.js';
import { listEvents } from '../../src/db/events-read.js';
import { createEventStore } from '../../src/db/events-write.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const START_MS = Date.parse('2026-10-20T00:00:00Z');
const EVENTS = 5000;

const event = (n: number): NormalizedEvent => ({
  id: randomUUID(),
  ts: new Date(START_MS + n * 1000).toISOString(),
  ingestedAt: new Date(START_MS + n * 1000).toISOString(),
  source: 'linux_auth',
  host: n === 0 ? 'Retired-07' : `web-0${n % 5}`,
  logsources: [{ product: 'linux', service: 'auth' }],
  category: 'authentication',
  action: 'ssh_login',
  outcome: 'success',
  message: `Accepted password for deploy, event ${n}`,
  fields: {},
});

describe('searching events by host', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
    await createEventStore(db.pool).insertMany(Array.from({ length: EVENTS }, (_, n) => event(n)));
    await db.pool.query('ANALYZE events');
  });
  afterAll(() => db.cleanup());

  async function search(host: string) {
    const { pool, statements } = recordStatements(db.pool);
    const range = { from: new Date(START_MS), to: new Date(START_MS + EVENTS * 1000) };
    const page = await listEvents(pool, { ...range, host, limit: 50 });
    const [statement] = statements;
    const { rows } = await db.pool.query<{ 'QUERY PLAN': unknown }>(
      `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ${statement?.text ?? ''}`,
      statement?.values,
    );
    return { page, plan: readPlan(rows[0]?.['QUERY PLAN'], await readDayParts(db.pool)) };
  }

  it('finds the one event of a machine that stopped sending, whatever the case', async () => {
    const { page, plan } = await search('RETIRED-07');
    expect(page.items.map((item) => item.host)).toEqual(['Retired-07']);
    expect(plan.scans.join(' ')).toContain('events_host_lower_ts_idx');
    expect(plan.discarded).toBe(0);
  });

  it('answers for a name that has no events without reading those of the others', async () => {
    const { page, plan } = await search('web-99');
    expect(page.items).toEqual([]);
    expect(plan.discarded).toBe(0);
    expect(plan.pages).toBeLessThan(10);
  });
});
