/**
 * Asking for the events of a host, a source or an action reads the index of words (S20b).
 * They had an index each. Without one, a name with no events would read the whole period
 * (S18-04).
 */
import { randomUUID } from 'node:crypto';
import { parseSearch, type NormalizedEvent } from '@centinela/shared';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { readDayParts, readPlan, recordStatements } from '../../src/capacity/measure.js';
import { listEvents, type EventConditions } from '../../src/db/events-read.js';
import { createEventStore } from '../../src/db/events-write.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const START_MS = Date.parse('2026-10-20T00:00:00Z');
const EVENTS = 5000;

/** The first one has a host, a source and an action that no other has. */
const event = (n: number): NormalizedEvent => ({
  id: randomUUID(),
  ts: new Date(START_MS + n * 1000).toISOString(),
  ingestedAt: new Date(START_MS + n * 1000).toISOString(),
  source: n === 0 ? 'fortigate' : 'linux_auth',
  host: n === 0 ? 'Retired-07' : `web-0${n % 5}`,
  logsources: [],
  category: 'authentication',
  action: n === 0 ? 'vpn_login' : 'ssh_login',
  outcome: 'success',
  message: `Accepted password for deploy, event ${n}`,
  fields: {},
});

describe('searching events by host, source or action', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
    await createEventStore(db.pool).insertMany(Array.from({ length: EVENTS }, (_, n) => event(n)));
    // The index keeps the newest entries in a list, until a vacuum puts them in their place.
    await db.pool.query('VACUUM ANALYZE events');
  });
  afterAll(() => db.cleanup());

  async function search(conditions: Partial<EventConditions>) {
    const { pool, statements } = recordStatements(db.pool);
    const range = { from: new Date(START_MS), to: new Date(START_MS + EVENTS * 1000) };
    const page = await listEvents(pool, { ...range, ...conditions, limit: 50 });
    // The first ones say which way is shorter, and the last gives the whole answer (S20-13).
    const statement = statements.at(-1);
    const { rows } = await db.pool.query<{ 'QUERY PLAN': unknown }>(
      `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ${statement?.text ?? ''}`,
      statement?.values,
    );
    return { page, plan: readPlan(rows[0]?.['QUERY PLAN'], await readDayParts(db.pool)) };
  }

  const written = (text: string) => {
    const parsed = parseSearch(text);
    if (!parsed.ok) throw new Error(parsed.error.code);
    return { search: parsed.search };
  };

  it.each([
    ['a host, whatever its case', { host: 'RETIRED-07' }],
    ['a source', { source: 'fortigate' as const }],
    ['an action', { action: 'vpn_login' }],
    ['a host in the box', written('host:retired-07')],
    ['a source in the box', written('source:fortigate')],
    ['an action in the box', written('action:vpn_login')],
  ])('finds the one event of %s', async (_, conditions) => {
    const { page, plan } = await search(conditions);
    expect(page.items.map((item) => item.host)).toEqual(['Retired-07']);
    expect(plan.scans.join(' ')).toContain('events_words');
    expect(plan.discarded).toBe(0);
  });

  it('answers for a name that has no events without reading those of the others', async () => {
    const { page, plan } = await search({ host: 'web-99' });
    expect(page.items).toEqual([]);
    // One event says both words: web-04, "event 99".
    expect(plan.discarded).toBe(1);
    expect(plan.pages).toBeLessThan(20);
  });
});
