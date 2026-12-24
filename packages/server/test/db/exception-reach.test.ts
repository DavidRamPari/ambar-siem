/**
 * What an exception would have done (S26), over many alerts: how much of them is in memory at
 * the same time. The rest of it is in `test/routes/exceptions.test.ts`.
 */
import { MAX_ALERT_EVENTS } from '@centinela/shared';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPgAlertSink } from '../../src/db/alert-sink.js';
import { createEventDays } from '../../src/db/event-days.js';
import { createEventStore } from '../../src/db/events-write.js';
import { exceptionReach } from '../../src/db/exception-reach.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { ago, MINUTE, RULES, testCandidate, testEvent } from '../helpers/seed.js';

describe('what an exception would have done, over many alerts (S18-S31 review)', () => {
  let db: TestDatabase;
  const ALERTS = 12;
  beforeAll(async () => {
    db = await createTestDatabase();
    const store = createEventStore(db.pool, createEventDays(db.pool));
    const sink = createPgAlertSink(db.pool);
    for (let n = 0; n < ALERTS; n += 1) {
      const user = `user${n}`;
      const events = [1, 2].map((i) =>
        testEvent({ ts: ago((n * 2 + i) * MINUTE), user, fields: { 'user.name': user } }),
      );
      expect(await store.insertMany(events)).toBeUndefined();
      await sink.upsert(
        events.map(({ id, ts }) =>
          testCandidate({ dedupKey: `sudo|${user}`, eventIds: [id], firstSeen: ts, users: [user] }),
        ),
      );
    }
  });
  afterAll(() => db.cleanup());

  it('reads the events of a few alerts at a time', async () => {
    // An event can be 72,000 characters and an alert holds a hundred. With the events of fifty
    // alerts in one answer, one request took 850 MiB.
    const asked: number[] = [];
    const watched = new Proxy(db.pool, {
      get(pool, key) {
        if (key !== 'query') return Reflect.get(pool, key, pool) as unknown;
        return (text: string, values?: unknown[]) => {
          const [ids] = values ?? [];
          if (text.includes('alert_events') && Array.isArray(ids)) asked.push(ids.length);
          return pool.query(text, values);
        };
      },
    });
    const conditions = [{ field: 'user.name', kind: 'starts' as const, values: ['user'] }];
    const since = new Date(Date.now() - 60 * MINUTE);
    const reach = await exceptionReach(
      watched,
      { ruleId: RULES.notInSudoers.id, conditions },
      since,
      () => null,
    );
    expect(reach).toMatchObject({ alerts: ALERTS, looked: ALERTS, covered: ALERTS, open: ALERTS });
    expect(asked.reduce((sum, n) => sum + n, 0)).toBe(ALERTS);
    expect(Math.max(...asked) * MAX_ALERT_EVENTS).toBeLessThanOrEqual(500);
  });
});
