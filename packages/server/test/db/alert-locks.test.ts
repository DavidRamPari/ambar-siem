/**
 * Who changes several alerts at once (review of S32 to S36): new events that fold into the ones
 * that are open, and somebody who closes them, by hand or with their case. All of them take the
 * alerts in the same order, so none has what another one waits for while it waits for it.
 */
import { DEFAULT_TENANT_ID, type DestinationRules } from '@centinela/shared';
import type { PoolClient } from 'pg';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createPgAlertSink } from '../../src/db/alert-sink.js';
import { triageAlerts } from '../../src/db/alerts.js';
import { withTransaction } from '../../src/db/sql.js';
import { insertDestination, lockDestination } from '../../src/notify/store.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { MINUTE, ago, testCandidate } from '../helpers/seed.js';

const FIRST = '01930f6e-8a4b-7c2d-9e1f-000000000001';
const SECOND = '01930f6e-8a4b-7c2d-9e1f-000000000002';

let db: TestDatabase;
beforeEach(async () => {
  db = await createTestDatabase();
});
afterEach(() => db.cleanup());

/** Resolves when somebody of this database waits for what another one has. */
async function somebodyWaits(): Promise<'waits'> {
  for (;;) {
    const { rowCount } = await db.pool.query(
      `SELECT 1 FROM pg_stat_activity WHERE application_name = $1 AND wait_event_type = 'Lock'`,
      [db.schema],
    );
    if (rowCount !== 0) return 'waits';
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

describe('two who change the same alerts', () => {
  const again = [
    testCandidate({ firstSeen: ago(5 * MINUTE), dedupKey: 'second' }),
    testCandidate({ firstSeen: ago(5 * MINUTE), dedupKey: 'first' }),
  ];
  // The second one is the first of the table and the last one that was seen.
  beforeEach(async () => {
    const ids = [SECOND, FIRST];
    const sink = createPgAlertSink(db.pool, { newId: () => ids.shift() ?? crypto.randomUUID() });
    for (const [dedupKey, age] of [
      ['second', 6 * MINUTE],
      ['first', 9 * MINUTE],
    ] as const) {
      await sink.upsert([testCandidate({ firstSeen: ago(age), dedupKey })]);
    }
  });

  const hold = (client: PoolClient, id: string) =>
    client.query('SELECT 1 FROM alerts WHERE id = $1 FOR NO KEY UPDATE', [id]);

  it.each([
    [
      'somebody who closes them',
      () =>
        triageAlerts(db.pool, [SECOND, FIRST], { status: 'closed', resolution: 'true_positive' }),
    ],
    ['new events of both', () => createPgAlertSink(db.pool).upsert(again)],
  ])('do not wait for each other: %s', async (_who, change) => {
    let changing: Promise<unknown> = Promise.resolve();
    await withTransaction(db.pool, async (client) => {
      await hold(client, FIRST);
      changing = change();
      await somebodyWaits();
      // Whoever waits for the first one does not have the second one.
      await hold(client, SECOND);
    });
    await changing;
    const { rows } = await db.pool.query<{ changed: number }>(
      `SELECT count(*)::int AS changed FROM alerts WHERE status = 'closed' OR count = 2`,
    );
    expect(rows).toEqual([{ changed: 2 }]);
  });
});

describe('an alert and the messages of a destination', () => {
  const rules: DestinationRules = {
    level: 'low',
    hours: null,
    cases: true,
    summaryAt: '08:00',
    summaryOf: 'week',
    timeZone: 'America/Lima',
  };

  it('do not wait for each other: a long summary does not hold back an alert', async () => {
    const id = crypto.randomUUID();
    await insertDestination(
      db.pool,
      { id, kind: 'webhook', summaryDay: null, now: new Date() },
      {
        name: 'one',
        settings: {},
        credentials: Buffer.alloc(40),
        host: 'example.org',
        language: 'es',
        rules,
        dashboardUrl: null,
        enabled: true,
      },
    );
    const raised = await withTransaction(db.pool, async (client) => {
      // The notifier has it while it makes the message.
      expect(await lockDestination(client, id)).toBeDefined();
      const raising = createPgAlertSink(db.pool).upsert([
        testCandidate({ firstSeen: ago(MINUTE) }),
      ]);
      const first = await Promise.race([raising.then(() => 'raised'), somebodyWaits()]);
      return { first, raising };
    });
    expect(raised.first).toBe('raised');
    await raised.raising;
    const { rows } = await db.pool.query(
      'SELECT count(*)::int AS notices FROM notices WHERE tenant_id = $1 AND destination_id = $2',
      [DEFAULT_TENANT_ID, id],
    );
    expect(rows).toEqual([{ notices: 1 }]);
    // Another process leaves alone what this one has.
    await withTransaction(db.pool, async (client) => {
      await lockDestination(client, id);
      await withTransaction(db.pool, async (other) => {
        expect(await lockDestination(other, id)).toBeUndefined();
      });
    });
  });
});
