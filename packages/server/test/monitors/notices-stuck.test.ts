/**
 * `centinela-notices-stuck` (S34, ARCHITECTURE §7.1) with an injected clock: a destination that
 * has got nothing for an hour raises one alert, which the others are told.
 */
import { DEFAULT_TENANT_ID } from '@centinela/shared';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPgAlertSink } from '../../src/db/alert-sink.js';
import { NOTICES_STUCK, createMonitorRunner, monitorMeta } from '../../src/monitors/index.js';
import { noticesStuckCandidates } from '../../src/monitors/notices-stuck.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { HOUR, MINUTE } from '../helpers/seed.js';

const T0 = Date.parse('2026-12-24T12:00:00.000Z');
const at = (ms: number) => new Date(T0 + ms);
const ONE = '01930f6e-8a4b-7c2d-9e1f-00000000d001';
const TWO = '01930f6e-8a4b-7c2d-9e1f-00000000d002';

describe('centinela-notices-stuck: candidates', () => {
  const none = new Map<string, Date>();
  const keys = (...args: Parameters<typeof noticesStuckCandidates>) =>
    noticesStuckCandidates(...args).map(({ dedupKey }) => dedupKey);

  it('raises one for each destination that has been failing for an hour', () => {
    const failing = [
      { id: ONE, since: at(0) },
      { id: TWO, since: at(MINUTE) },
    ];
    expect(keys(failing, none, at(HOUR - 1))).toEqual([]);
    expect(keys(failing, none, at(HOUR))).toEqual([`centinela-notices-stuck|${ONE}`]);
    expect(keys(failing, none, at(HOUR + MINUTE))).toHaveLength(2);
    expect(noticesStuckCandidates(failing, none, at(HOUR))[0]).toMatchObject({
      rule: { id: NOTICES_STUCK.id, type: 'system', level: 'high' },
      host: null,
      firstSeen: at(0).toISOString(),
      lastSeen: at(HOUR).toISOString(),
    });
  });

  it('says it once for each time that it begins', () => {
    const raised = new Map([[`centinela-notices-stuck|${ONE}`, at(HOUR)]]);
    expect(keys([{ id: ONE, since: at(0) }], raised, at(9 * HOUR))).toEqual([]);
    expect(keys([{ id: ONE, since: at(2 * HOUR) }], raised, at(9 * HOUR))).toHaveLength(1);
  });
});

describe('centinela-notices-stuck: with the database', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('raises an alert that waits for the destinations that do work', async () => {
    const add = (id: string, failingSince: Date | null, enabled = true) =>
      db.pool.query(
        `INSERT INTO destinations (tenant_id, id, kind, name, settings, credentials, host,
                                   language, rules, enabled, failing_since, error_code, error_at,
                                   created_at, updated_at)
         VALUES ($1, $2, 'slack', $3, '{}', $4, 'hooks.slack.com', 'en', $5, $6, $7::timestamptz,
                 CASE WHEN $7 IS NULL THEN NULL ELSE 'gone' END, $7::timestamptz, $8, $8)`,
        [
          DEFAULT_TENANT_ID,
          id,
          id,
          Buffer.alloc(40),
          { level: 'high', hours: null, cases: false, summaryAt: null, timeZone: 'UTC' },
          enabled,
          failingSince?.toISOString() ?? null,
          at(0),
        ],
      );
    await add(ONE, at(0));
    await add(TWO, null);
    // Nobody waits for one that somebody turned off.
    await add('01930f6e-8a4b-7c2d-9e1f-00000000d003', at(0), false);
    let clock = at(0);
    const monitors = createMonitorRunner({
      pool: db.pool,
      sink: createPgAlertSink(db.pool, { now: () => clock }),
      now: () => clock,
      graceMs: 0,
      maxGapMs: 10 * HOUR,
    });
    const created: number[] = [];
    for (const minutes of [59, 60, 61, 300]) {
      clock = at(minutes * MINUTE);
      created.push(await monitors.runOnce());
    }
    expect(created).toEqual([0, 1, 0, 0]);
    const { rows } = await db.pool.query<{ destination_id: string; rule_id: string }>(
      `SELECT n.destination_id, a.rule_id FROM notices n JOIN alerts a ON a.id = n.subject_id
        ORDER BY 1`,
    );
    expect(rows).toEqual([
      { destination_id: ONE, rule_id: NOTICES_STUCK.id },
      { destination_id: TWO, rule_id: NOTICES_STUCK.id },
    ]);
    expect(monitorMeta(NOTICES_STUCK.id)).toBe(NOTICES_STUCK);
  });
});
