/**
 * `centinela-archive-stuck` (S22, ARCHITECTURE §7.1) with an injected clock: an archive that
 * has not worked for an hour raises one alert, and another one only if it fails again later.
 */
import { alertDetailResponseSchema, alertsPageSchema } from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createPgAlertSink } from '../../src/db/alert-sink.js';
import { ARCHIVE_STUCK, archiveStuckCandidates } from '../../src/monitors/archive-stuck.js';
import { createMonitorRunner, monitorMeta } from '../../src/monitors/index.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { HOUR, MINUTE } from '../helpers/seed.js';

const T0 = Date.parse('2026-12-22T12:00:00.000Z');
const at = (ms: number) => new Date(T0 + ms);

describe('centinela-archive-stuck: candidates', () => {
  it('raises once the archive has been without working for an hour', () => {
    expect(archiveStuckCandidates(null, undefined, at(HOUR))).toEqual([]);
    expect(archiveStuckCandidates(at(0), undefined, at(HOUR - 1))).toEqual([]);
    expect(archiveStuckCandidates(at(0), undefined, at(HOUR))).toEqual([
      {
        rule: {
          id: 'centinela-archive-stuck',
          title: 'The archive of events is not working',
          type: 'system',
          level: 'medium',
          techniques: [],
          tactics: [],
          author: 'Ámbar',
          url: null,
          license: 'AGPL-3.0-only',
        },
        dedupKey: 'centinela-archive-stuck',
        groupKey: null,
        eventIds: [],
        firstSeen: at(0).toISOString(),
        lastSeen: at(HOUR).toISOString(),
        host: null,
        entities: { ips: [], users: [], hosts: [] },
      },
    ]);
  });

  it('says it once for each time that it stops working', () => {
    expect(archiveStuckCandidates(at(0), at(HOUR), at(2 * HOUR))).toEqual([]);
    expect(archiveStuckCandidates(at(3 * HOUR), at(HOUR), at(4 * HOUR))).toHaveLength(1);
  });
});

describe('centinela-archive-stuck: with the database and an injected clock', () => {
  let db: TestDatabase;
  let clock = at(0);
  let since: Date | null = null;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());
  beforeEach(async () => {
    await db.pool.query('DELETE FROM alerts');
    clock = at(0);
    since = null;
  });
  const runner = (graceMs?: number) =>
    createMonitorRunner({
      pool: db.pool,
      sink: createPgAlertSink(db.pool),
      archive: { failingSince: () => since },
      now: () => clock,
      maxGapMs: 10 * HOUR,
      ...(graceMs === undefined ? {} : { graceMs }),
    });

  it('raises one alert while it lasts, and another one when it happens again', async () => {
    const monitors = runner(0);
    expect(await monitors.runOnce()).toBe(0);
    since = at(MINUTE);
    const created: number[] = [];
    for (const minutes of [30, 61, 62, 180]) {
      clock = at(minutes * MINUTE);
      created.push(await monitors.runOnce());
    }
    expect(created).toEqual([0, 1, 0, 0]);
    since = null;
    clock = at(4 * HOUR);
    expect(await monitors.runOnce()).toBe(0);
    since = at(5 * HOUR);
    clock = at(6 * HOUR);
    expect(await monitors.runOnce()).toBe(1);

    const { app } = createTestApp({ pool: db.pool });
    // With the days of this clock: without them the list is of the last 24 hours of the real one.
    const list = await request(app)
      .get('/api/alerts')
      .query({ from: at(0).toISOString(), to: at(7 * HOUR).toISOString() })
      .expect(200);
    const { items } = alertsPageSchema.parse(list.body);
    expect(items).toMatchObject([
      { ruleId: ARCHIVE_STUCK.id, ruleType: 'system', host: null, count: 1 },
      { ruleId: ARCHIVE_STUCK.id, firstSeen: at(MINUTE).toISOString() },
    ]);
    const detail = await request(app).get(`/api/alerts/${items[0]?.id}`).expect(200);
    expect(alertDetailResponseSchema.parse(detail.body)).toMatchObject({
      rule: null,
      monitor: ARCHIVE_STUCK,
      events: [],
      why: null,
    });
    expect(monitorMeta(ARCHIVE_STUCK.id)).toBe(ARCHIVE_STUCK);
  });

  it('waits like the others after a start or a break of the server', async () => {
    since = at(-10 * HOUR);
    const monitors = runner();
    expect(await monitors.runOnce()).toBe(0);
    clock = at(44 * MINUTE);
    expect(await monitors.runOnce()).toBe(0);
    clock = at(46 * MINUTE);
    expect(await monitors.runOnce()).toBe(1);
  });
});
