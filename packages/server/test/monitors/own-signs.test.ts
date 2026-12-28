/**
 * The monitors about Ámbar itself (S46, S45, S41, S58, ARCHITECTURE §7.1) with an injected clock:
 * a log that somebody changed, a disk about to fill, more than it can take, hosts that send what
 * nobody can read or date, a connector that cannot read, a certificate that ends and no good copy
 * of the database.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createPgAlertSink } from '../../src/db/alert-sink.js';
import { insertSample, signsNow } from '../../src/health/store.js';
import {
  COPIES_FAILING,
  createMonitorRunner,
  DISK_LOW,
  HOST_LATE,
  INGEST_BUSY,
  LINES_UNREAD,
  RECORDS_CHANGED,
  SET_ASIDE,
  monitorMeta,
} from '../../src/monitors/index.js';
import { ownSignCandidates } from '../../src/monitors/own-signs.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { HOUR, MINUTE } from '../helpers/seed.js';

const T0 = Date.parse('2026-12-25T00:00:00.000Z');
const at = (minutes: number) => new Date(T0 + minutes * MINUTE);
const UNREAD = 'lines_unread|nginx_access|web-02';

describe('candidates', () => {
  const none = new Map<string, Date>();
  const keys = (...args: Parameters<typeof ownSignCandidates>) =>
    ownSignCandidates(...args).map(({ dedupKey }) => dedupKey);
  const signs = [
    'disk_low',
    'ingest_busy',
    UNREAD,
    'hosts_late|linux_auth|db-01',
    'copies_failing',
  ].map((sign) => ({ sign, since: at(0) }));

  it('wait until each one has lasted long enough', () => {
    const disk = 'centinela-disk-low';
    const unread = 'centinela-lines-unread|nginx_access|web-02';
    expect(keys(signs, none, at(9))).toEqual([]);
    expect(keys(signs, none, at(10))).toEqual([disk]);
    expect(keys(signs, none, at(30))).toEqual([disk, unread]);
    expect(keys(signs, none, at(60))).toEqual([
      disk,
      'centinela-ingest-busy',
      unread,
      'centinela-host-late|linux_auth|db-01',
      'centinela-copies-failing',
    ]);
  });

  it('of a collector that takes nothing, after five minutes', () => {
    const away = [{ sign: 'collector_away', since: at(0) }];
    expect(keys(away, none, at(4))).toEqual([]);
    expect(ownSignCandidates(away, none, at(5))).toMatchObject([
      { rule: { id: 'centinela-collector-away', level: 'high' }, host: null },
    ]);
  });

  it('of a connector that cannot read, and of the certificate, after twenty minutes', () => {
    const both = ['connectors_failing', 'certificate_ending'].map((sign) => ({
      sign,
      since: at(0),
    }));
    expect(keys(both, none, at(19))).toEqual([]);
    expect(ownSignCandidates(both, none, at(20))).toMatchObject([
      { rule: { id: 'centinela-connectors-failing', level: 'medium' }, host: null },
      { rule: { id: 'centinela-certificate-ending', level: 'high' }, host: null },
    ]);
  });

  it('say which host it is, and when it began', () => {
    const [disk, busy, unread, late, copies] = ownSignCandidates(signs, none, at(60));
    expect(disk).toMatchObject({
      rule: { id: DISK_LOW.id, type: 'system', level: 'high', techniques: [] },
      host: null,
      firstSeen: at(0).toISOString(),
      lastSeen: at(60).toISOString(),
      entities: { hosts: [] },
    });
    expect(busy).toMatchObject({ rule: { id: INGEST_BUSY.id, level: 'medium' }, host: null });
    expect(unread).toMatchObject({
      rule: { id: LINES_UNREAD.id, level: 'medium' },
      host: 'web-02',
      groupKey: 'web-02',
      entities: { hosts: ['web-02'] },
    });
    expect(late).toMatchObject({ rule: { id: HOST_LATE.id, level: 'medium' }, host: 'db-01' });
    expect(copies).toMatchObject({ rule: { id: COPIES_FAILING.id, level: 'medium' }, host: null });
  });

  it('are one for each time that it begins, and none for a sign of another version', () => {
    const raised = new Map([['centinela-disk-low', at(10)]]);
    expect(keys([{ sign: 'disk_low', since: at(0) }], raised, at(500))).toEqual([]);
    expect(keys([{ sign: 'disk_low', since: at(100) }], raised, at(500))).toHaveLength(1);
    expect(keys([{ sign: 'on-fire', since: at(0) }], none, at(500))).toEqual([]);
  });
});

describe('with the database', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());
  beforeEach(() => db.pool.query('TRUNCATE health_samples, alerts CASCADE'));

  const sample = (minute: number, ...signs: string[]) =>
    insertSample(db.pool, {
      at: at(minute),
      events: 0,
      rejected: 0,
      refused: 0,
      evaluated: 0,
      busyMs: 0,
      rulesMs: 0,
      longestWaitMs: null,
      waiting: 0,
      heldAlerts: 0,
      databaseBytes: 1,
      disk: null,
      memoryBytes: 1,
      signs,
    });

  it('knows since when, whatever it was between two minutes', async () => {
    await sample(0, 'disk_low');
    // An hour and a half without it: it was over, and this is another time.
    await sample(90, 'disk_low');
    await sample(91);
    await sample(92, 'disk_low', UNREAD);
    expect(await signsNow(db.pool, at(93))).toEqual([
      { sign: 'disk_low', since: at(90) },
      { sign: UNREAD, since: at(92) },
    ]);
    await sample(94);
    expect(await signsNow(db.pool, at(94))).toEqual([]);
  });

  it('says nothing of what nobody has looked at for five minutes', async () => {
    await sample(0, 'disk_low');
    expect(await signsNow(db.pool, at(4))).toHaveLength(1);
    expect(await signsNow(db.pool, at(5))).toEqual([]);
  });

  it('raises one alert while it lasts, and another when it happens again', async () => {
    let clock = at(0);
    const monitors = createMonitorRunner({
      pool: db.pool,
      sink: createPgAlertSink(db.pool, { now: () => clock }),
      now: () => clock,
      graceMs: 0,
      maxGapMs: 10 * HOUR,
    });
    const raised: number[] = [];
    for (let minute = 0; minute <= 300; minute += 1) {
      clock = at(minute);
      const low = minute <= 40 || minute >= 200;
      await sample(minute, ...(low ? ['disk_low'] : []));
      if ((await monitors.runOnce()) > 0) raised.push(minute);
    }
    expect(raised).toEqual([10, 210]);
    const { rows } = await db.pool.query<{ rule_id: string; first_seen: Date }>(
      'SELECT rule_id, first_seen FROM alerts ORDER BY first_seen',
    );
    expect(rows).toEqual([
      { rule_id: DISK_LOW.id, first_seen: at(0) },
      { rule_id: DISK_LOW.id, first_seen: at(200) },
    ]);
    expect(monitorMeta(DISK_LOW.id)).toBe(DISK_LOW);
  });

  it('says at once that somebody changed the audit log, also when the server has just started', async () => {
    const clock = at(1);
    const monitors = createMonitorRunner({
      pool: db.pool,
      sink: createPgAlertSink(db.pool, { now: () => clock }),
      now: () => clock,
    });
    await sample(0, 'disk_low');
    await sample(1, 'records_changed', 'disk_low');
    expect(await monitors.runOnce()).toBe(1);
    expect(await monitors.runOnce()).toBe(0);
    const { rows } = await db.pool.query('SELECT rule_id, level, techniques, tactics FROM alerts');
    expect(rows).toEqual([
      {
        rule_id: RECORDS_CHANGED.id,
        level: 'critical',
        techniques: ['T1565.001', 'T1070'],
        tactics: ['stealth', 'impact'],
      },
    ]);
  });

  it('says at once what left the server stuck, with the host whose log it was', async () => {
    const clock = at(1);
    const monitors = createMonitorRunner({
      pool: db.pool,
      sink: createPgAlertSink(db.pool, { now: () => clock }),
      now: () => clock,
    });
    // It is the first that the server that starts again has to say.
    await sample(1, 'set_aside|caddy_access|web-01', 'set_aside', 'disk_low');
    expect(await monitors.runOnce()).toBe(2);
    expect(await monitors.runOnce()).toBe(0);
    const { rows } = await db.pool.query(
      'SELECT rule_id, level, host FROM alerts ORDER BY host NULLS FIRST',
    );
    expect(rows).toEqual([
      { rule_id: SET_ASIDE.id, level: 'high', host: null },
      { rule_id: SET_ASIDE.id, level: 'high', host: 'web-01' },
    ]);
  });
});
