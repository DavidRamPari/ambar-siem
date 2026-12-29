import { randomBytes } from 'node:crypto';
import { alertSchema, foundApart, MAX_ALERT_NAMES, type Alert } from '@centinela/shared';
import { v7 as uuidv7 } from 'uuid';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPgAlertSink } from '../../src/db/alert-sink.js';
import { getAlert, triageAlert } from '../../src/db/alerts.js';
import { createEntityDirectory } from '../../src/db/entity-directory.js';
import { dedupKeyOf } from '../../src/detection/candidates.js';
import { createMemoryAlertSink } from '../../src/pipeline/memory-sink.js';
import type { AlertCandidate } from '../../src/pipeline/types.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { RULES, testCandidate } from '../helpers/seed.js';

const NOW = new Date('2026-10-25T12:00:00Z');
const now = () => NOW;

/** A dedup key no other test uses, so tests sharing the schema stay independent. */
function uniqueKey(): string {
  return `${RULES.notInSudoers.id}|bastion-01|${uuidv7()}`;
}

describe('PostgreSQL alert sink', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  async function linkedEvents(alertId: string): Promise<number> {
    const { rows } = await db.pool.query<{ count: string }>(
      'SELECT count(*) FROM alert_events WHERE alert_id = $1',
      [alertId],
    );
    return Number(rows[0]?.count);
  }

  it('creates schema-valid alerts carrying the rule snapshot and links their events', async () => {
    const sink = createPgAlertSink(db.pool, { now });
    const candidate = testCandidate({
      rule: RULES.suspiciousAgent,
      dedupKey: uniqueKey(),
      firstSeen: '2026-10-21T03:00:00Z',
      eventIds: [uuidv7(), uuidv7()],
    });
    const { created, updated } = await sink.upsert([candidate]);
    expect(updated).toEqual([]);
    const alert = alertSchema.parse(created[0]);
    expect(alert).toMatchObject({
      ruleId: RULES.suspiciousAgent.id,
      ruleType: 'sigma',
      status: 'new',
      count: 1,
      author: RULES.suspiciousAgent.author,
      ruleUrl: RULES.suspiciousAgent.url,
      license: 'DRL-1.1',
      techniques: ['T1190'],
      firstSeen: '2026-10-21T03:00:00.000Z',
      createdAt: NOW.toISOString(),
    });
    expect(await getAlert(db.pool, alert.id)).toEqual(alert);
    expect(await linkedEvents(alert.id)).toBe(2);
  });

  it('folds a match within 15 minutes of lastSeen into the open alert', async () => {
    const sink = createPgAlertSink(db.pool, { now });
    const dedupKey = uniqueKey();
    const { created } = await sink.upsert([
      testCandidate({ dedupKey, firstSeen: '2026-10-21T03:00:00Z' }),
    ]);
    const { created: none, updated } = await sink.upsert([
      testCandidate({
        dedupKey,
        firstSeen: '2026-10-21T03:15:00Z',
        ips: ['198.51.100.23'],
        users: ['admin'],
      }),
    ]);
    expect(none).toEqual([]);
    expect(updated).toHaveLength(1);
    expect(updated[0]).toMatchObject({
      id: created[0]?.id,
      count: 2,
      firstSeen: '2026-10-21T03:00:00.000Z',
      lastSeen: '2026-10-21T03:15:00.000Z',
      entities: {
        ips: ['203.0.113.45', '198.51.100.23'],
        users: ['root', 'admin'],
        hosts: ['bastion-01'],
      },
    });
    expect(await getAlert(db.pool, created[0]?.id ?? '')).toEqual(updated[0]);
    expect(await linkedEvents(created[0]?.id ?? '')).toBe(2);
  });

  it('writes down when its rule matched last, by the clock of the server (S55)', async () => {
    let clock = NOW;
    const sink = createPgAlertSink(db.pool, { now: () => clock });
    const dedupKey = uniqueKey();
    const { created } = await sink.upsert([
      testCandidate({ dedupKey, firstSeen: '2026-09-10T03:00:00Z' }),
    ]);
    expect(created[0]).toMatchObject({
      lastSeen: '2026-09-10T03:00:00.000Z',
      matchedAt: NOW.toISOString(),
    });
    expect(foundApart(alertSchema.parse(created[0]))).toBe(NOW.toISOString());

    // Something of the same moment comes a day later: the alert is news again.
    clock = new Date('2026-10-26T12:00:00Z');
    const { updated } = await sink.upsert([
      testCandidate({ dedupKey, firstSeen: '2026-09-10T03:01:00Z' }),
    ]);
    expect(updated[0]).toMatchObject({ count: 2, matchedAt: clock.toISOString() });
    expect(await getAlert(db.pool, created[0]?.id ?? '')).toEqual(updated[0]);
  });

  it('says of an alert found as it happened that it was, and of the demo too (S55)', async () => {
    const live = await createPgAlertSink(db.pool, { now }).upsert([
      testCandidate({ dedupKey: uniqueKey(), firstSeen: '2026-10-25T11:46:00Z' }),
    ]);
    expect(foundApart(alertSchema.parse(live.created[0]))).toBeNull();
    const ahead = await createPgAlertSink(db.pool, { now }).upsert([
      testCandidate({ dedupKey: uniqueKey(), firstSeen: '2027-01-01T00:00:00Z' }),
    ]);
    expect(foundApart(alertSchema.parse(ahead.created[0]))).toBe(NOW.toISOString());
    const told = await createPgAlertSink(db.pool, { now, asItHappened: true }).upsert([
      testCandidate({ dedupKey: uniqueKey(), firstSeen: '2026-10-21T03:00:00Z' }),
    ]);
    expect(told.created[0]).toMatchObject({ matchedAt: '2026-10-21T03:00:00.000Z' });
  });

  it('stores an alert about something with a name as long as a field (S69)', async () => {
    const sink = createPgAlertSink(db.pool, { now });
    // Letters that do not compress: PostgreSQL refused the alert, and nobody saw it.
    const path = randomBytes(6_000).toString('base64');
    const candidate = testCandidate({
      dedupKey: dedupKeyOf(`${uniqueKey()}|${path}`),
      firstSeen: '2026-10-21T03:00:00Z',
    });
    expect((await sink.upsert([candidate])).created).toHaveLength(1);
    expect((await sink.upsert([candidate])).updated).toHaveLength(1);
  });

  it('creates a new alert after the suppression window', async () => {
    const sink = createPgAlertSink(db.pool, { now });
    const dedupKey = uniqueKey();
    await sink.upsert([testCandidate({ dedupKey, firstSeen: '2026-10-21T03:00:00Z' })]);
    const { created } = await sink.upsert([
      testCandidate({ dedupKey, firstSeen: '2026-10-21T03:15:00.001Z' }),
    ]);
    expect(created).toHaveLength(1);
  });

  it.each([
    ['PostgreSQL', () => createPgAlertSink(db.pool, { now })],
    ['memory', () => createMemoryAlertSink({ now })],
  ])('what an old log says is of an alert of its own days: %s (S80)', async (_name, make) => {
    const sink = make();
    const dedupKey = uniqueKey();
    const match = (firstSeen: string, lastSeen = firstSeen) =>
      testCandidate({ dedupKey, firstSeen, lastSeen });
    const said = (alerts: readonly Alert[]) =>
      alerts.map(({ firstSeen, lastSeen, count }) => [
        new Date(firstSeen).toISOString().slice(0, 19),
        new Date(lastSeen).toISOString().slice(0, 19),
        count,
      ]);
    const { created: now1 } = await sink.upsert([
      match('2026-10-21T03:00:00Z', '2026-10-21T03:05:00Z'),
    ]);
    // A month before, in the order in which a file has it, and then a file of before that one.
    const old = await sink.upsert([
      match('2026-09-21T03:00:00Z'),
      match('2026-09-21T03:10:00Z'),
      match('2026-09-21T09:00:00Z'),
      match('2026-09-14T03:00:00Z'),
    ]);
    expect(old.updated).toEqual([]);
    expect(said(old.created)).toEqual([
      ['2026-09-21T03:00:00', '2026-09-21T03:10:00', 2],
      ['2026-09-21T09:00:00', '2026-09-21T09:00:00', 1],
      ['2026-09-14T03:00:00', '2026-09-14T03:00:00', 1],
    ]);
    // Each match goes with the one of its time, also fifteen minutes before it began.
    const later = await sink.upsert([
      match('2026-09-21T09:15:00Z'),
      match('2026-10-21T02:45:00Z'),
      match('2026-09-14T02:44:59Z'),
    ]);
    expect(said(later.created)).toEqual([['2026-09-14T02:44:59', '2026-09-14T02:44:59', 1]]);
    expect(said(later.updated)).toEqual([
      ['2026-09-21T09:00:00', '2026-09-21T09:15:00', 2],
      ['2026-10-21T02:45:00', '2026-10-21T03:05:00', 2],
    ]);
    expect(later.updated[1]?.id).toBe(now1[0]?.id);
    // Between two that are near enough, it goes with the one that was seen last.
    const between = await sink.upsert([match('2026-09-14T02:50:00Z')]);
    expect(said(between.updated)).toEqual([['2026-09-14T02:50:00', '2026-09-14T03:00:00', 2]]);

    // What is looked for backwards in what is stored goes with what came after it, however much
    // later that began, and it never makes one longer (S27).
    const back = (time: string) => ({ ...match(time), lookedBack: true as const });
    const looked = await sink.upsert([back('2026-09-01T00:00:00Z'), back('2026-08-01T00:00:00Z')]);
    expect(looked.created).toEqual([]);
    expect(said(looked.updated)).toEqual([['2026-08-01T00:00:00', '2026-10-21T03:05:00', 4]]);
    const { created: next } = await sink.upsert([back('2026-10-21T04:00:00Z')]);
    expect(said(next)).toEqual([['2026-10-21T04:00:00', '2026-10-21T04:00:00', 1]]);
  });

  it('never folds into a closed alert, even inside the window', async () => {
    const sink = createPgAlertSink(db.pool, { now });
    const dedupKey = uniqueKey();
    const { created } = await sink.upsert([
      testCandidate({ dedupKey, firstSeen: '2026-10-21T03:00:00Z' }),
    ]);
    const first = created[0];
    if (!first) throw new Error('no alert');
    await triageAlert(db.pool, first.id, { status: 'closed', resolution: 'benign' });
    const again = await sink.upsert([
      testCandidate({ dedupKey, firstSeen: '2026-10-21T03:01:00Z' }),
    ]);
    expect(again.created).toHaveLength(1);
    expect(again.created[0]?.id).not.toBe(first.id);
    expect((await getAlert(db.pool, first.id))?.count).toBe(1);
  });

  it('folds into an acknowledged alert', async () => {
    const sink = createPgAlertSink(db.pool, { now });
    const dedupKey = uniqueKey();
    const { created } = await sink.upsert([
      testCandidate({ dedupKey, firstSeen: '2026-10-21T03:00:00Z' }),
    ]);
    await triageAlert(db.pool, created[0]?.id ?? '', { status: 'acknowledged' });
    const { updated } = await sink.upsert([
      testCandidate({ dedupKey, firstSeen: '2026-10-21T03:05:00Z' }),
    ]);
    expect(updated[0]).toMatchObject({ status: 'acknowledged', count: 2 });
  });

  it('reports an alert created and updated in the same call only as created', async () => {
    const sink = createPgAlertSink(db.pool, { now });
    const dedupKey = uniqueKey();
    const { created, updated } = await sink.upsert([
      testCandidate({ dedupKey, firstSeen: '2026-10-21T03:00:00Z' }),
      testCandidate({ dedupKey, firstSeen: '2026-10-21T03:01:00Z' }),
    ]);
    expect(updated).toEqual([]);
    expect(created).toHaveLength(1);
    expect(created[0]).toMatchObject({ count: 2, lastSeen: '2026-10-21T03:01:00.000Z' });
    expect(await getAlert(db.pool, created[0]?.id ?? '')).toEqual(created[0]);
  });

  it('links at most 100 events per alert, and names a hundred of each kind and says so', async () => {
    const sink = createPgAlertSink(db.pool, { now });
    const dedupKey = uniqueKey();
    const candidates = Array.from({ length: 150 }, (_, i) =>
      testCandidate({
        dedupKey,
        firstSeen: new Date(Date.parse('2026-10-21T03:00:00Z') + i * 1000).toISOString(),
        ips: [`198.18.${Math.floor(i / 250)}.${i % 250}`],
        users: [`user${i}`],
      }),
    );
    await sink.upsert(candidates.slice(0, 60));
    const { updated } = await sink.upsert(candidates.slice(60));
    const alert = updated[0];
    expect(alert?.count).toBe(150);
    expect(alert?.entities.ips).toEqual(candidates.slice(0, 100).flatMap((c) => c.entities.ips));
    expect(alert?.entities.users).toHaveLength(MAX_ALERT_NAMES);
    expect(alert?.entities.more).toEqual(['ips', 'users']);
    expect(alertSchema.parse(await getAlert(db.pool, alert?.id ?? ''))).toEqual(alert);
    expect(await linkedEvents(alert?.id ?? '')).toBe(100);
  });

  /** Somebody who tries passwords, with one name after another. */
  const tried = (dedupKey: string, users: readonly string[]) =>
    users.map((user, i) =>
      testCandidate({
        dedupKey,
        firstSeen: new Date(Date.parse('2026-10-21T03:00:00Z') + i * 1000).toISOString(),
        ips: ['198.51.100.23'],
        users: [user],
      }),
    );
  const madeUp = (count: number, of: string) =>
    Array.from({ length: count }, (_, i) => `${of}${i}`);

  it('says nothing of more names when it holds all of them', async () => {
    const sink = createPgAlertSink(db.pool, { now });
    const candidates = tried(uniqueKey(), madeUp(MAX_ALERT_NAMES, 'guess'));
    const { created } = await sink.upsert(candidates);
    expect(created[0]?.entities.users).toEqual(madeUp(MAX_ALERT_NAMES, 'guess'));
    expect(created[0]?.entities).not.toHaveProperty('more');
    // The same ones again are the same ones.
    const { updated } = await sink.upsert(candidates.slice(-20));
    expect(updated[0]?.entities).toEqual(created[0]?.entities);
  });

  it('keeps the accounts that exist, however late somebody tries them', async () => {
    const sink = createPgAlertSink(db.pool, { now });
    await createEntityDirectory(db.pool).note(
      ['Maria.Quispe', 'jrojas'].map((name) => ({ kind: 'user', name, by: 'bastion-01' })),
      NOW,
    );
    const dedupKey = uniqueKey();
    // In one delivery, after 120 names that nobody has.
    const { created } = await sink.upsert(
      tried(dedupKey, [...madeUp(120, 'a'), 'maria.quispe', ...madeUp(9, 'b')]),
    );
    expect(created[0]?.entities.users).toEqual(['maria.quispe', ...madeUp(99, 'a')]);
    expect(created[0]?.entities.more).toEqual(['users']);
    // And in the next one, when the alert had no room.
    const { updated } = await sink.upsert(tried(dedupKey, ['c0', 'jrojas', 'c1']));
    expect(updated[0]?.entities.users).toEqual(['maria.quispe', 'jrojas', ...madeUp(98, 'a')]);
    // Nothing that comes later takes their place.
    const { updated: after } = await sink.upsert(tried(dedupKey, madeUp(300, 'd')));
    expect(after[0]?.entities).toEqual(updated[0]?.entities);
  });

  it('keeps those that matter most when more than a hundred exist', async () => {
    const sink = createPgAlertSink(db.pool, { now });
    const staff = madeUp(130, 'staff');
    await createEntityDirectory(db.pool).note(
      staff.map((name) => ({ kind: 'user', name, by: 'dc-01' })),
      NOW,
    );
    await db.pool.query("UPDATE entities SET importance = 'critical' WHERE key = 'staff129'");
    await db.pool.query("UPDATE entities SET importance = 'low' WHERE key = 'staff0'");
    const { created } = await sink.upsert(tried(uniqueKey(), ['nobody-here', ...staff]));
    expect(created[0]?.entities.users).toEqual(['staff129', ...staff.slice(1, 100)]);
  });

  it('serializes concurrent sinks (two processes) so one dedup key gets one alert', async () => {
    const a = createPgAlertSink(db.pool, { now });
    const b = createPgAlertSink(db.pool, { now });
    const dedupKey = uniqueKey();
    const results = await Promise.all(
      Array.from({ length: 6 }, (_, i) =>
        (i % 2 === 0 ? a : b).upsert([
          testCandidate({ dedupKey, firstSeen: `2026-10-21T03:0${i}:00Z` }),
        ]),
      ),
    );
    expect(results.flatMap((r) => r.created)).toHaveLength(1);
    const { rows } = await db.pool.query<{ count: number }>(
      'SELECT count FROM alerts WHERE dedup_key = $1',
      [dedupKey],
    );
    expect(rows).toEqual([{ count: 6 }]);
  });

  it('rolls back the whole call when a write fails', async () => {
    const sink = createPgAlertSink(db.pool, { now });
    const dedupKey = uniqueKey();
    const bad: AlertCandidate = {
      ...testCandidate({ dedupKey: uniqueKey(), firstSeen: '2026-10-21T03:00:00Z' }),
      eventIds: ['not-a-uuid'],
    };
    await expect(
      sink.upsert([testCandidate({ dedupKey, firstSeen: '2026-10-21T03:00:00Z' }), bad]),
    ).rejects.toThrow();
    const { rows } = await db.pool.query('SELECT 1 FROM alerts WHERE dedup_key = $1', [dedupKey]);
    expect(rows).toEqual([]);
  });

  it('adds what exceptions left out with the alerts, or with neither of them (S26)', async () => {
    const sink = createPgAlertSink(db.pool, { now });
    const [one, other] = [uuidv7(), uuidv7()];
    await db.pool.query(
      `INSERT INTO rule_exceptions (id, conditions, reason, created_by, created_at, until)
       SELECT id, '[]', 'r', 'ana', now(), now() + interval '1 day' FROM unnest($1::uuid[]) AS id`,
      [[one, other]],
    );
    const counts = async () => {
      const { rows } = await db.pool.query<{ left_out: string; last_left_out: Date | null }>(
        'SELECT left_out, last_left_out FROM rule_exceptions ORDER BY id = $1 DESC',
        [one],
      );
      return rows.map((row) => [Number(row.left_out), row.last_left_out?.toISOString() ?? null]);
    };
    const left = (exceptionId: string, times: number, hour: number) => ({
      exceptionId,
      times,
      last: `2026-10-21T0${hour}:00:00.000Z`,
    });

    const { created } = await sink.upsert(
      [testCandidate({ dedupKey: uniqueKey(), firstSeen: '2026-10-21T03:00:00Z' })],
      // The last one names an exception that is not there.
      [left(one, 3, 5), left(uuidv7(), 1, 9)],
    );
    expect(created).toHaveLength(1);
    // Without alerts, and older than the last thing that it left out.
    expect(await sink.upsert([], [left(one, 2, 4), left(other, 1, 1)])).toEqual({
      created: [],
      updated: [],
    });
    const written = [
      [5, '2026-10-21T05:00:00.000Z'],
      [1, '2026-10-21T01:00:00.000Z'],
    ];
    expect(await counts()).toEqual(written);

    const bad = {
      ...testCandidate({ dedupKey: uniqueKey(), firstSeen: '2026-10-21T03:00:00Z' }),
      eventIds: ['not-a-uuid'],
    };
    await expect(sink.upsert([bad], [left(one, 7, 8)])).rejects.toThrow();
    expect(await counts()).toEqual(written);
  });

  it('gives the same alerts as the in-memory sink for the same candidates', async () => {
    const pg = createPgAlertSink(db.pool, { now });
    const memory = createMemoryAlertSink({ now });
    const keys = [uniqueKey(), uniqueKey()];
    const times = ['03:00', '03:10', '03:40', '03:41', '03:50', '04:20', '04:30'];
    const batches = times.map((time, i) => [
      testCandidate({
        dedupKey: keys[i % 2],
        firstSeen: `2026-10-21T${time}:00.000Z`,
        users: [`u${i}`],
      }),
    ]);
    const strip = ({ id: _id, ...rest }: Alert) => rest;
    for (const batch of batches) {
      const [fromPg, fromMemory] = await Promise.all([pg.upsert(batch), memory.upsert(batch)]);
      expect(fromPg.created.map(strip)).toEqual(fromMemory.created.map(strip));
      expect(fromPg.updated.map(strip)).toEqual(fromMemory.updated.map(strip));
    }
  });
});
