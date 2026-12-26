/** The points of risk of each host, user and address (S28, `src/db/entities.ts`). */
import { RISK_IMPORTANCE, RISK_POINTS, riskLevel, type EntitiesQuery } from '@centinela/shared';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createPgAlertSink } from '../../src/db/alert-sink.js';
import { triageAlerts } from '../../src/db/alerts.js';
import {
  findEntities,
  listEntities,
  riskReasons,
  type AddressReader,
} from '../../src/db/entities.js';
import { createEntityDirectory } from '../../src/db/entity-directory.js';
import type { AlertCandidate, AlertRuleInfo } from '../../src/pipeline/types.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { ago, HOUR, RULES, testCandidate, type CandidateOptions } from '../helpers/seed.js';

const NOW = new Date('2026-12-24T12:00:00Z');
const DAY = 24 * HOUR;
const before = (ms: number) => ago(ms, NOW.getTime());
const address: AddressReader = () => ({ network: 'documentation', country: null });

let db: TestDatabase;
beforeAll(async () => {
  db = await createTestDatabase();
});
afterAll(() => db.cleanup());
beforeEach(() => db.pool.query('TRUNCATE alerts, case_alerts, alert_events, entities'));

const rule = (n: number, level: AlertRuleInfo['level']): AlertRuleInfo => ({
  ...RULES.notInSudoers,
  id: `00000000-0000-4000-8000-0000000000${String(n).padStart(2, '0')}`,
  title: `Rule ${n}`,
  level,
});

/** Raises them as if each one had been raised when it happened, as with logs that come on time. */
async function raise(...candidates: AlertCandidate[]) {
  const raised = await createPgAlertSink(db.pool).upsert(candidates);
  await db.pool.query('UPDATE alerts SET created_at = last_seen WHERE created_at > last_seen');
  return raised;
}
/** An alert of web-01 with nobody else in it. */
const alert = (options: Partial<CandidateOptions> & { rule: AlertRuleInfo }) =>
  testCandidate({ host: 'web-01', ips: [], users: [], firstSeen: before(HOUR), ...options });

async function list(query: Partial<EntitiesQuery> = {}) {
  const all = { kind: 'host', show: 'risk', offset: 0, limit: 50, q: undefined, ...query } as const;
  return listEntities(db.pool, NOW, all, address);
}
const points = async (query?: Partial<EntitiesQuery>) =>
  (await list(query)).items.map((entity) => `${entity.name} ${entity.points} ${entity.risk}`);

const know = (...users: string[]) =>
  createEntityDirectory(db.pool).note(
    users.map((name) => ({ kind: 'user' as const, name, by: 'web-01' })),
    NOW,
  );
const say = (kind: string, name: string, importance: string) =>
  db.pool.query(
    `INSERT INTO entities (kind, key, name, importance, stated_by, stated_at)
     VALUES ($1, lower($2), $2, $3, 'admin', now())
     ON CONFLICT (tenant_id, kind, key) DO UPDATE SET importance = excluded.importance`,
    [kind, name, importance],
  );

describe('riskLevel', () => {
  it('gives to a single alert of today the level that it has', () => {
    for (const level of ['medium', 'high', 'critical'] as const) {
      expect(riskLevel(RISK_POINTS[level])).toBe(level);
      expect(riskLevel(RISK_POINTS[level] - 1)).not.toBe(level);
    }
    expect([riskLevel(RISK_POINTS.low), riskLevel(1), riskLevel(0)]).toEqual(['low', 'low', null]);
  });
});

describe('the points of a host', () => {
  it('add up what each rule says, once for each', async () => {
    await raise(
      alert({ rule: rule(1, 'critical') }),
      alert({ rule: rule(2, 'medium') }),
      // The same rule three times, for three addresses.
      ...['203.0.113.1', '203.0.113.2', '203.0.113.3'].map((ip) =>
        alert({ rule: rule(3, 'high'), ips: [ip] }),
      ),
      alert({ rule: rule(4, 'informational') }),
    );
    expect(await points()).toEqual(['web-01 136 critical']);
    const reasons = await riskReasons(db.pool, NOW, { kind: 'host', name: 'WEB-01' });
    expect(
      reasons.map(({ ruleTitle, level, alerts, points }) => [ruleTitle, level, alerts, points]),
    ).toEqual([
      ['Rule 1', 'critical', 1, 80],
      ['Rule 3', 'high', 3, 40],
      ['Rule 2', 'medium', 1, 16],
      ['Rule 4', 'informational', 1, 0],
    ]);
    const [entity] = (await list()).items;
    expect(entity).toMatchObject({ openAlerts: 6, topRule: 'Rule 1', lastAlertAt: before(HOUR) });
  });

  it('are less as days go by, and none after a month', async () => {
    const at = [HOUR, DAY, DAY + HOUR, 7 * DAY, 8 * DAY, 30 * DAY, 30 * DAY + HOUR];
    for (const [i, ms] of at.entries()) {
      await raise(alert({ rule: rule(i, 'critical'), host: `host-${i}`, firstSeen: before(ms) }));
    }
    expect((await points()).sort()).toEqual([
      'host-0 80 critical',
      'host-1 80 critical',
      'host-2 40 high',
      'host-3 40 high',
      'host-4 20 medium',
      'host-5 20 medium',
    ]);
  });

  it('count from when the alert was raised, when its events say an older date', async () => {
    // Whoever writes a log decides its date. One of forty days ago raises its alert today.
    await raise(alert({ rule: rule(1, 'critical'), host: 'late', firstSeen: before(40 * DAY) }));
    await db.pool.query(`UPDATE alerts SET created_at = $1 WHERE host = 'late'`, [before(HOUR)]);
    expect(await points()).toEqual(['late 80 critical']);
    const [entity] = (await list()).items;
    // What it says of when it was seen is still what its events say.
    expect(entity).toMatchObject({ openAlerts: 1, lastAlertAt: before(40 * DAY) });
    // And from then on it is less as days go by, like any other.
    await db.pool.query(`UPDATE alerts SET created_at = $1 WHERE host = 'late'`, [before(2 * DAY)]);
    expect(await points()).toEqual(['late 40 high']);
    await db.pool.query(`UPDATE alerts SET created_at = $1 WHERE host = 'late'`, [
      before(31 * DAY),
    ]);
    expect(await points()).toEqual([]);
  });

  it('count a rule with the alert that adds most, and not with the last one', async () => {
    await raise(
      alert({ rule: { ...rule(1, 'critical') }, firstSeen: before(3 * DAY), dedupKey: 'a' }),
      alert({ rule: { ...rule(1, 'low') }, firstSeen: before(HOUR), dedupKey: 'b' }),
    );
    expect(await points()).toEqual(['web-01 40 high']);
    const [reason] = await riskReasons(db.pool, NOW, { kind: 'host', name: 'web-01' });
    expect(reason).toMatchObject({ level: 'critical', alerts: 2, lastSeen: before(HOUR) });
  });

  it('go away when somebody closes the alert, whatever it was', async () => {
    const { created } = await raise(
      alert({ rule: rule(1, 'critical') }),
      alert({ rule: rule(2, 'high') }),
    );
    const [first] = created;
    await triageAlerts(db.pool, [first?.id ?? ''], { status: 'acknowledged' });
    expect(await points()).toEqual(['web-01 120 critical']);
    await triageAlerts(db.pool, [first?.id ?? ''], {
      status: 'closed',
      resolution: 'true_positive',
    });
    expect(await points()).toEqual(['web-01 40 high']);
  });

  it('are more or less for what the host is worth', async () => {
    for (const importance of ['low', 'normal', 'high', 'critical'] as const) {
      await raise(alert({ rule: rule(1, 'medium'), host: importance }));
      await say('host', importance.toUpperCase(), importance);
    }
    const expected = Object.entries(RISK_IMPORTANCE)
      .map(([importance, times]) => ({ name: importance.toUpperCase(), points: 16 * times }))
      .sort((a, b) => b.points - a.points);
    expect((await list()).items.map(({ name, points }) => ({ name, points }))).toEqual(expected);
  });

  it('are of every host that an alert names, in any case', async () => {
    const both = alert({ rule: rule(1, 'high'), host: null });
    await raise({ ...both, entities: { ...both.entities, hosts: ['Web-01', 'web-01', 'web-02'] } });
    await raise(alert({ rule: rule(2, 'low'), host: 'WEB-02' }));
    expect((await points()).map((line) => line.toLowerCase())).toEqual([
      'web-02 44 high',
      'web-01 40 high',
    ]);
    const [entity] = await findEntities(db.pool, NOW, [{ kind: 'host', name: 'web-01' }], address);
    expect(entity?.openAlerts).toBe(1);
  });

  it('do not depend on the order in which things arrived', async () => {
    const candidates = [
      alert({ rule: rule(1, 'high'), firstSeen: before(3 * HOUR), dedupKey: 'x' }),
      alert({ rule: rule(1, 'high'), firstSeen: before(3 * HOUR - 60_000), dedupKey: 'x' }),
      alert({ rule: rule(2, 'medium'), firstSeen: before(2 * DAY), users: ['ana'] }),
      alert({ rule: rule(3, 'critical'), firstSeen: before(9 * DAY), ips: ['203.0.113.7'] }),
    ];
    await know('ana');
    const seen: unknown[] = [];
    for (const order of [
      [0, 1, 2, 3],
      [3, 2, 1, 0],
      [2, 0, 3, 1],
    ]) {
      await db.pool.query('TRUNCATE alerts, case_alerts, alert_events');
      for (const i of order) {
        const candidate = candidates[i];
        if (candidate) await raise(candidate);
      }
      seen.push([
        await points(),
        await points({ kind: 'user' }),
        await points({ kind: 'address' }),
      ]);
    }
    expect(seen[0]).toEqual([['web-01 68 high'], ['ana 8 low'], ['203.0.113.7 20 medium']]);
    expect(seen[1]).toEqual(seen[0]);
    expect(seen[2]).toEqual(seen[0]);
  });
});

describe('the list', () => {
  it('has only the users that got in some time', async () => {
    await know('ana', 'luis');
    await raise(alert({ rule: rule(1, 'high'), users: ['ANA', 'oracle', 'postgres', 'root'] }));
    expect(await points({ kind: 'user' })).toEqual(['ana 40 high']);
    expect(await points({ kind: 'user', show: 'all' })).toEqual(['ana 40 high', 'luis 0 null']);
    // Somebody asks for one of the others.
    const found = await findEntities(
      db.pool,
      NOW,
      [
        { kind: 'user', name: 'oracle' },
        { kind: 'user', name: 'ana' },
        { kind: 'user', name: 'Oracle' },
        { kind: 'address', name: '203.0.113.9' },
      ],
      address,
    );
    expect(found.map(({ name, knownSince, points }) => [name, knownSince, points])).toEqual([
      ['oracle', null, 40],
      ['ana', NOW.toISOString(), 40],
      ['203.0.113.9', null, 0],
    ]);
  });

  it('says how many there are of each kind, also past the end', async () => {
    await know('ana', 'luis', 'eva');
    await raise(alert({ rule: rule(1, 'high'), users: ['ana', 'luis'], ips: ['203.0.113.7'] }));
    const atRisk = { host: 1, user: 2, address: 1 };
    expect(await list({ kind: 'user', limit: 1 })).toMatchObject({ total: 2, atRisk });
    const second = await list({ kind: 'user', limit: 1, offset: 1 });
    expect(second.items.map(({ name }) => name)).toEqual(['luis']);
    expect(await list({ kind: 'user', offset: 9 })).toMatchObject({ items: [], total: 2, atRisk });
    expect(await list({ kind: 'user', show: 'all' })).toMatchObject({ total: 3, atRisk });
    await db.pool.query('TRUNCATE alerts, case_alerts, alert_events, entities');
    const none = { host: 0, user: 0, address: 0 };
    expect(await list()).toEqual({ items: [], total: 0, atRisk: none, full: null });
  });

  it('is searched by the name, the owner and the note, with nothing special in what is written', async () => {
    await know('ana', 'an_a', 'luis');
    await db.pool.query(
      `UPDATE entities SET owner = 'Área de Sistemas', note = '100% remote' WHERE key = 'luis'`,
    );
    const names = async (q: string) =>
      (await list({ kind: 'user', show: 'all', q })).items.map(({ name }) => name);
    expect(await names('AN')).toEqual(['an_a', 'ana']);
    expect(await names('an_')).toEqual(['an_a']);
    expect(await names('%')).toEqual(['luis']);
    expect(await names('área')).toEqual(['luis']);
    expect(await names("' OR 1=1 --")).toEqual([]);
  });

  it('says that one is new only when the inventory is older than a week', async () => {
    const directory = createEntityDirectory(db.pool);
    const user = (name: string) => [{ kind: 'user' as const, name, by: 'web-01' }];
    await directory.note(user('first'), new Date(NOW.getTime() - 20 * DAY));
    await directory.note(user('settling'), new Date(NOW.getTime() - 14 * DAY));
    await directory.note(user('known'), new Date(NOW.getTime() - 8 * DAY));
    await directory.note(user('yesterday'), new Date(NOW.getTime() - DAY));
    const isNew = async () =>
      (await list({ kind: 'user', show: 'all' })).items
        .filter((entity) => entity.isNew)
        .map(({ name }) => name);
    expect(await isNew()).toEqual(['yesterday']);
    await db.pool.query(`DELETE FROM entities WHERE key <> 'yesterday'`);
    expect(await isNew()).toEqual([]);
  });
});
