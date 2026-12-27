import {
  alertHistogramSchema,
  alertsPageSchema,
  attackResponseSchema,
  entityListSchema,
  foundApart,
  statsOverviewResponseSchema,
} from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEV_INGEST_TOKEN } from '../../src/config.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { HOUR, MINUTE, RULES } from '../helpers/seed.js';

const DAY = 24 * HOUR;
const FAILURES = 13;

/** Thirteen wrong passwords for one host, in as many seconds. */
function wrongPasswords(host: string, since: number): string {
  return Array.from({ length: FAILURES }, (_, i) => {
    const ts = new Date(since + i * 1000).toISOString().replace('Z', '+00:00');
    return `${ts} ${host} sshd[77]: Failed password for root from 203.0.113.9 port ${41000 + i} ssh2`;
  }).join('\n');
}

describe('an alert whose events say another date (S55)', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  const now = Date.now();
  const happened = now - 40 * DAY;

  beforeAll(async () => {
    db = await createTestDatabase();
    ({ app } = createTestApp({ pool: db.pool }));
    // A laptop that was off for weeks, and one that was not.
    for (const [host, since] of [
      ['laptop-01', happened],
      ['laptop-02', now - 2 * MINUTE],
    ] as const) {
      await request(app)
        .post(`/api/ingest?source=linux_auth&host=${host}`)
        .set('Authorization', `Bearer ${DEV_INGEST_TOKEN}`)
        .type('text/plain')
        .send(wrongPasswords(host, since))
        .expect(200);
    }
  });
  afterAll(() => db.cleanup());

  const get = async (path: string) => (await request(app).get(path).expect(200)).body as unknown;
  const only = `ruleId=${RULES.bruteforce.id}`;
  const hosts = async (query = '') =>
    alertsPageSchema.parse(await get(`/api/alerts?${only}${query}`)).items.map(({ host }) => host);
  const iso = (ms: number) => new Date(ms).toISOString();
  const past = `&from=${iso(happened - DAY)}&to=${iso(happened + DAY)}`;

  it('is in the list of today, where it was found, and says so', async () => {
    expect((await hosts()).toSorted()).toEqual(['laptop-01', 'laptop-02']);
    expect((await hosts('&sort=severity')).toSorted()).toEqual(['laptop-01', 'laptop-02']);
    const { items } = alertsPageSchema.parse(await get(`/api/alerts?${only}`));
    const found = items.filter((alert) => foundApart(alert) !== null);
    expect(found.map(({ host }) => host)).toEqual(['laptop-01']);
    const { lastSeen = '' } = found[0] ?? {};
    expect(Date.parse(lastSeen) - happened).toBeLessThan(FAILURES * 1000);
  });

  it('is also in the days in which it happened, and the other one is not', async () => {
    expect(await hosts(past)).toEqual(['laptop-01']);
    const chart = (query: string) => get(`/api/alerts/histogram?${only}&bucket=1d${query}`);
    const then = alertHistogramSchema.parse(await chart(past));
    expect(then.alerts).toBe(1);
    expect(Date.parse(then.overTime[0]?.t ?? '')).toBeLessThan(happened + DAY);
    const today = alertHistogramSchema.parse(await chart(''));
    expect(today.alerts).toBe(2);
    expect(Date.parse(today.overTime[0]?.t ?? '')).toBeGreaterThan(now - 2 * DAY);
  });

  it('goes on from one page to the next', async () => {
    const seen: string[] = [];
    for (let cursor = ''; ;) {
      const page = alertsPageSchema.parse(await get(`/api/alerts?${only}&limit=1${cursor}`));
      seen.push(...page.items.map(({ host }) => host ?? ''));
      if (page.nextCursor === null) break;
      cursor = `&cursor=${page.nextCursor}`;
    }
    expect(seen).toEqual(await hosts());
    expect(new Set(seen).size).toBe(2);
  });

  it('counts in the Overview, in ATT&CK and in the risk of its host', async () => {
    const overview = statsOverviewResponseSchema.parse(await get('/api/stats/overview'));
    const all = alertsPageSchema.parse(await get('/api/alerts'));
    expect(overview.alerts.total).toBe(all.items.length);
    expect(overview.topRules.find(({ ruleId }) => ruleId === RULES.bruteforce.id)?.count).toBe(2);

    const { tactics } = attackResponseSchema.parse(await get('/api/attack'));
    const technique = tactics
      .flatMap(({ techniques }) => techniques)
      .find(({ id }) => id === RULES.bruteforce.techniques[0]);
    expect(technique?.alerts).toBe(2);

    const { items } = entityListSchema.parse(await get('/api/entities?kind=host'));
    const points = new Map(items.map(({ name, points: n }) => [name, n]));
    expect(points.get('laptop-01')).toBeGreaterThan(0);
    expect(points.get('laptop-01')).toBe(points.get('laptop-02'));
  });
});
