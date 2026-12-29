import {
  alertBulkResponseSchema,
  alertDetailResponseSchema,
  alertHistogramSchema,
  alertSchema,
  alertsPageSchema,
  problemSchema,
  type Alert,
} from '@centinela/shared';
import request from 'supertest';
import { v7 as uuidv7 } from 'uuid';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
  type MockInstance,
} from 'vitest';
import { createPgAlertSink } from '../../src/db/alert-sink.js';
import { createEventStore } from '../../src/db/events-write.js';
import type { SseHub } from '../../src/realtime/hub.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { ago, HOUR, MINUTE, RULES, testCandidate, testEvent } from '../helpers/seed.js';

const T0 = Date.now();

describe('alerts API', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  let deps: ReturnType<typeof createTestApp>['deps'];
  const timeline = [
    testEvent({ ts: ago(12 * MINUTE, T0) }),
    testEvent({ ts: ago(14 * MINUTE, T0) }),
    testEvent({ ts: ago(13 * MINUTE, T0) }),
  ];
  const scan = testEvent({
    ts: ago(3 * HOUR, T0),
    source: 'nginx_access',
    host: 'Web-01',
    category: 'web',
    action: 'http_request',
    logsources: [{ category: 'webserver' }],
    fields: { 'cs-user-agent': 'Mozilla/5.0 WPScan v3.8.25 (https://wpscan.com)' },
  });
  /** Alerts by name, as created. */
  const alerts: Record<string, Alert> = {};

  beforeAll(async () => {
    db = await createTestDatabase();
    ({ app, deps } = createTestApp({ pool: db.pool }));
    await createEventStore(db.pool).insertMany([...timeline, scan]);
    const sink = createPgAlertSink(db.pool, { asItHappened: true });
    const seed = {
      bruteforce: testCandidate({
        rule: RULES.bruteforce,
        firstSeen: ago(14 * MINUTE, T0),
        lastSeen: ago(12 * MINUTE, T0),
        eventIds: timeline.map((e) => e.id),
        users: ['root', 'admin'],
      }),
      sudo: testCandidate({
        rule: RULES.notInSudoers,
        host: 'db-01',
        firstSeen: ago(2 * HOUR, T0),
        ips: [],
        users: ['intern'],
      }),
      recon: testCandidate({
        rule: RULES.suspiciousAgent,
        host: 'Web-01',
        firstSeen: ago(3 * HOUR, T0),
        eventIds: [scan.id],
        ips: ['192.0.2.10'],
        users: [],
      }),
      removed: testCandidate({ rule: RULES.removed, firstSeen: ago(4 * HOUR, T0) }),
      old: testCandidate({ rule: RULES.notInSudoers, firstSeen: ago(30 * HOUR, T0) }),
    };
    for (const [name, candidate] of Object.entries(seed)) {
      const { created } = await sink.upsert([candidate]);
      if (!created[0]) throw new Error(`not created: ${name}`);
      alerts[name] = created[0];
    }
  });
  afterAll(() => db.cleanup());

  const id = (name: string) => alerts[name]?.id ?? '';

  async function list(query: string) {
    const res = await request(app).get(`/api/alerts?${query}`).expect(200);
    return alertsPageSchema.parse(res.body);
  }

  async function histogram(query: string) {
    const res = await request(app).get(`/api/alerts/histogram?${query}`).expect(200);
    return alertHistogramSchema.parse(res.body);
  }

  async function names(query: string) {
    const page = await list(query);
    return page.items.map((a) => Object.keys(alerts).find((name) => alerts[name]?.id === a.id));
  }

  function expectProblem(res: request.Response, status: number) {
    expect(res.status).toBe(status);
    expect(res.headers['content-type']).toMatch(/^application\/problem\+json/);
    return problemSchema.parse(res.body);
  }

  describe('GET /api/alerts', () => {
    it('lists the last 24 hours by lastSeen, newest first', async () => {
      expect(await names('')).toEqual(['bruteforce', 'sudo', 'recon', 'removed']);
    });

    it.each([
      ['status (list)', 'status=new,acknowledged', ['bruteforce', 'sudo', 'recon', 'removed']],
      ['level (list)', 'level=high,critical', ['bruteforce', 'removed']],
      ['level (repeated)', 'level=medium&level=high', ['bruteforce', 'sudo', 'recon']],
      ['ruleId', `ruleId=${RULES.suspiciousAgent.id}`, ['recon']],
      ['technique (exact id)', 'technique=T1110.001', ['bruteforce']],
      ['a parent technique (no sub-techniques)', 'technique=T1110', []],
      ['host (case-insensitive)', 'host=web-01', ['recon']],
      ['ip entity', 'ip=192.0.2.10', ['recon']],
      ['user entity', 'user=admin', ['bruteforce']],
      [
        'a range including older alerts',
        `from=${ago(40 * HOUR, T0)}&level=medium`,
        ['sudo', 'recon', 'old'],
      ],
    ])(
      'filters by %s, and counts the same ones over time (S54)',
      async (_name, query, expected) => {
        expect(await names(query)).toEqual(expected);
        const { alerts: found, overTime } = await histogram(`${query}&bucket=1h`);
        expect(found).toBe(expected.length);
        const hours = expected.map((name) => {
          const ms = Date.parse(alerts[name]?.lastSeen ?? '');
          return new Date(ms - (ms % HOUR)).toISOString();
        });
        expect(overTime.flatMap(({ t, count }) => Array.from({ length: count }, () => t))).toEqual(
          hours.sort(),
        );
      },
    );

    it('counts over the steps of whoever reads, and refuses what the list does (S54)', async () => {
      const { overTime } = await histogram('bucket=1d&utcOffset=-300');
      for (const { t } of overTime) expect(t).toMatch(/T05:00:00\.000Z$/);
      for (const query of ['ip=not-an-ip', 'status=open', 'bucket=2h']) {
        expectProblem(await request(app).get(`/api/alerts/histogram?${query}`), 400);
      }
    });

    it('paginates with a keyset cursor', async () => {
      const first = await list('limit=3');
      expect(first.items).toHaveLength(3);
      const second = await list(`limit=3&cursor=${first.nextCursor}`);
      expect(second.items.map((a) => a.id)).toEqual([id('removed')]);
      expect(second.nextCursor).toBeNull();
    });

    it('gives the most severe first when it is asked to, and goes on from there (S54)', async () => {
      const all = ['removed', 'bruteforce', 'sudo', 'recon'];
      expect(await names('sort=severity')).toEqual(all);
      const paged: string[] = [];
      for (let cursor = ''; ;) {
        const page = await list(`sort=severity&limit=1${cursor}`);
        paged.push(...page.items.map((a) => a.id));
        if (page.nextCursor === null) break;
        cursor = `&cursor=${page.nextCursor}`;
      }
      expect(paged).toEqual(all.map((name) => id(name)));
      // A place in one order says nothing of the other.
      const severe = await list('sort=severity&limit=1');
      const recent = await list('limit=1');
      for (const query of [
        `cursor=${severe.nextCursor}`,
        `sort=severity&cursor=${recent.nextCursor}`,
      ]) {
        expectProblem(await request(app).get(`/api/alerts?${query}`), 400);
      }
    });

    it.each([
      ['an unknown order', 'sort=host'],
      ['an unknown status', 'status=open'],
      ['an empty level list', 'level=,'],
      ['a malformed technique', 'technique=t1110'],
      ['an invalid IP', 'ip=not-an-ip'],
      ['limit above 200', 'limit=500'],
      [
        'a forged cursor',
        `cursor=${Buffer.from('2026-10-25T00:00:00Z|nope').toString('base64url')}`,
      ],
      [
        'a cursor with a level that there is not',
        `sort=severity&cursor=${Buffer.from(`2026-10-25T00:00:00Z|${uuidv7()}|9`).toString('base64url')}`,
      ],
    ])('answers 400 for %s', async (_name, query) => {
      expectProblem(await request(app).get(`/api/alerts?${query}`), 400);
    });
  });

  describe('GET /api/alerts/:id', () => {
    it('returns the alert, its rule metadata and its events oldest first', async () => {
      const res = await request(app)
        .get(`/api/alerts/${id('bruteforce')}`)
        .expect(200);
      const detail = alertDetailResponseSchema.parse(res.body);
      expect(detail.alert).toEqual(alerts.bruteforce);
      expect(detail.rule).toMatchObject({
        id: RULES.bruteforce.id,
        name: 'centinela-ssh-bruteforce',
        type: 'correlation',
        author: 'DavidRamPari',
        license: 'MIT',
        enabled: true,
      });
      const sorted = [...timeline].sort((a, b) => a.ts.localeCompare(b.ts));
      expect(detail.events).toEqual(sorted);
    });

    it('carries the DRL attribution of a SigmaHQ rule', async () => {
      const res = await request(app)
        .get(`/api/alerts/${id('recon')}`)
        .expect(200);
      const { alert, rule } = alertDetailResponseSchema.parse(res.body);
      expect(alert).toMatchObject({ license: 'DRL-1.1', author: RULES.suspiciousAgent.author });
      expect(rule).toMatchObject({ origin: 'sigmahq', license: 'DRL-1.1' });
      expect(rule?.url).toMatch(
        /^https:\/\/github\.com\/SigmaHQ\/sigma\/blob\/[0-9a-f]{40}\/rules\//,
      );
    });

    it('says what made the rule match, and where it is in the event', async () => {
      const res = await request(app)
        .get(`/api/alerts/${id('recon')}`)
        .expect(200);
      expect(alertDetailResponseSchema.parse(res.body).why).toEqual({
        type: 'sigma',
        eventId: scan.id,
        exceptions: false,
        reasons: [
          {
            field: 'cs-user-agent',
            from: [],
            kind: 'contains',
            wanted: ['WPScan v'],
            encoding: null,
            said: [
              { text: 'Mozilla/5.0 ', hit: false },
              { text: 'WPScan v', hit: true },
              { text: '3.8.25 (https://wpscan.com)', hit: false },
            ],
            read: false,
          },
        ],
      });
    });

    it('says what a correlation counts, with the rules it counts', async () => {
      const res = await request(app)
        .get(`/api/alerts/${id('bruteforce')}`)
        .expect(200);
      expect(alertDetailResponseSchema.parse(res.body).why).toEqual({
        type: 'correlation',
        counts: 'event_count',
        limits: [{ is: 'gte', number: 10 }],
        percentile: null,
        valueField: null,
        withinMs: 5 * MINUTE,
        silence: false,
        same: [
          { field: 'source.ip', value: '203.0.113.45' },
          // The event of the test has no such field.
          { field: 'host.name', value: null },
        ],
        rules: [
          { id: '5ab518e4-b4bf-44a2-9874-a8e86a590287', title: 'SSH authentication failure' },
        ],
      });
    });

    it('has nothing to say when its events are gone', async () => {
      // As after the days that events are kept, which are fewer than those of alerts.
      const res = await request(app)
        .get(`/api/alerts/${id('sudo')}`)
        .expect(200);
      expect(alertDetailResponseSchema.parse(res.body)).toMatchObject({ events: [], why: null });
    });

    it('returns rule: null when the rule is no longer loaded', async () => {
      const res = await request(app)
        .get(`/api/alerts/${id('removed')}`)
        .expect(200);
      expect(alertDetailResponseSchema.parse(res.body)).toMatchObject({ rule: null, why: null });
    });

    it('answers 404 for an unknown alert and 400 for an invalid id', async () => {
      expectProblem(await request(app).get(`/api/alerts/${uuidv7()}`), 404);
      expectProblem(await request(app).get('/api/alerts/123'), 400);
    });
  });

  describe('PATCH /api/alerts/:id', () => {
    let publish: MockInstance<SseHub['publish']>;
    beforeEach(() => {
      publish = vi.spyOn(deps.hub, 'publish');
      publish.mockClear();
    });
    afterEach(() => publish.mockRestore());

    function patch(name: string, body: object | undefined) {
      return request(app)
        .patch(`/api/alerts/${id(name)}`)
        .send(body);
    }

    it('acknowledges, closes with a resolution and a note, then reopens', async () => {
      const ack = alertSchema.parse(
        (await patch('sudo', { status: 'acknowledged' }).expect(200)).body,
      );
      expect(ack).toMatchObject({ status: 'acknowledged', resolution: null });
      expect(Date.parse(ack.updatedAt)).toBeGreaterThan(Date.parse(alerts.sudo?.updatedAt ?? ''));

      const closed = await patch('sudo', {
        status: 'closed',
        resolution: 'false_positive',
        note: 'Intern onboarding <script>alert(1)</script>',
      }).expect(200);
      expect(closed.body).toMatchObject({
        status: 'closed',
        resolution: 'false_positive',
        note: 'Intern onboarding <script>alert(1)</script>',
      });

      const reopened = alertSchema.parse((await patch('sudo', { status: 'new' }).expect(200)).body);
      expect(reopened).toMatchObject({
        status: 'new',
        resolution: null,
        note: 'Intern onboarding <script>alert(1)</script>',
      });

      const cleared = alertSchema.parse(
        (await patch('sudo', { status: 'new', note: null }).expect(200)).body,
      );
      expect(cleared.note).toBeNull();
      expect(publish).toHaveBeenCalledTimes(4);
      expect(publish).toHaveBeenLastCalledWith({ type: 'alert.updated', alert: cleared });
    });

    it('keeps what somebody says that it is while they work on it (S54)', async () => {
      const acknowledged = { status: 'acknowledged' };
      const ack = await patch('sudo', { ...acknowledged, resolution: 'true_positive' }).expect(200);
      expect(ack.body).toMatchObject({ ...acknowledged, resolution: 'true_positive' });
      // Who does not speak of it does not take it away, one by one or together.
      const noted = await patch('sudo', { ...acknowledged, note: 'Asked the owner' }).expect(200);
      expect(noted.body).toMatchObject({ resolution: 'true_positive', note: 'Asked the owner' });
      const ids = [id('sudo')];
      const bulk = await request(app)
        .post('/api/alerts/bulk')
        .send({ ids, ...acknowledged });
      expect(bulk.body).toEqual({ updated: 1 });
      const read = await request(app)
        .get(`/api/alerts/${id('sudo')}`)
        .expect(200);
      expect(alertDetailResponseSchema.parse(read.body).alert.resolution).toBe('true_positive');
      // They can change their mind, also without another answer yet.
      const undecided = await patch('sudo', { ...acknowledged, resolution: null }).expect(200);
      expect(alertSchema.parse(undecided.body).resolution).toBeNull();
      await patch('sudo', { status: 'closed', resolution: 'benign' }).expect(200);
      await patch('sudo', { status: 'new', note: null }).expect(200);
    });

    it('closes straight from new', async () => {
      const res = await patch('old', { status: 'closed', resolution: 'benign' }).expect(200);
      expect(res.body).toMatchObject({ status: 'closed', resolution: 'benign' });
      await patch('old', { status: 'new' }).expect(200);
    });

    it.each([
      ['acknowledged', 'new', { status: 'acknowledged' }, { status: 'new' }],
      [
        'closed',
        'acknowledged',
        { status: 'closed', resolution: 'benign' },
        { status: 'acknowledged' },
      ],
    ])('answers 409 for %s → %s', async (_from, _to, setup, body) => {
      await patch('recon', setup).expect(200);
      const problem = expectProblem(await patch('recon', body), 409);
      expect(problem.detail).toContain('cannot go from');
      // Back to `new` for the next case: close (allowed from both), then reopen.
      await patch('recon', { status: 'closed', resolution: 'benign' }).expect(200);
      await patch('recon', { status: 'new' }).expect(200);
    });

    it.each([
      ['closing without a resolution', { status: 'closed' }],
      ['what a new alert is, when nobody looks at it', { status: 'new', resolution: 'benign' }],
      ['an unknown status', { status: 'resolved' }],
      ['an unknown key', { status: 'new', assignee: 'me' }],
      ['a note over 4,000 characters', { status: 'new', note: 'x'.repeat(4001) }],
      ['a missing body', undefined],
    ])('answers 400 for %s', async (_name, body) => {
      const res = await patch('bruteforce', body);
      expectProblem(res, 400);
      expect(publish).not.toHaveBeenCalled();
    });

    it('answers 404 for an unknown alert', async () => {
      const res = await request(app).patch(`/api/alerts/${uuidv7()}`).send({ status: 'new' });
      expectProblem(res, 404);
    });
  });

  describe('POST /api/alerts/bulk', () => {
    it('updates the alerts whose status allows it and skips the rest', async () => {
      await request(app)
        .patch(`/api/alerts/${id('removed')}`)
        .send({ status: 'closed', resolution: 'true_positive' })
        .expect(200);
      const res = await request(app)
        .post('/api/alerts/bulk')
        .send({ ids: [id('bruteforce'), id('removed'), uuidv7()], status: 'acknowledged' })
        .expect(200);
      expect(alertBulkResponseSchema.parse(res.body)).toEqual({ updated: 1 });
      expect(await names('status=acknowledged')).toEqual(['bruteforce']);
      expect(await names('status=closed')).toEqual(['removed']);
    });

    it('closes many alerts with one resolution', async () => {
      const res = await request(app)
        .post('/api/alerts/bulk')
        .send({ ids: [id('bruteforce'), id('sudo')], status: 'closed', resolution: 'benign' })
        .expect(200);
      expect(res.body).toEqual({ updated: 2 });
    });

    it.each([
      ['no ids', { ids: [], status: 'new' }],
      ['more than 500 ids', { ids: Array.from({ length: 501 }, () => uuidv7()), status: 'new' }],
      ['an invalid id', { ids: ['x'], status: 'new' }],
      ['closing without a resolution', { ids: [uuidv7()], status: 'closed' }],
    ])('answers 400 for %s', async (_name, body) => {
      expectProblem(await request(app).post('/api/alerts/bulk').send(body), 400);
    });

    it('answers 413 for a JSON body over 100 kB', async () => {
      const res = await request(app)
        .post('/api/alerts/bulk')
        .send({ ids: [uuidv7()], status: 'new', padding: 'x'.repeat(110_000) });
      expectProblem(res, 413);
    });
  });
});
