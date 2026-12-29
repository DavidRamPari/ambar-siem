import {
  auditPageSchema,
  exceptionCreatedSchema,
  exceptionListSchema,
  exceptionReachSchema,
  noiseSchema,
  problemSchema,
  ruleDetailResponseSchema,
  ruleExceptionSchema,
  type Alert,
  type ExceptionBody,
} from '@centinela/shared';
import { join } from 'node:path';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DEV_INGEST_TOKEN } from '../../src/config.js';
import { createDetector } from '../../src/detection/index.js';
import { repoRoot } from '../../src/paths.js';
import { createRuleCatalog } from '../../src/pipeline/rule-catalog.js';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { RULES } from '../helpers/seed.js';

const SUDO = RULES.notInSudoers.id;
const SUDO_TITLE = 'Sudo attempt by a user not in sudoers';
const BRUTE_FORCE = RULES.bruteforce.id;
const UNKNOWN = '00000000-0000-4000-8000-00000000abcd';
const DAY_MS = 24 * 60 * 60 * 1000;

const pad = (n: number) => String(n).padStart(2, '0');

/** Somebody who may not use sudo tries it, some minutes ago. */
function sudoLine(
  minutesAgo: number,
  user = 'intern',
  host = 'db-01',
  command = '/bin/cat',
): string {
  const ts = new Date(Date.now() - minutesAgo * 60_000).toISOString().replace('Z', '+00:00');
  return `${ts} ${host} sudo[4242]:   ${user} : user NOT in sudoers ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=${command}`;
}

/** Twelve wrong passwords in a minute. */
function bruteForce(minutesAgo: number, ip: string): string[] {
  const start = Date.now() - minutesAgo * 60_000;
  return Array.from({ length: 12 }, (_, i) => {
    const ts = new Date(start + i * 5_000).toISOString().replace('Z', '+00:00');
    return `${ts} db-01 sshd[77]: Failed password for root from ${ip} port 40${pad(i)} ssh2`;
  });
}

const is = (field: string, ...values: string[]) => ({ field, kind: 'is' as const, values });

describe('exceptions API', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  let deps: ReturnType<typeof createTestApp>['deps'];

  beforeEach(async () => {
    db = await createTestDatabase();
    ({ app, deps } = createTestApp({ pool: db.pool }));
  });
  afterEach(() => db.cleanup());

  async function ingest(...lines: string[]) {
    const res = await request(app)
      .post('/api/ingest?source=linux_auth&host=db-01')
      .set('Authorization', `Bearer ${DEV_INGEST_TOKEN}`)
      .type('text/plain')
      .send(lines.join('\n'))
      .expect(200);
    return res.body as { accepted: number; alertsCreated: number };
  }

  async function alerts(ruleId: string): Promise<Alert[]> {
    const res = await request(app).get(`/api/alerts?ruleId=${ruleId}`).expect(200);
    return (res.body as { items: Alert[] }).items;
  }

  const bodyOf = (body: Partial<ExceptionBody>): ExceptionBody => ({
    ruleId: SUDO,
    conditions: [is('user.name', 'intern')],
    reason: 'Prácticas de Sistemas Operativos',
    days: 90,
    ...body,
  });

  async function create(body: Partial<ExceptionBody> = {}) {
    const res = await request(app).post('/api/exceptions').send(bodyOf(body)).expect(201);
    return exceptionCreatedSchema.parse(res.body);
  }

  async function list(query = '') {
    const res = await request(app).get(`/api/exceptions${query}`).expect(200);
    return exceptionListSchema.parse(res.body).items;
  }

  async function reach(body: Partial<ExceptionBody>) {
    const { ruleId, conditions, alertId } = bodyOf(body);
    const res = await request(app)
      .post('/api/exceptions/reach')
      .send({ ruleId, conditions, alertId })
      .expect(200);
    return exceptionReachSchema.parse(res.body);
  }

  async function audit(action: string) {
    const res = await request(app).get(`/api/audit?action=${action}`).expect(200);
    return auditPageSchema.parse(res.body).items;
  }

  describe('creating one', () => {
    it('leaves out what it says from then on, and counts it', async () => {
      const { exception, closed } = await create();
      expect(closed).toBe(0);
      expect(exception).toMatchObject({
        ruleId: SUDO,
        ruleTitle: SUDO_TITLE,
        conditions: [is('user.name', 'intern')],
        reason: 'Prácticas de Sistemas Operativos',
        createdBy: TEST_USERNAME,
        state: 'active',
        endedBy: null,
        endedAt: null,
        leftOut: 0,
        lastLeftOut: null,
      });
      expect(Date.parse(exception.until) - Date.parse(exception.createdAt)).toBe(90 * DAY_MS);

      const summary = await ingest(sudoLine(5), sudoLine(4), sudoLine(3, 'mallory'));
      expect(summary).toMatchObject({ accepted: 3, alertsCreated: 1 });
      expect((await alerts(SUDO)).map((alert) => alert.entities.users)).toEqual([['mallory']]);
      const [counted] = await list();
      expect(counted?.leftOut).toBe(2);
      expect(Date.now() - Date.parse(counted?.lastLeftOut ?? '')).toBeLessThan(5 * 60_000);
    });

    it('is written in the audit log with its reason and its end', async () => {
      const { exception } = await create();
      expect(await audit('exception.create')).toMatchObject([
        {
          actor: TEST_USERNAME,
          target: exception.id,
          details: {
            rule: SUDO_TITLE,
            reason: 'Prácticas de Sistemas Operativos',
            until: exception.until,
            closed: [],
          },
        },
      ]);
    });

    it('for every rule leaves out the alerts of all of them', async () => {
      const { exception } = await create({
        ruleId: null,
        conditions: [is('source.ip', '10.0.0.9')],
        days: 30,
      });
      expect(exception).toMatchObject({ ruleId: null, ruleTitle: null });
      await ingest(...bruteForce(10, '10.0.0.9'));
      expect(await alerts(BRUTE_FORCE)).toEqual([]);
      await ingest(...bruteForce(8, '10.0.0.8'));
      expect(await alerts(BRUTE_FORCE)).toHaveLength(1);
    });

    it('for a correlation looks at what its events have in common', async () => {
      await create({
        ruleId: BRUTE_FORCE,
        conditions: [{ field: 'Source.IP', kind: 'network', values: ['10.0.0.0/24'] }],
      });
      await ingest(...bruteForce(10, '10.0.0.9'), ...bruteForce(8, '10.0.1.9'));
      expect((await alerts(BRUTE_FORCE)).map((alert) => alert.entities.ips)).toEqual([
        ['10.0.1.9'],
      ]);
    });

    it('goes on after a restart', async () => {
      await create();
      const engine = createDetector({ rulesDir: join(repoRoot, 'rules') });
      const catalog = createRuleCatalog({ engine, pool: db.pool });
      expect(catalog.exceptionsOf(SUDO)).toEqual([]);
      await catalog.ready();
      expect(catalog.exceptionsOf(SUDO.toUpperCase())).toHaveLength(1);
      expect(catalog.exceptionsOf(BRUTE_FORCE)).toEqual([]);
    });

    it('goes on when a newer version left one that this one does not know', async () => {
      const { exception } = await create();
      const newer = await create({ conditions: [is('user.name', 'mallory')] });
      await db.pool.query(
        `UPDATE rule_exceptions SET conditions = jsonb_set(conditions, '{0,kind}', '"sounds"')
          WHERE id = $1`,
        [newer.exception.id],
      );
      const warn = vi.fn();
      const engine = createDetector({ rulesDir: join(repoRoot, 'rules') });
      const catalog = createRuleCatalog({ engine, pool: db.pool, log: { warn } });
      await catalog.ready();
      expect(catalog.exceptionsOf(SUDO).map(({ id }) => id)).toEqual([exception.id]);
      expect(warn).toHaveBeenCalledExactlyOnceWith(
        { ids: [newer.exception.id] },
        expect.any(String),
      );
      // It leaves out nothing, so it is not among the ones that do, nor can it be changed.
      expect((await list()).map(({ id }) => id)).toEqual([exception.id]);
      await request(app).post(`/api/exceptions/${newer.exception.id}/end`).expect(404);
    });

    it.each<[string, Partial<ExceptionBody>, string]>([
      ['a rule that is not there', { ruleId: UNKNOWN }, 'ruleId'],
      [
        'a rule that raises no alerts of its own',
        { ruleId: '5ab518e4-b4bf-44a2-9874-a8e86a590287' },
        'ruleId',
      ],
      [
        'something that the events of a correlation do not share',
        { ruleId: BRUTE_FORCE, conditions: [is('source.ip', '10.0.0.9'), is('user.name', 'root')] },
        'conditions.1.field',
      ],
      ['no conditions', { conditions: [] }, 'conditions'],
      ['no values', { conditions: [is('user.name')] }, 'conditions.0.values'],
      [
        'a part of a value that nearly every one has',
        { conditions: [{ field: 'user.name', kind: 'contains', values: ['a'] }] },
        'conditions.0.values.0',
      ],
      [
        'nearly every address',
        { conditions: [{ field: 'source.ip', kind: 'network', values: ['0.0.0.0/0'] }] },
        'conditions.0.values.0',
      ],
      [
        'what is no network',
        { conditions: [{ field: 'source.ip', kind: 'network', values: ['web-01'] }] },
        'conditions.0.values.0',
      ],
      [
        'a character that the database does not hold',
        { conditions: [is('user.name', 'a\u0000b')] },
        'conditions.0.values.0',
      ],
      ['no reason', { reason: '   ' }, 'reason'],
      ['more than a year', { days: 366 }, 'days'],
      ['more than ninety days for every rule', { ruleId: null, days: 91 }, 'days'],
    ])('answers 400 for %s', async (_name, body, path) => {
      const res = await request(app).post('/api/exceptions').send(bodyOf(body)).expect(400);
      expect(problemSchema.parse(res.body).errors?.map((error) => error.path)).toEqual([path]);
      expect(await list()).toEqual([]);
    });

    it('answers 409 when there are as many as there can be', async () => {
      const { exception } = await create();
      await db.pool.query(`UPDATE rule_exceptions SET until = now() - interval '1 hour'`);
      await db.pool.query(
        `INSERT INTO rule_exceptions (id, conditions, reason, created_by, created_at, until)
         SELECT gen_random_uuid(), '[{"field":"a","kind":"is","values":["b"]}]', 'r', 'x', now(),
                now() + n * interval '1 day'
           FROM generate_series(-20, 500) AS n WHERE n <> 0`,
      );
      await request(app).post('/api/exceptions').send(bodyOf({})).expect(409);
      // Nor can one whose time was over be put back.
      const renew = (id: string) => request(app).patch(`/api/exceptions/${id}`).send({ days: 1 });
      await renew(exception.id).expect(409);
      await renew((await list())[0]?.id ?? '').expect(200);
      expect(await list()).toHaveLength(500);
    });
  });

  describe('what one would have done', () => {
    beforeEach(async () => {
      await ingest(
        sudoLine(50, 'intern', 'db-01'),
        sudoLine(49, 'intern', 'db-01', '/usr/bin/id'),
        sudoLine(48, 'intern', 'web-01'),
        sudoLine(47, 'mallory', 'db-01'),
        ...bruteForce(40, '10.0.0.9'),
      );
      const { rows } = await db.pool.query<{ n: number }>('SELECT count(*)::int AS n FROM alerts');
      // Three of sudo and the brute force; the two of the same user and host are one.
      expect(rows[0]?.n).toBe(4);
    });

    it('is said of the alerts of the rule', async () => {
      const intern = [is('user.name', 'INTERN')];
      expect(await reach({ conditions: intern })).toEqual({
        alerts: 3,
        looked: 3,
        covered: 2,
        partly: { alerts: 0, events: 0, kept: 0 },
        own: null,
        open: 2,
      });
      expect(await reach({ conditions: [...intern, is('host.name', 'web-01')] })).toMatchObject({
        covered: 1,
      });
      expect(await reach({ conditions: [is('user.name', 'nobody')] })).toMatchObject({
        looked: 3,
        covered: 0,
      });
    });

    it('takes all the events of an alert, not some of them', async () => {
      const command = { field: 'sudo.command', kind: 'ends' as const, values: ['/id'] };
      expect(await reach({ conditions: [is('host.name', 'db-01'), command] })).toMatchObject({
        covered: 0,
      });
    });

    it('does not take the first hundred events for all that an alert counts (S18-S31 review)', async () => {
      // One alert of a hundred and twenty matches. It holds the events of the first hundred.
      const many = (from: number, count: number, command: string) =>
        Array.from({ length: count }, (_, i) =>
          sudoLine(30 - (from + i) / 60, 'intern', 'app-01', command),
        );
      await ingest(...many(0, 100, '/usr/bin/id'), ...many(100, 20, '/usr/bin/passwd root'));
      const [alert] = (await alerts(SUDO)).filter((a) => a.entities.hosts.includes('app-01'));
      expect(alert).toMatchObject({ count: 120, status: 'new' });

      const conditions = [
        is('host.name', 'app-01'),
        { field: 'sudo.command', kind: 'ends' as const, values: ['/id'] },
      ];
      // The twenty that it does not hold asked for something else: nobody can say it covers them.
      // It is said that there is one like that (S54).
      expect(await reach({ conditions })).toEqual({
        alerts: 4,
        looked: 4,
        covered: 0,
        partly: { alerts: 1, events: 120, kept: 100 },
        own: null,
        open: 0,
      });
      expect(await create({ conditions, closeOpen: true })).toMatchObject({ closed: 0 });
      expect((await alerts(SUDO)).find(({ id }) => id === alert?.id)?.status).toBe('new');

      // Whoever writes it from that alert has it in front of them, and it closes with the others.
      const alertId = alert?.id;
      expect(await reach({ conditions, alertId })).toMatchObject({
        covered: 0,
        own: true,
        open: 1,
      });
      expect(await create({ conditions, alertId, closeOpen: true })).toMatchObject({ closed: 1 });
      expect((await alerts(SUDO)).find(({ id }) => id === alertId)).toMatchObject({
        status: 'closed',
        resolution: 'false_positive',
      });
      expect(await reach({ conditions, alertId })).toMatchObject({ own: null, open: 0 });
    });

    it('closes the alert that it is written from only if that is what it says (S54)', async () => {
      const [mallory] = (await alerts(SUDO)).filter((a) => a.entities.users.includes('mallory'));
      const alertId = mallory?.id;
      expect(await reach({ alertId })).toMatchObject({ covered: 2, own: false, open: 2 });
      const conditions = [is('user.name', 'mallory')];
      // Counted once, though it is one of those that it covers.
      expect(await reach({ conditions, alertId })).toMatchObject({
        covered: 1,
        own: true,
        open: 1,
      });
      // From another rule there is nothing to close.
      const ip = [is('source.ip', '10.0.0.9')];
      expect(await reach({ ruleId: BRUTE_FORCE, conditions: ip, alertId })).toMatchObject({
        covered: 1,
        own: null,
      });
      expect(await create({ alertId, closeOpen: true })).toMatchObject({ closed: 2 });
      expect((await alerts(SUDO)).find(({ id }) => id === alertId)?.status).toBe('new');
      expect(await create({ conditions, alertId, closeOpen: true })).toMatchObject({ closed: 1 });
    });

    it('is written from an alert of a correlation too (S54)', async () => {
      const [alert] = await alerts(BRUTE_FORCE);
      const body = { ruleId: BRUTE_FORCE, alertId: alert?.id };
      const conditions = [is('source.ip', '10.0.0.9')];
      expect(await reach({ ...body, conditions })).toMatchObject({ own: true, open: 1 });
      // It is in front of whoever writes it, though it is of before the days that are looked at.
      await db.pool.query(
        `UPDATE alerts SET matched_at = now() - interval '31 days' WHERE id = $1`,
        [alert?.id],
      );
      expect(await reach({ ...body, conditions })).toMatchObject({
        looked: 0,
        own: true,
        open: 1,
      });
      const another = [is('source.ip', '10.0.0.8')];
      expect(await reach({ ...body, conditions: another })).toMatchObject({ own: false, open: 0 });
    });

    it('is said of a correlation, and of every rule', async () => {
      const ip = [is('source.ip', '10.0.0.9')];
      expect(await reach({ ruleId: BRUTE_FORCE, conditions: ip })).toMatchObject({
        alerts: 1,
        looked: 1,
        covered: 1,
      });
      expect(await reach({ ruleId: null, conditions: ip })).toMatchObject({
        alerts: 4,
        covered: 1,
      });
      expect(
        await reach({ ruleId: null, conditions: [is('host.name', 'db-01', 'web-01')] }),
      ).toMatchObject({ covered: 4 });
    });

    it('does not look at an alert whose events are gone, nor at one of a month ago', async () => {
      const [alert] = (await alerts(SUDO)).filter((a) => a.entities.users.includes('mallory'));
      await db.pool.query('DELETE FROM alert_events WHERE alert_id = $1', [alert?.id]);
      expect(await reach({ alertId: alert?.id })).toMatchObject({
        alerts: 3,
        looked: 2,
        covered: 2,
        own: null,
        open: 2,
      });
      await db.pool.query(
        `UPDATE alerts SET matched_at = now() - interval '31 days' WHERE id = $1`,
        [alert?.id],
      );
      expect(await reach({})).toMatchObject({ alerts: 2, looked: 2, covered: 2, open: 2 });
    });

    it('can be done to the ones that are open', async () => {
      const all = await alerts(SUDO);
      const [noted, plain] = all.filter((alert) => alert.entities.users.includes('intern'));
      await request(app)
        .patch(`/api/alerts/${noted?.id ?? ''}`)
        .send({ status: 'acknowledged', note: 'Lo vi con él' })
        .expect(200);
      const told: string[] = [];
      deps.hub.publish = ({ alert }) => void told.push(alert.id);

      const { closed, exception } = await create({ closeOpen: true });
      expect(closed).toBe(2);
      const after = new Map((await alerts(SUDO)).map((alert) => [alert.id, alert]));
      expect(after.get(noted?.id ?? '')).toMatchObject({
        status: 'closed',
        resolution: 'false_positive',
        note: 'Lo vi con él',
      });
      expect(after.get(plain?.id ?? '')).toMatchObject({
        status: 'closed',
        resolution: 'false_positive',
        note: exception.reason,
      });
      expect([...after.values()].filter((alert) => alert.status === 'new')).toHaveLength(1);
      expect(told.sort()).toEqual([noted?.id, plain?.id].sort());
      const [entry] = await audit('exception.create');
      expect((entry?.details['closed'] as string[]).sort()).toEqual(told);
      expect(await reach({})).toMatchObject({ covered: 2, open: 0 });
    });

    it('closes them as something normal when whoever writes it says so (S79)', async () => {
      const { closed } = await create({ closeOpen: true, closeAs: 'benign' });
      expect(closed).toBe(2);
      const after = (await alerts(SUDO)).filter((alert) => alert.status === 'closed');
      expect(after.map((alert) => alert.resolution)).toEqual(['benign', 'benign']);
    });

    it('does not touch one that somebody else is closing', async () => {
      const [alert] = (await alerts(SUDO)).filter((a) => a.entities.users.includes('intern'));
      const other = await db.pool.connect();
      try {
        const { rows } = await other.query<{ pid: number }>('SELECT pg_backend_pid() AS pid');
        await other.query('BEGIN');
        await other.query(
          `UPDATE alerts SET status = 'closed', resolution = 'true_positive' WHERE id = $1`,
          [alert?.id],
        );
        const asked = create({ closeOpen: true });
        await vi.waitFor(async () => {
          const waiting = await db.pool.query(
            'SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))',
            [rows[0]?.pid],
          );
          expect(waiting.rowCount).toBe(1);
        }, 20_000);
        await other.query('COMMIT');
        // Of the two that it covers.
        expect(await asked).toMatchObject({ closed: 1 });
      } finally {
        other.release();
      }
      const now = (await alerts(SUDO)).find(({ id }) => id === alert?.id);
      expect(now).toMatchObject({ status: 'closed', resolution: 'true_positive', note: null });
    });

    it('is not done to them if nobody asks', async () => {
      await create();
      expect((await alerts(SUDO)).every((alert) => alert.status === 'new')).toBe(true);
    });
  });

  describe('changing one', () => {
    const change = (id: string, body: unknown) =>
      request(app)
        .patch(`/api/exceptions/${id}`)
        .send(body as object);

    it('gives it another reason or more days, and nothing else', async () => {
      const { exception } = await create({ days: 7 });
      const renewed = ruleExceptionSchema.parse(
        (await change(exception.id, { days: 30 }).expect(200)).body,
      );
      expect(renewed.reason).toBe(exception.reason);
      expect(Date.parse(renewed.until) - Date.now()).toBeGreaterThan(29 * DAY_MS);
      await change(exception.id, { reason: 'Hasta que acabe el ciclo' }).expect(200);
      expect(await list()).toMatchObject([
        { reason: 'Hasta que acabe el ciclo', until: renewed.until },
      ]);
      expect((await audit('exception.update')).map((entry) => entry.details)).toEqual([
        { rule: SUDO_TITLE, reason: 'Hasta que acabe el ciclo' },
        { rule: SUDO_TITLE, until: renewed.until },
      ]);
      await change(exception.id, { conditions: [is('user.name', 'root')] }).expect(400);
      await change(exception.id, {}).expect(400);
    });

    it('puts back one whose time was over', async () => {
      const { exception } = await create();
      await db.pool.query(`UPDATE rule_exceptions SET until = now() - interval '1 hour'`);
      await deps.rules.readExceptions();
      expect(await list()).toEqual([]);
      expect(await list('?state=past')).toMatchObject([{ id: exception.id, state: 'expired' }]);
      // What happened before its end is still left out, whenever it arrives.
      expect(await ingest(sudoLine(5), sudoLine(90))).toMatchObject({ alertsCreated: 1 });
      expect((await list('?state=past'))[0]?.leftOut).toBe(1);

      await change(exception.id, { days: 1 }).expect(200);
      expect(await ingest(sudoLine(1))).toMatchObject({ alertsCreated: 0 });
      expect(await list()).toMatchObject([{ state: 'active', leftOut: 2 }]);
    });

    it('answers 404 for one that is not there and 400 for too long for every rule', async () => {
      await change(UNKNOWN, { days: 1 }).expect(404);
      const { exception } = await create({ ruleId: null, days: 30 });
      const res = await change(exception.id, { days: 91 }).expect(400);
      expect(problemSchema.parse(res.body).errors).toMatchObject([{ path: 'days' }]);
    });
  });

  describe('ending one', () => {
    it('lets the rule raise its alerts again, and says who did it', async () => {
      const { exception } = await create();
      const end = () => request(app).post(`/api/exceptions/${exception.id}/end`).expect(200);
      expect(await ingest(sudoLine(5))).toMatchObject({ alertsCreated: 0 });
      const ended = ruleExceptionSchema.parse((await end()).body);
      expect(ended).toMatchObject({ state: 'ended', endedBy: TEST_USERNAME, leftOut: 1 });
      expect(await ingest(sudoLine(4))).toMatchObject({ alertsCreated: 1 });
      expect(await list()).toEqual([]);
      expect(await list('?state=past')).toEqual([ended]);

      // Again, it changes nothing.
      expect((await end()).body).toEqual(ended);
      expect(await audit('exception.end')).toMatchObject([
        { target: exception.id, details: { rule: SUDO_TITLE, leftOut: 1 } },
      ]);
      await request(app).patch(`/api/exceptions/${exception.id}`).send({ days: 1 }).expect(409);
    });

    it('answers 404 for one that is not there', async () => {
      await request(app).post(`/api/exceptions/${UNKNOWN}/end`).expect(404);
    });
  });

  it('lists those of a rule with the ones for every rule, the first to end first', async () => {
    await create({ reason: 'one', days: 60 });
    await create({ reason: 'every', ruleId: null, days: 30 });
    await create({
      reason: 'other',
      ruleId: BRUTE_FORCE,
      conditions: [is('source.ip', '10.0.0.9')],
    });
    const reasons = async (query: string) => (await list(query)).map(({ reason }) => reason);
    expect(await reasons('')).toEqual(['every', 'one', 'other']);
    expect(await reasons(`?ruleId=${SUDO.toUpperCase()}`)).toEqual(['every', 'one']);
    await request(app).get('/api/exceptions?state=all').expect(400);
  });

  it('reaches the engine before the next batch when it could not be read at once', async () => {
    await deps.rules.ready();
    const query = db.pool.query.bind(db.pool);
    let failed = 0;
    // The exception is stored, and right after that the database is gone for a moment.
    db.pool.query = ((...args: unknown[]) => {
      const [text] = args;
      if (typeof text === 'string' && text.includes('ended_at IS NULL ORDER BY') && failed === 0) {
        failed += 1;
        return Promise.reject(new Error('the database is gone'));
      }
      return (query as (...all: unknown[]) => unknown)(...args);
    }) as typeof query;
    try {
      await create();
      expect(failed).toBe(1);
      expect(deps.rules.exceptionsOf(SUDO)).toEqual([]);
      expect(await ingest(sudoLine(5))).toMatchObject({ accepted: 1, alertsCreated: 0 });
      expect(deps.rules.exceptionsOf(SUDO)).toHaveLength(1);
    } finally {
      db.pool.query = query;
    }
  });

  describe('the noise', () => {
    const noise = async (query = '') => {
      const res = await request(app).get(`/api/noise${query}`).expect(200);
      return noiseSchema.parse(res.body);
    };

    it('is the rules with the most alerts, and what is the same in most of them', async () => {
      await ingest(
        sudoLine(50, 'intern', 'db-01'),
        sudoLine(49, 'intern', 'db-01'),
        sudoLine(48, 'mallory', 'db-01'),
        sudoLine(47, 'eve', 'db-01'),
        ...bruteForce(40, '10.0.0.9'),
      );
      // The brute force is one alert, which is no noise; it is among all of them.
      const [first, second] = await alerts(SUDO);
      for (const [alert, resolution] of [
        [first, 'benign'],
        [second, 'true_positive'],
      ] as const) {
        await request(app)
          .patch(`/api/alerts/${alert?.id ?? ''}`)
          .send({ status: 'closed', resolution })
          .expect(200);
      }
      await create({ conditions: [is('user.name', 'intern')] });
      await create({ conditions: [is('user.name', 'other')] });
      await ingest(sudoLine(2, 'intern', 'db-01'));

      const { days, from, alerts: total, rules } = await noise();
      expect([days, total]).toEqual([30, 4]);
      expect((Date.now() - Date.parse(from)) / DAY_MS).toBeCloseTo(30, 2);
      expect(rules).toEqual([
        {
          id: SUDO,
          title: SUDO_TITLE,
          type: 'sigma',
          level: 'medium',
          enabled: true,
          alerts: 3,
          matches: 4,
          closed: 2,
          harmless: 1,
          often: [{ what: 'host', value: 'db-01', alerts: 3 }],
          exceptions: 2,
          leftOut: 1,
        },
      ]);
    });

    it('is of the days that are asked for', async () => {
      await ingest(sudoLine(5), sudoLine(4, 'mallory'));
      await db.pool.query(`UPDATE alerts SET matched_at = now() - interval '20 days'`);
      expect(await noise('?days=7')).toMatchObject({ days: 7, alerts: 0, rules: [] });
      expect((await noise('?days=30')).rules).toMatchObject([
        { alerts: 2, often: [{ what: 'host' }] },
      ]);
      await request(app).get('/api/noise?days=8').expect(400);
    });
  });

  describe('the level of a rule', () => {
    const patch = (body: object) => request(app).patch(`/api/rules/${SUDO}`).send(body);

    it('can be another here, and is the one of its next alerts', async () => {
      await ingest(sudoLine(50));
      const res = await patch({ level: 'critical' }).expect(200);
      expect(res.body).toMatchObject({ level: 'critical', authorLevel: 'medium', enabled: true });
      await ingest(sudoLine(5, 'mallory'));
      const levels = (await alerts(SUDO)).map((a) => [a.entities.users[0], a.level]);
      expect(levels).toEqual([
        ['mallory', 'critical'],
        ['intern', 'medium'],
      ]);

      const detail = await request(app).get(`/api/rules/${SUDO}`).expect(200);
      expect(ruleDetailResponseSchema.parse(detail.body).rule).toMatchObject({
        level: 'critical',
        authorLevel: 'medium',
      });
      const listed = await request(app).get('/api/rules?level=critical&q=sudoers').expect(200);
      expect((listed.body as { items: unknown[] }).items).toHaveLength(1);
    });

    it('stays when the rule is turned off and on, and goes when it is given back', async () => {
      await patch({ enabled: false }).expect(200);
      const off = await patch({ level: 'low' }).expect(200);
      expect(off.body).toMatchObject({ level: 'low', enabled: false });
      const both = await patch({ enabled: true }).expect(200);
      expect(both.body).toMatchObject({ level: 'low', enabled: true });
      const engine = createDetector({ rulesDir: join(repoRoot, 'rules') });
      const catalog = createRuleCatalog({ engine, pool: db.pool });
      await catalog.ready();
      expect(catalog.get(SUDO)?.meta).toMatchObject({ level: 'low', authorLevel: 'medium' });

      const back = await patch({ level: null }).expect(200);
      expect(back.body).toMatchObject({ level: 'medium' });
      expect(back.body).not.toHaveProperty('authorLevel');
      expect((await audit('rule.update')).map((entry) => entry.details)).toEqual([
        { title: SUDO_TITLE, level: 'medium', before: 'low' },
        { title: SUDO_TITLE, enabled: true },
        { title: SUDO_TITLE, level: 'low', before: 'medium' },
        { title: SUDO_TITLE, enabled: false },
      ]);
    });

    it('has to be one of the five', async () => {
      await patch({ level: 'urgent' }).expect(400);
    });
  });
});
