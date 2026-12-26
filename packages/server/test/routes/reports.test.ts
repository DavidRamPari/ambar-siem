/** Reports (S35): the one of a case, the file with its evidence, and the summary of a week. */
import { createHash } from 'node:crypto';
import {
  archivedEventSchema,
  auditPageSchema,
  caseDetailSchema,
  caseReportSchema,
  problemSchema,
  weekReportSchema,
  type Alert,
  type CaseCreateBody,
  type CaseReport,
  type NormalizedEvent,
  type WeekReport,
} from '@centinela/shared';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createPgAlertSink } from '../../src/db/alert-sink.js';
import { eventsKeptBy } from '../../src/db/evidence.js';
import { createEventStore } from '../../src/db/events-write.js';
import type { RunSearch } from '../../src/db/search-reader.js';
import type { AlertRuleInfo } from '../../src/pipeline/types.js';
import { describeEvidence, EvidenceChanged, writeEvidence } from '../../src/reports/evidence.js';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME, createSignedInSession, createTestAccount } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { HOUR, MINUTE, RULES, ago, testCandidate, testEvent } from '../helpers/seed.js';

const UNKNOWN = '00000000-0000-4000-8000-00000000abcd';
const sha256 = (text: string) => createHash('sha256').update(text).digest('hex');

describe('reports API', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  let deps: ReturnType<typeof createTestApp>['deps'];

  beforeEach(async () => {
    db = await createTestDatabase();
    ({ app, deps } = createTestApp({ pool: db.pool }));
  });
  afterEach(() => db.cleanup());

  let made = 0;
  /** An alert with its events, which are stored too. */
  async function raise({
    rule = RULES.notInSudoers,
    events = [],
    host = 'bastion-01',
    users = ['ana'],
    ips = ['203.0.113.45'],
    when = HOUR,
    raisedAt,
  }: {
    rule?: AlertRuleInfo;
    events?: NormalizedEvent[];
    host?: string | null;
    users?: string[];
    ips?: string[];
    /** How long ago it happened, for one without events. */
    when?: number;
    /** When it was raised, if not now. */
    raisedAt?: string;
  } = {}): Promise<Alert> {
    made += 1;
    await createEventStore(db.pool).insertMany(events);
    const { created } = await createPgAlertSink(db.pool).upsert([
      testCandidate({
        rule,
        dedupKey: `test ${made}`,
        firstSeen: events[0]?.ts ?? ago(when),
        lastSeen: events.at(-1)?.ts ?? ago(when),
        eventIds: events.map(({ id }) => id),
        host,
        users,
        ips,
      }),
    ]);
    const [alert] = created;
    if (alert === undefined) throw new Error('no alert was created');
    if (raisedAt !== undefined) {
      await db.pool.query('UPDATE alerts SET created_at = $2 WHERE id = $1', [alert.id, raisedAt]);
    }
    return alert;
  }
  /** One each second, the last one `last` ago. */
  const failures = (count: number, last = HOUR, overrides: Partial<NormalizedEvent> = {}) =>
    Array.from({ length: count }, (_, i) =>
      testEvent({ ts: ago(last + (count - 1 - i) * 1000), ...overrides }),
    );

  async function open(body: Partial<CaseCreateBody> = {}): Promise<string> {
    const res = await request(app)
      .post('/api/cases')
      .send({ title: 'Somebody got into bastion-01', ...body })
      .expect(201);
    return caseDetailSchema.parse(res.body).case.id;
  }
  const reportOf = async (id: string, lang = 'en'): Promise<CaseReport> =>
    caseReportSchema.parse(
      (await request(app).get(`/api/cases/${id}/report?lang=${lang}`).expect(200)).body,
    );
  const evidenceOf = (id: string) => request(app).get(`/api/cases/${id}/evidence`);
  const week = async (query: string): Promise<WeekReport> =>
    weekReportSchema.parse((await request(app).get(`/api/reports/week?${query}`).expect(200)).body);

  describe('GET /api/cases/:id/report', () => {
    it('has what each rule found, with its first events and the last one', async () => {
      const guessed = failures(6);
      const scanned = failures(1, 30 * MINUTE, { host: 'web-01', user: undefined });
      const alerts = [
        await raise({ rule: RULES.suspiciousAgent, events: scanned, host: 'web-01', users: [] }),
        await raise({
          rule: RULES.bruteforce,
          events: guessed.slice(0, 4),
          users: ['ana', 'root'],
        }),
        await raise({ rule: RULES.bruteforce, events: guessed.slice(4) }),
      ];
      const id = await open({ alertIds: alerts.map((alert) => alert.id) });
      const report = await reportOf(id);

      expect(report.case).toMatchObject({ id, number: 1, state: 'open', alerts: 3 });
      expect(report.alerts).toHaveLength(3);
      expect(report.entries).toMatchObject([{ action: { kind: 'opened', alerts: 3 } }]);
      expect(report.detections).toMatchObject([
        {
          ruleId: RULES.bruteforce.id,
          level: 'high',
          alerts: 2,
          kept: 6,
          firstSeen: guessed[0]?.ts,
          lastSeen: guessed[5]?.ts,
          hosts: ['bastion-01'],
          license: 'MIT',
        },
        {
          ruleId: RULES.suspiciousAgent.id,
          alerts: 1,
          kept: 1,
          // DRL 1.1: whoever wrote the rule, where it is and under which terms.
          author: RULES.suspiciousAgent.author,
          url: RULES.suspiciousAgent.url,
          license: 'DRL-1.1',
        },
      ]);
      const [bruteforce] = report.detections;
      expect(bruteforce?.events.map((event) => event.id)).toEqual(
        [guessed[0], guessed[1], guessed[5]].map((event) => event?.id),
      );
      expect(bruteforce?.events[0]?.message).toBe(guessed[0]?.message);
      expect(report.moreRules).toBe(0);
      // Those of more alerts first, and not the accounts that every machine has.
      expect(report.involved.items.map(({ kind, name, alerts: n }) => [kind, name, n])).toEqual([
        ['host', 'bastion-01', 2],
        ['host', 'web-01', 1],
        ['user', 'ana', 2],
        ['address', '203.0.113.45', 3],
      ]);
      expect(report.involved.more).toEqual({ host: 0, user: 0, address: 0 });
    });

    it('explains the rules in the language that was asked for', async () => {
      const id = await open({
        alertIds: [
          (await raise({ rule: RULES.bruteforce })).id,
          (await raise({ rule: RULES.removed })).id,
        ],
      });
      const explained = async (lang: string) =>
        (await reportOf(id, lang)).detections.map((detection) => detection.explained);
      const [removed, inEnglish] = await explained('en');
      const [, inSpanish] = await explained('es');
      // A rule that is not there any more has nobody to explain it.
      expect(removed).toBeNull();
      expect(inEnglish).toMatchObject({ byAi: true });
      expect(inSpanish).toMatchObject({ byAi: true });
      expect(inSpanish?.text).toMatch(/inicios? de sesión/i);
      expect(inEnglish?.text).not.toBe(inSpanish?.text);
      await request(app).get(`/api/cases/${id}/report?lang=fr`).expect(400);
    });

    it('is of a case without alerts too', async () => {
      const report = await reportOf(await open());
      expect(report).toMatchObject({
        detections: [],
        involved: { items: [], threats: [] },
        evidence: { events: 0, bytes: 0, sha256: sha256(''), missing: 0 },
      });
    });

    it('is only of a case that there is', async () => {
      await request(app).get(`/api/cases/${UNKNOWN}/report`).expect(404);
      await request(app).get('/api/cases/one/report').expect(400);
    });
  });

  describe('GET /api/cases/:id/evidence', () => {
    it('is the file that the report describes', async () => {
      const events = failures(7);
      const [first] = events;
      const id = await open({
        alertIds: [
          // Two alerts can have the same event, which is once in the file.
          (await raise({ events: events.slice(0, 5) })).id,
          (await raise({ rule: RULES.bruteforce, events: events.slice(3) })).id,
        ],
      });
      const { evidence } = await reportOf(id);
      const res = await evidenceOf(id).expect(200);
      expect(res.headers['content-type']).toBe('application/x-ndjson; charset=utf-8');
      expect(res.headers['content-disposition']).toBe(
        'attachment; filename="case-1-evidence.ndjson"',
      );
      expect(evidence).toEqual({
        events: 7,
        bytes: Buffer.byteLength(res.text),
        sha256: sha256(res.text),
        missing: 0,
      });
      const lines = res.text.trimEnd().split('\n');
      const read = lines.map((line) => archivedEventSchema.parse(JSON.parse(line)));
      expect(read.map((event) => event.id)).toEqual(events.map((event) => event.id));
      expect(read[0]).toMatchObject({ message: first?.message, host: first?.host });

      // The same bytes the next time.
      expect((await evidenceOf(id).expect(200)).text).toBe(res.text);
      const audit = await request(app).get('/api/audit?action=case.evidence').expect(200);
      expect(auditPageSchema.parse(audit.body).items[0]).toMatchObject({
        actor: TEST_USERNAME,
        target: id,
        details: { number: 1, events: 7, bytes: evidence.bytes, sha256: evidence.sha256 },
      });
    });

    it('says how many events the server has no more', async () => {
      const [stays, leaves] = failures(2);
      if (stays === undefined || leaves === undefined) throw new Error('no events');
      const id = await open({ alertIds: [(await raise({ events: [stays, leaves] })).id] });
      await db.pool.query('DELETE FROM events WHERE id = $1', [leaves.id]);
      const { evidence, detections } = await reportOf(id);
      expect(evidence).toMatchObject({ events: 1, missing: 1 });
      expect(detections[0]).toMatchObject({ kept: 1 });
    });

    it('takes what is dated after its alert, and what one line of a log says', async () => {
      const hostile = '=cmd|\' /C calc\'!A0 <img src=x onerror=alert(1)> \u202e "quoted" \\ ñ';
      const event = testEvent({ ts: ago(HOUR), message: hostile });
      const id = await open({ alertIds: [(await raise({ events: [event] })).id] });
      const line = (await evidenceOf(id).expect(200)).text;
      expect(line.split('\n')).toHaveLength(2);
      expect(archivedEventSchema.parse(JSON.parse(line)).message).toBe(hostile);
      expect((await reportOf(id)).detections[0]?.events[0]?.message).toBe(hostile);
    });

    it('is for whoever can take events out', async () => {
      const id = await open();
      await createTestAccount(db.pool, { username: 'mira', role: 'viewer' });
      const { cookie } = await createSignedInSession(deps.config, db.pool, 'mira');
      await request(app).get(`/api/cases/${id}/evidence`).set('Cookie', cookie).expect(403);
      await request(app).get(`/api/cases/${id}/report`).set('Cookie', cookie).expect(200);
      await request(app).get(`/api/cases/${UNKNOWN}/evidence`).expect(404);
    });

    it('is read in pieces, in order, and not given when something is not there any more', async () => {
      const events = failures(1_203);
      const alerts = [
        await raise({ events: events.slice(0, 700) }),
        await raise({ events: events.slice(700) }),
      ];
      const run: RunSearch = (search) => search(db.pool);
      const evidence = await eventsKeptBy(
        db.pool,
        alerts.map((alert) => alert.id),
      );
      // An alert keeps some of its events, not all of them.
      const linked = evidence.kept.map(({ id }) => id);
      expect(linked).toEqual(events.flatMap(({ id }) => (linked.includes(id) ? id : [])));
      let pieces = 0;
      let text = '';
      for await (const piece of writeEvidence(run, evidence.kept)) {
        pieces += 1;
        text += piece;
      }
      expect(pieces).toBe(Math.ceil(linked.length / 500));
      expect(await describeEvidence(run, evidence)).toEqual({
        events: linked.length,
        bytes: Buffer.byteLength(text),
        sha256: sha256(text),
        missing: 0,
      });

      await db.pool.query('DELETE FROM events WHERE id = $1', [linked.at(-1)]);
      await expect(describeEvidence(run, evidence)).rejects.toThrow(EvidenceChanged);
    });
  });

  describe('GET /api/reports/week', () => {
    // A week that ended: from the 7th to the 13th of December of 2026, in Lima.
    const ASKED = 'week=2026-12-07&timeZone=America/Lima';
    const close = (ids: string[], resolution: string) =>
      request(app).post('/api/alerts/bulk').send({ ids, status: 'closed', resolution }).expect(200);

    it('counts the alerts by when they were raised, where the reader is', async () => {
      // The last minute of Sunday the 6th in Lima is Monday in UTC: it is of the week before.
      await raise({ raisedAt: '2026-12-07T04:59:00Z' });
      const monday = await raise({ rule: RULES.bruteforce, raisedAt: '2026-12-07T05:00:00Z' });
      const noise = await raise({ rule: RULES.suspiciousAgent, raisedAt: '2026-12-10T15:00:00Z' });
      await raise({
        rule: RULES.suspiciousAgent,
        host: 'web-01',
        raisedAt: '2026-12-10T16:00:00Z',
      });
      const attack = await raise({ rule: RULES.removed, raisedAt: '2026-12-14T04:59:59Z' });
      await raise({ raisedAt: '2026-12-14T05:00:00Z' });
      await close([monday.id], 'true_positive');
      await close([noise.id], 'false_positive');
      // Somebody works on it still, and knows what it is already (S54).
      await request(app)
        .patch(`/api/alerts/${attack.id}`)
        .send({ status: 'acknowledged', resolution: 'true_positive' })
        .expect(200);

      const report = await week(ASKED);
      expect(report).toMatchObject({
        week: '2026-12-07',
        timeZone: 'America/Lima',
        from: '2026-12-07T05:00:00.000Z',
        to: '2026-12-14T05:00:00.000Z',
      });
      const none = { informational: 0, low: 0, medium: 0, high: 0, critical: 0 };
      expect(report.alerts.byLevel).toEqual({ ...none, critical: 1, high: 1, medium: 2 });
      expect(report.alerts.before).toEqual({ ...none, medium: 1 });
      expect(report.alerts.byDay).toEqual([
        { day: '2026-12-07', byLevel: { ...none, high: 1 } },
        { day: '2026-12-08', byLevel: none },
        { day: '2026-12-09', byLevel: none },
        { day: '2026-12-10', byLevel: { ...none, medium: 2 } },
        { day: '2026-12-11', byLevel: none },
        { day: '2026-12-12', byLevel: none },
        { day: '2026-12-13', byLevel: { ...none, critical: 1 } },
      ]);
      expect(report.alerts.outcome).toEqual({
        open: 1,
        openSevere: 1,
        truePositive: 2,
        falsePositive: 1,
        benign: 0,
      });
      expect(report.rules).toMatchObject([
        { ruleId: RULES.removed.id, level: 'critical', alerts: 1, explained: null },
        { ruleId: RULES.bruteforce.id, level: 'high', alerts: 1 },
        {
          ruleId: RULES.suspiciousAgent.id,
          alerts: 2,
          hosts: 2,
          falsePositives: 1,
          author: RULES.suspiciousAgent.author,
          license: 'DRL-1.1',
        },
      ]);
      expect(report.moreRules).toBe(0);
    });

    it('has the cases that were open in it, and how long they took', async () => {
      const at = async (id: string, opened: string, closed: string | null) => {
        if (closed !== null) {
          await request(app)
            .post(`/api/cases/${id}/close`)
            .send({ resolution: 'true_positive', summary: 'The password was changed.' })
            .expect(200);
        }
        await db.pool.query('UPDATE cases SET opened_at = $2, closed_at = $3 WHERE id = $1', [
          id,
          opened,
          closed,
        ]);
      };
      const severe = await raise({ rule: RULES.bruteforce, raisedAt: '2026-12-08T10:00:00Z' });
      const opened = await open({ title: 'Opened and closed', alertIds: [severe.id] });
      await at(opened, '2026-12-08T10:30:00Z', '2026-12-08T14:00:00Z');
      const before = await open({ title: 'From the week before' });
      await at(before, '2026-12-01T10:00:00Z', '2026-12-09T10:00:00Z');
      const still = await open({ title: 'Still open', ownerId: null });
      await at(still, '2026-12-09T10:00:00Z', null);
      await at(
        await open({ title: 'Closed before' }),
        '2026-12-01T10:00:00Z',
        '2026-12-02T10:00:00Z',
      );
      await at(await open({ title: 'Opened later' }), '2026-12-15T10:00:00Z', null);

      const { cases } = await week(ASKED);
      expect(cases.items.map(({ title }) => title)).toEqual([
        'Opened and closed',
        'Still open',
        'From the week before',
      ]);
      expect(cases).toMatchObject({ total: 3, opened: 2, closed: 2, toOpen: 30 * 60 });
      // Four hours from its alert and eight days: half of them, between the two.
      expect(cases.toClose).toBe((4 * 3600 + 8 * 24 * 3600) / 2);
    });

    it('says what waits now, but not of a week that ended long ago', async () => {
      await raise({ rule: RULES.bruteforce });
      await open({ ownerId: null });
      await open();
      await db.pool.query(
        `INSERT INTO ingest_streams (id, kind, source, host, first_seen_at, last_seen_at)
         VALUES (gen_random_uuid(), 'collector', 'linux_auth', 'quiet-01', $1, $1),
                (gen_random_uuid(), 'collector', 'linux_auth', 'web-01', $1, now()),
                (gen_random_uuid(), 'upload', 'linux_auth', 'old-file', $1, $1)`,
        [ago(3 * 24 * HOUR)],
      );
      const thisWeek = new Date();
      thisWeek.setUTCDate(thisWeek.getUTCDate() - ((thisWeek.getUTCDay() + 6) % 7));
      const now = await week(`week=${thisWeek.toISOString().slice(0, 10)}&timeZone=UTC`);
      expect(now.pending).toMatchObject({
        unseen: { high: 1, medium: 0 },
        openCases: 2,
        casesWithoutOwner: 1,
        silentHosts: { items: [{ name: 'quiet-01' }], total: 1 },
      });
      expect((await week('week=2026-01-05&timeZone=UTC')).pending).toBeNull();
    });

    it('counts the hosts that were sending, not the files that somebody uploaded', async () => {
      await db.pool.query(
        `INSERT INTO ingest_streams (id, kind, source, host, first_seen_at, last_seen_at)
         VALUES (gen_random_uuid(), 'collector', 'linux_auth', 'web-01', '2026-12-01', '2026-12-20'),
                (gen_random_uuid(), 'collector', 'nginx_access', 'web-01', '2026-12-01', '2026-12-20'),
                (gen_random_uuid(), 'connector', 'm365', 'tenant', '2026-12-13', '2026-12-13'),
                (gen_random_uuid(), 'collector', 'linux_auth', 'gone', '2026-12-01', '2026-12-05'),
                (gen_random_uuid(), 'collector', 'linux_auth', 'later', '2026-12-16', '2026-12-20'),
                (gen_random_uuid(), 'upload', 'linux_auth', 'a-file', '2026-12-08', '2026-12-08')`,
      );
      expect((await week(ASKED)).watched.hosts).toBe(2);
    });

    it('tells each exception that somebody added, for somebody else to see it', async () => {
      const add = (ruleId: string | null, createdAt: string, until: string, ended = false) =>
        db.pool.query(
          `INSERT INTO rule_exceptions
             (id, rule_id, conditions, reason, created_by, created_at, until, ended_by, ended_at)
           VALUES (gen_random_uuid(), $1, '[]', $2, 'ana', $3, $4, $5, $6)`,
          [
            ruleId,
            `from ${createdAt.slice(0, 10)}`,
            createdAt,
            until,
            ended ? 'ana' : null,
            ended ? createdAt : null,
          ],
        );
      const later = new Date(Date.now() + 30 * 24 * HOUR).toISOString();
      await add(RULES.bruteforce.id, '2026-12-08T10:00:00Z', later);
      await add(null, '2026-12-09T10:00:00Z', later, true);
      await add(RULES.removed.id, '2026-12-10T10:00:00Z', '2026-12-11T10:00:00.000Z');
      await add(RULES.bruteforce.id, '2026-12-01T10:00:00Z', later);
      const { exceptions } = await week(ASKED);
      expect(exceptions).toMatchObject({
        added: 3,
        inForce: 2,
        items: [
          {
            rule: RULES.bruteforce.title,
            reason: 'from 2026-12-08',
            createdBy: 'ana',
            until: later,
          },
          { rule: null, reason: 'from 2026-12-09' },
          { rule: RULES.removed.id, reason: 'from 2026-12-10' },
        ],
      });
    });

    it('says how many events there were, unless some of them left the server', async () => {
      const inside = failures(3, HOUR).map((event) => ({
        ...event,
        ts: '2026-12-09T10:00:00.000Z',
      }));
      await createEventStore(db.pool).insertMany([
        ...inside,
        testEvent({ ts: '2026-12-14T05:00:00.000Z' }),
      ]);
      expect((await week(ASKED)).watched.events).toBe(3);
      await db.pool.query(
        `INSERT INTO audit_log (id, action, target) VALUES (gen_random_uuid(), 'events.expire', '2026-12-08')`,
      );
      expect((await week(ASKED)).watched.events).toBeNull();
      // Another week keeps its own.
      expect((await week('week=2026-12-14&timeZone=America/Lima')).watched.events).toBe(1);
    });

    it.each([
      ['a day that is not a Monday', 'week=2026-12-08&timeZone=UTC', 'week'],
      ['another century', 'week=1999-12-27&timeZone=UTC', 'week'],
      ['something that is not a day', 'week=2026-13-01&timeZone=UTC', 'week'],
      ['a place that is not', 'week=2026-12-07&timeZone=Mars/Olympus', 'timeZone'],
      ['no time zone', 'week=2026-12-07', 'timeZone'],
    ])('is not of %s', async (_what, query, path) => {
      const res = await request(app).get(`/api/reports/week?${query}`).expect(400);
      expect(problemSchema.parse(res.body).errors?.[0]?.path).toBe(path);
    });
  });
});
