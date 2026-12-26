/** Cases (S33): opening one, what is near, what is done in it, how it ends and how long it took. */
import {
  MAX_CASE_ALERTS,
  alertDetailResponseSchema,
  auditPageSchema,
  caseDetailSchema,
  caseNearSchema,
  casePageSchema,
  casePeopleSchema,
  caseTimesSchema,
  problemSchema,
  type AuditAction,
  type CaseCreateBody,
  type CaseDetail,
} from '@centinela/shared';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createPgAlertSink } from '../../src/db/alert-sink.js';
import { casesDuring } from '../../src/db/cases.js';
import type { AlertRuleInfo } from '../../src/pipeline/types.js';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME, createSignedInSession, createTestAccount } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { HOUR, MINUTE, RULES, ago, testCandidate } from '../helpers/seed.js';

const UNKNOWN = '00000000-0000-4000-8000-00000000abcd';

describe('cases API', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  let deps: ReturnType<typeof createTestApp>['deps'];

  beforeEach(async () => {
    db = await createTestDatabase();
    ({ app, deps } = createTestApp({ pool: db.pool }));
  });
  afterEach(() => db.cleanup());

  let made = 0;
  /** An alert raised now, of what happened `when` ago; its id. */
  async function alert({
    rule = RULES.notInSudoers,
    when = HOUR,
    host = 'bastion-01',
    users = ['ana'],
    ips = ['203.0.113.45'],
  }: {
    rule?: AlertRuleInfo;
    when?: number;
    host?: string | null;
    users?: string[];
    ips?: string[];
  } = {}): Promise<string> {
    made += 1;
    const candidate = testCandidate({
      rule,
      firstSeen: ago(when),
      dedupKey: `test ${made}`,
      host,
      users,
      ips,
    });
    const { created } = await createPgAlertSink(db.pool).upsert([candidate]);
    const id = created[0]?.id;
    if (id === undefined) throw new Error('no alert was created');
    return id;
  }

  async function open(body: Partial<CaseCreateBody> = {}): Promise<CaseDetail> {
    const res = await request(app)
      .post('/api/cases')
      .send({ title: 'Somebody got into bastion-01', ...body })
      .expect(201);
    return caseDetailSchema.parse(res.body);
  }
  const read = async (id: string) =>
    caseDetailSchema.parse((await request(app).get(`/api/cases/${id}`).expect(200)).body);
  const act = (id: string, what: string, body: object = {}) =>
    request(app).post(`/api/cases/${id}/${what}`).send(body);
  const reasonOf = (res: { body: unknown }) => problemSchema.parse(res.body).errors?.[0];
  const statusOf = async (id: string) =>
    alertDetailResponseSchema.parse((await request(app).get(`/api/alerts/${id}`).expect(200)).body)
      .alert;
  async function audit(action: AuditAction) {
    const res = await request(app).get(`/api/audit?action=${action}`).expect(200);
    return auditPageSchema.parse(res.body).items;
  }

  it('opens one with its alerts, which somebody has from then on', async () => {
    const updated = vi.spyOn(deps.hub, 'publish');
    const changed = vi.spyOn(deps.hub, 'caseChanged');
    const later = await alert({ when: HOUR });
    const first = await alert({ when: 2 * HOUR, rule: RULES.bruteforce });
    const detail = await open({ alertIds: [later, first, first, UNKNOWN] });

    expect(detail.case).toMatchObject({
      number: 1,
      title: 'Somebody got into bastion-01',
      state: 'open',
      level: 'high',
      owner: { username: TEST_USERNAME },
      alerts: 2,
      openAlerts: 2,
      openedBy: TEST_USERNAME,
      closedAt: null,
    });
    // What happened first goes first, whichever was raised first.
    expect(detail.alerts.map(({ id }) => id)).toEqual([first, later]);
    expect(detail.alerts.map(({ status }) => status)).toEqual(['acknowledged', 'acknowledged']);
    expect(detail.entries).toMatchObject([
      { by: TEST_USERNAME, action: { kind: 'opened', alerts: 2 } },
    ]);
    expect(updated.mock.calls.map(([{ alert }]) => alert.id).toSorted()).toEqual(
      [first, later].toSorted(),
    );
    expect(changed).toHaveBeenCalledExactlyOnceWith(detail.case.id);
    expect(await audit('case.open')).toMatchObject([
      {
        actor: TEST_USERNAME,
        target: detail.case.id,
        details: { number: 1, title: 'Somebody got into bastion-01', alerts: 2 },
      },
    ]);

    const inCase = { id: detail.case.id, number: 1, state: 'open' };
    const res = await request(app).get(`/api/alerts/${first}`).expect(200);
    expect(alertDetailResponseSchema.parse(res.body).inCase).toMatchObject(inCase);
    // The next one is number 2, also when two begin at once.
    const [a, b] = await Promise.all([open(), open()]);
    expect([a.case.number, b.case.number].toSorted()).toEqual([2, 3]);
  });

  it('opens one without alerts, for what somebody tells by phone', async () => {
    const { case: found, alerts, near } = await open({ ownerId: null, title: '  A strange mail ' });
    expect(found).toMatchObject({
      title: 'A strange mail',
      owner: null,
      level: null,
      alerts: 0,
      firstAlertAt: null,
    });
    expect([alerts, near]).toEqual([[], []]);
  });

  it('leaves an alert that is in another case where it is', async () => {
    const shared = await alert();
    const other = await alert({ rule: RULES.bruteforce });
    await open({ alertIds: [shared] });
    const refused = await request(app)
      .post('/api/cases')
      .send({ title: 'The same again', alertIds: [other, shared] })
      .expect(409);
    expect(reasonOf(refused)).toEqual({ path: 'in-other-case', message: '1' });
    // Nothing of it was done.
    expect((await statusOf(other)).status).toBe('new');
    const list = casePageSchema.parse((await request(app).get('/api/cases').expect(200)).body);
    expect(list.items.map(({ number }) => number)).toEqual([1]);

    const { case: second } = await open({ alertIds: [other] });
    const res = await act(second.id, 'alerts', { alertIds: [shared] }).expect(409);
    expect(reasonOf(res)).toEqual({ path: 'in-other-case', message: '1' });
  });

  it('says which open alerts are near, but not for an account that every machine has', async () => {
    const start = await alert({ host: 'web-01', users: ['root'], ips: ['198.51.100.7'] });
    const sameHost = await alert({ host: 'WEB-01', users: [], ips: [], when: 3 * HOUR });
    const sameAddress = await alert({
      host: 'db-01',
      users: [],
      ips: ['198.51.100.7'],
      rule: RULES.bruteforce,
    });
    await alert({ host: 'db-02', users: ['root'], ips: [] });
    await alert({ host: 'web-01', users: [], ips: [], when: 40 * HOUR });
    const close = async (id: string, resolution: string) =>
      request(app).patch(`/api/alerts/${id}`).send({ status: 'closed', resolution }).expect(200);
    await close(await alert({ host: 'web-01', users: [], ips: [] }), 'benign');

    const near = async (id: string) =>
      caseNearSchema.parse(
        (await request(app).get(`/api/cases/near?alert=${id}`).expect(200)).body,
      );
    const before = await near(start);
    // The highest first.
    expect(before.alerts.map(({ id }) => id)).toEqual([sameAddress, sameHost]);
    expect(before.cases).toEqual([]);

    // One that somebody closed as an attack goes with the case of the attack (S54).
    await close(sameHost, 'true_positive');
    expect((await near(start)).alerts.map(({ id }) => id)).toEqual([sameAddress, sameHost]);

    const detail = await open({ alertIds: [start] });
    expect(detail.near.map(({ id }) => id)).toEqual([sameAddress, sameHost]);
    const added = caseDetailSchema.parse(
      (await act(detail.case.id, 'alerts', { alertIds: [sameHost] }).expect(200)).body,
    );
    expect(added.near.map(({ id }) => id)).toEqual([sameAddress]);
    // One that is not in the case yet knows that there is a case for what it is about.
    const after = await near(sameAddress);
    expect(after.alerts).toEqual([]);
    expect(after.cases).toMatchObject([{ id: detail.case.id, number: 1, state: 'open' }]);
    await request(app).get(`/api/cases/near?alert=${UNKNOWN}`).expect(404);
  });

  it('keeps what was done in order, and writes it down in the audit log', async () => {
    const first = await alert();
    const second = await alert({ rule: RULES.bruteforce });
    const { case: found } = await open({ alertIds: [first] });
    const { id } = found;
    const lucia = await createTestAccount(db.pool, { username: 'lucia', role: 'analyst' });

    await act(id, 'alerts', { alertIds: [second, first] }).expect(200);
    await act(id, 'alerts', { alertIds: [second] }).expect(200); // It was there already.
    const text = 'The key was in a public repository.\n<b>Rotated</b> at 10:40.';
    await act(id, 'comments', { text }).expect(200);
    await request(app).patch(`/api/cases/${id}`).send({ ownerId: lucia }).expect(200);
    await request(app).patch(`/api/cases/${id}`).send({ ownerId: lucia }).expect(200);
    await request(app)
      .patch(`/api/cases/${id}`)
      .send({ title: 'A leaked key', ownerId: null })
      .expect(200);
    await act(id, 'alerts/remove', { alertIds: [second] }).expect(200);

    const { case: now, entries } = await read(id);
    expect(now).toMatchObject({ title: 'A leaked key', owner: null, alerts: 1 });
    expect(entries.map(({ action }) => action)).toEqual([
      { kind: 'opened', alerts: 1 },
      {
        kind: 'added',
        alerts: { count: 1, first: [{ id: second, title: RULES.bruteforce.title }] },
      },
      { kind: 'comment', text },
      { kind: 'owner', from: TEST_USERNAME, to: 'lucia' },
      { kind: 'title', from: found.title, to: 'A leaked key' },
      { kind: 'owner', from: 'lucia', to: null },
      {
        kind: 'removed',
        alerts: { count: 1, first: [{ id: second, title: RULES.bruteforce.title }] },
      },
    ]);
    // An alert that was taken out goes on as it was, with somebody who saw it.
    expect((await statusOf(second)).status).toBe('acknowledged');
    expect((await audit('case.comment'))[0]?.details).toEqual({ number: 1, length: text.length });
    expect((await audit('case.update')).map(({ details }) => details)).toEqual([
      { number: 1, removed: [second] },
      {
        number: 1,
        title: 'A leaked key',
        titleBefore: found.title,
        owner: null,
        ownerBefore: 'lucia',
      },
      { number: 1, owner: 'lucia', ownerBefore: TEST_USERNAME },
      { number: 1, added: [second] },
    ]);
  });

  it('closes with its alerts, says why, and can be opened again', async () => {
    const [noted, plain, before] = [await alert(), await alert(), await alert()];
    const { case: found } = await open({ alertIds: [noted, plain, before] });
    const { id } = found;
    const patch = (alertId: string, body: object) =>
      request(app).patch(`/api/alerts/${alertId}`).send(body).expect(200);
    await patch(noted, { status: 'acknowledged', note: 'It was me.' });
    await patch(before, { status: 'closed', resolution: 'false_positive' });

    await act(id, 'close', { resolution: 'benign' }).expect(400);
    await act(id, 'close', { summary: 'A test.' }).expect(400);
    await act(id, 'reopen').expect(409);
    const closed = caseDetailSchema.parse(
      (await act(id, 'close', { resolution: 'benign', summary: 'A planned test.' }).expect(200))
        .body,
    );
    expect(closed.case).toMatchObject({
      state: 'closed',
      closedBy: TEST_USERNAME,
      resolution: 'benign',
      summary: 'A planned test.',
      openAlerts: 0,
    });
    expect(closed.entries.at(-1)?.action).toEqual({
      kind: 'closed',
      resolution: 'benign',
      summary: 'A planned test.',
      alerts: 2,
    });
    expect(await statusOf(plain)).toMatchObject({ resolution: 'benign', note: 'A planned test.' });
    expect(await statusOf(noted)).toMatchObject({ resolution: 'benign', note: 'It was me.' });
    // One that somebody had closed before stays as they said.
    expect(await statusOf(before)).toMatchObject({ resolution: 'false_positive', note: null });

    for (const [what, body] of [
      ['close', { resolution: 'benign', summary: 'Again.' }],
      ['alerts', { alertIds: [plain] }],
      ['alerts/remove', { alertIds: [plain] }],
    ] as const) {
      expect(reasonOf(await act(id, what, body).expect(409))?.path, what).toBe('closed');
    }
    const renamed = await request(app).patch(`/api/cases/${id}`).send({ title: 'x' }).expect(409);
    expect(reasonOf(renamed)?.path).toBe('closed');
    // What was learned is often written later.
    await act(id, 'comments', { text: 'Next time it is announced.' }).expect(200);

    const again = caseDetailSchema.parse((await act(id, 'reopen').expect(200)).body);
    expect(again.case).toMatchObject({ state: 'open', closedAt: null, summary: null });
    expect(again.entries.map(({ action }) => action?.kind)).toEqual([
      'opened',
      'closed',
      'comment',
      'reopened',
    ]);
    // Its alerts are as they were closed: each is opened again by whoever wants to.
    expect((await statusOf(plain)).status).toBe('closed');
    expect((await audit('case.close'))[0]?.details).toMatchObject({ resolution: 'benign' });
    expect(await audit('case.reopen')).toHaveLength(1);
  });

  it('stays open when somebody else did something that whoever closes it has not read (S55)', async () => {
    await createTestAccount(db.pool, { username: 'lucia', role: 'analyst' });
    const { headers: lucia } = await createSignedInSession(deps.config, db.pool, 'lucia');
    const [first, later] = [await alert(), await alert()];
    const { case: found, entries } = await open({ alertIds: [first] });
    const seen = entries.at(-1)?.id;
    const ending = { resolution: 'benign', summary: 'A planned test.' };

    // What one does is no news for oneself.
    await act(found.id, 'comments', { text: 'It was announced.' }).expect(200);
    await act(found.id, 'alerts', { alertIds: [later] })
      .set(lucia)
      .expect(200);
    const refused = await act(found.id, 'close', { ...ending, seen }).expect(409);
    expect(reasonOf(refused)?.path).toBe('something-new');
    expect((await statusOf(later)).status).toBe('acknowledged');
    // Nor is one that is not of this case something that anybody read.
    const other = await open({ title: 'Another one' });
    for (const id of [UNKNOWN, other.entries.at(-1)?.id]) {
      const res = await act(found.id, 'close', { ...ending, seen: id }).expect(409);
      expect(reasonOf(res)?.path).toBe('something-new');
    }

    const now = await read(found.id);
    expect(now.case).toMatchObject({ state: 'open', openAlerts: 2 });
    await act(found.id, 'close', { ...ending, seen: now.entries.at(-1)?.id }).expect(200);
    expect((await statusOf(later)).status).toBe('closed');
  });

  it('ends one that was opened by mistake, which then counts for nothing', async () => {
    const body = { resolution: 'mistake', summary: 'There is another one about the same.' };
    const { case: wrong } = await open();
    const { case: real } = await open({ alertIds: [await alert()] });
    const ended = caseDetailSchema.parse((await act(wrong.id, 'close', body).expect(200)).body);
    expect(ended.case).toMatchObject({ state: 'closed', resolution: 'mistake' });
    expect(ended.entries.at(-1)?.action).toMatchObject({ resolution: 'mistake', alerts: 0 });
    // One with alerts ends as they do, and nothing of it changes.
    expect(reasonOf(await act(real.id, 'close', body).expect(409))?.path).toBe('has-alerts');
    expect((await read(real.id)).case).toMatchObject({ state: 'open', openAlerts: 1 });

    const times = await request(app).get('/api/cases/times').expect(200);
    expect(times.body).toMatchObject({ opened: 1, closed: 0, open: 1 });
    const client = await db.pool.connect();
    const lastHour = { from: new Date(ago(HOUR)), to: new Date(ago(-HOUR)) };
    const during = await casesDuring(client, lastHour, 10).finally(() => client.release());
    expect(during).toMatchObject({ total: 1, opened: 1, closed: 0 });
    expect(during.items.map(({ id }) => id)).toEqual([real.id]);
    // It is in the list, for whoever looks for it.
    const list = await request(app).get('/api/cases?state=closed').expect(200);
    expect(casePageSchema.parse(list.body).items.map(({ id }) => id)).toEqual([wrong.id]);
  });

  it('is only for accounts that can work on it', async () => {
    const viewer = await createTestAccount(db.pool, { username: 'mira', role: 'viewer' });
    const gone = await createTestAccount(db.pool, { username: 'gone', role: 'analyst' });
    await createTestAccount(db.pool, { username: 'lucia', role: 'analyst' });
    await db.pool.query('UPDATE accounts SET disabled_at = now() WHERE id = $1', [gone]);
    const people = await request(app).get('/api/cases/people').expect(200);
    expect(casePeopleSchema.parse(people.body).items.map(({ username }) => username)).toEqual([
      TEST_USERNAME,
      'lucia',
    ]);
    for (const ownerId of [viewer, gone, UNKNOWN]) {
      const res = await request(app).post('/api/cases').send({ title: 'x', ownerId }).expect(409);
      expect(reasonOf(res)?.path).toBe('owner');
    }
    const { case: found } = await open();
    await request(app).patch(`/api/cases/${found.id}`).send({ ownerId: gone }).expect(409);

    // Whoever only looks sees it and changes nothing.
    const { headers } = await createSignedInSession(deps.config, db.pool, 'mira');
    await request(app).get(`/api/cases/${found.id}`).set(headers).expect(200);
    const res = await act(found.id, 'comments', { text: 'x' }).set(headers).expect(403);
    expect(reasonOf(res)?.path).toBe('role');
  });

  it('lists them by who has them, state and words, some at a time', async () => {
    const lucia = await createTestAccount(db.pool, { username: 'lucia', role: 'analyst' });
    await open({ title: 'A phone that was lost' });
    await open({ title: '100% of the disk', ownerId: null });
    await open({ title: 'Mail from outside_the company', ownerId: lucia });
    const { case: closed } = await open({ title: 'Another phone' });
    await act(closed.id, 'close', { resolution: 'benign', summary: 'It was found.' }).expect(200);

    const numbers = async (query: string) => {
      const res = await request(app).get(`/api/cases?${query}`).expect(200);
      return casePageSchema.parse(res.body).items.map(({ number }) => number);
    };
    expect(await numbers('')).toEqual([4, 3, 2, 1]);
    expect(await numbers('state=open')).toEqual([3, 2, 1]);
    expect(await numbers('state=closed')).toEqual([4]);
    expect(await numbers('state=open,closed')).toEqual([4, 3, 2, 1]);
    expect(await numbers('owner=me')).toEqual([4, 1]);
    expect(await numbers('owner=nobody')).toEqual([2]);
    expect(await numbers(`owner=${lucia}`)).toEqual([3]);
    expect(await numbers('q=PHONE')).toEqual([4, 1]);
    expect(await numbers('q=phone%20lost')).toEqual([1]);
    expect(await numbers('q=%233')).toEqual([3]);
    // What means something in a pattern is a letter as any other.
    expect(await numbers('q=%25')).toEqual([2]);
    expect(await numbers('q=e_t')).toEqual([3]);

    const first = casePageSchema.parse(
      (await request(app).get('/api/cases?limit=3').expect(200)).body,
    );
    expect(first.items.map(({ number }) => number)).toEqual([4, 3, 2]);
    expect(await numbers(`limit=3&cursor=${first.nextCursor}`)).toEqual([1]);
    await request(app).get('/api/cases?cursor=bm9wZQ').expect(400);
    await request(app).get('/api/cases?owner=somebody').expect(400);
  });

  it('says how long they take, from the first alert', async () => {
    const times = async () =>
      caseTimesSchema.parse((await request(app).get('/api/cases/times').expect(200)).body);
    expect(await times()).toEqual({
      days: 30,
      opened: 0,
      closed: 0,
      open: 0,
      withoutOwner: 0,
      toOpen: null,
      toClose: null,
    });
    /** One whose first alert was raised so many minutes before it was opened. */
    async function past(raised: number, opened: number, closed: number | null) {
      const id = await alert();
      const { case: found } = await open({ alertIds: [id], ownerId: null });
      await db.pool.query('UPDATE alerts SET created_at = $2 WHERE id = $1', [
        id,
        ago(raised * MINUTE),
      ]);
      if (closed !== null) {
        await act(found.id, 'close', { resolution: 'benign', summary: 'Done.' }).expect(200);
      }
      await db.pool.query(
        `UPDATE cases SET opened_at = $2, closed_at = CASE WHEN closed_at IS NOT NULL THEN $3::timestamptz END
          WHERE id = $1`,
        [found.id, ago(opened * MINUTE), closed === null ? null : ago(closed * MINUTE)],
      );
    }
    await past(100, 90, 40); // 10 minutes to open it, 60 to close it.
    await past(200, 180, 80); // 20 and 120.
    await past(300, 260, null); // 40.
    // Too long ago to count, but it is still open.
    await past(40 * 24 * 60, 35 * 24 * 60, null);
    await open(); // Without alerts there is nothing that it took.
    const now = await times();
    expect(now).toMatchObject({ opened: 4, closed: 2, open: 3, withoutOwner: 2 });
    expect(now.toOpen).toBeCloseTo(20 * 60, -1);
    expect(now.toClose).toBeCloseTo(90 * 60, -1);
  });

  it('dates what is done when it is done, after whoever was in the case before', async () => {
    const { case: found } = await open();
    /** Resolves when somebody of this database waits for what another one has. */
    async function somebodyWaits(): Promise<void> {
      for (;;) {
        const { rowCount } = await db.pool.query(
          `SELECT 1 FROM pg_stat_activity WHERE application_name = $1 AND wait_event_type = 'Lock'`,
          [db.schema],
        );
        if (rowCount !== 0) return;
        await new Promise((resolve) => setTimeout(resolve, 5));
      }
    }
    // Somebody is in the middle of a change of the case, and another one asks for theirs.
    const first = await db.pool.connect();
    let released: number;
    let waiting: Promise<{ status: number; body: unknown }>;
    try {
      await first.query('BEGIN');
      await first.query('SELECT 1 FROM cases WHERE id = $1 FOR UPDATE', [found.id]);
      waiting = act(found.id, 'comments', { text: 'The second one.' }).then((res) => res);
      await somebodyWaits();
      released = Date.now();
      await first.query('COMMIT');
    } finally {
      first.release();
    }
    const res = await waiting;
    expect(res.status).toBe(200);
    const { case: after, entries } = caseDetailSchema.parse(res.body);
    // The order of the entries is the order of their times, whoever asked first.
    expect(Date.parse(entries.at(-1)?.at ?? '')).toBeGreaterThanOrEqual(released);
    expect(Date.parse(after.updatedAt)).toBeGreaterThanOrEqual(released);

    // The same for two cases that are opened at once: the numbers go as the times do.
    const numbers = await db.pool.connect();
    let opening: Promise<{ status: number; body: unknown }>;
    try {
      await numbers.query('BEGIN');
      await numbers.query(`SELECT pg_advisory_xact_lock(hashtext('centinela.cases'))`);
      opening = request(app)
        .post('/api/cases')
        .send({ title: 'The next one' })
        .then((made) => made);
      await somebodyWaits();
      released = Date.now();
      await numbers.query('COMMIT');
    } finally {
      numbers.release();
    }
    const made = await opening;
    expect(made.status).toBe(201);
    const next = caseDetailSchema.parse(made.body);
    expect(Date.parse(next.case.openedAt)).toBeGreaterThanOrEqual(released);
    expect(Date.parse(next.entries[0]?.at ?? '')).toBeGreaterThanOrEqual(released);
  });

  it('shows an entry that a newer version wrote without knowing what it says', async () => {
    const { case: found } = await open();
    await db.pool.query(`UPDATE case_entries SET action = '{"kind": "teleported"}'`);
    expect((await read(found.id)).entries).toMatchObject([{ by: TEST_USERNAME, action: null }]);
  });

  it('refuses what is not a case, and more alerts than one can have', async () => {
    await request(app).get(`/api/cases/${UNKNOWN}`).expect(404);
    await act(UNKNOWN, 'comments', { text: 'x' }).expect(404);
    await request(app).get('/api/cases/first').expect(400);
    for (const body of [
      {},
      { title: ' ' },
      { title: 'a\nb' },
      { title: 'x'.repeat(201) },
      { title: 'x', alertIds: ['1'] },
      { title: 'x', level: 'high' },
    ]) {
      await request(app).post('/api/cases').send(body).expect(400);
    }
    const { case: found } = await open();
    await act(found.id, 'comments', { text: ' \n ' }).expect(400);
    await act(found.id, 'comments', { text: 'x\0' }).expect(400);
    await act(found.id, 'alerts', { alertIds: [] }).expect(400);
    await request(app).patch(`/api/cases/${found.id}`).send({}).expect(400);

    const extra = await alert();
    await db.pool.query(
      `WITH copies AS (
         INSERT INTO alerts (id, rule_id, rule_title, rule_type, level, dedup_key, first_seen, last_seen)
         SELECT gen_random_uuid(), 'r', 'Many', 'sigma', 'low', 'copy ' || n, now(), now()
           FROM generate_series(1, $2::int) n RETURNING id)
       INSERT INTO case_alerts (tenant_id, alert_id, case_id, added_at, added_by)
       SELECT c.tenant_id, copies.id, c.id, now(), 'x' FROM copies, cases c WHERE c.id = $1`,
      [found.id, MAX_CASE_ALERTS],
    );
    const res = await act(found.id, 'alerts', { alertIds: [extra] }).expect(409);
    expect(reasonOf(res)?.path).toBe('too-many-alerts');
    expect((await statusOf(extra)).status).toBe('new');
  });
});
