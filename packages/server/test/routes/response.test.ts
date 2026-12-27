/** Tasks and actions of a case (S36): who can ask, who can approve, and what is sent. */
import {
  APPROVAL_HOURS,
  MAX_CASE_TASKS,
  actionBodySchema,
  actionCreatedSchema,
  auditPageSchema,
  caseDetailSchema,
  caseGuidesSchema,
  casePageSchema,
  problemSchema,
  type Action,
  type ActionCreateBody,
  type AuditAction,
  type CaseDetail,
  type RunCreateBody,
} from '@centinela/shared';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { recordAudit } from '../../src/auth/audit.js';
import type { Fetch } from '../../src/connectors/http.js';
import { createPgAlertSink } from '../../src/db/alert-sink.js';
import { withTransaction } from '../../src/db/sql.js';
import { signatureOf } from '../../src/notify/webhook.js';
import type { AlertRuleInfo } from '../../src/pipeline/types.js';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME, createSignedInSession, createTestAccount } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { HOUR, RULES, ago, testCandidate } from '../helpers/seed.js';

const UNKNOWN = '00000000-0000-4000-8000-00000000abcd';
const ATTACKER = '203.0.113.45';

let db: TestDatabase;
let app: ReturnType<typeof createTestApp>['app'];
let deps: ReturnType<typeof createTestApp>['deps'];
let sent: { url: string; body: string; headers: Record<string, string> }[];
let status: number;

beforeEach(async () => {
  db = await createTestDatabase();
  sent = [];
  status = 204;
  const fetch: Fetch = (url, { body = '', headers }) => {
    sent.push({ url, body, headers });
    return Promise.resolve(new Response(null, { status }));
  };
  ({ app, deps } = createTestApp({ pool: db.pool, responder: { fetch } }));
});
afterEach(() => db.cleanup());

let made = 0;
async function alert(rule: AlertRuleInfo = RULES.bruteforce, users = ['deploy']): Promise<string> {
  made += 1;
  const candidate = testCandidate({
    rule,
    firstSeen: ago(HOUR),
    dedupKey: `test ${made}`,
    host: 'bastion-01',
    users,
    ips: [ATTACKER],
  });
  const { created } = await createPgAlertSink(db.pool).upsert([candidate]);
  const id = created[0]?.id;
  if (id === undefined) throw new Error('no alert was created');
  return id;
}

async function open(alertIds: string[] = []): Promise<string> {
  const res = await request(app)
    .post('/api/cases')
    .send({ title: 'Somebody got into bastion-01', alertIds })
    .expect(201);
  return caseDetailSchema.parse(res.body).case.id;
}
const read = async (id: string) =>
  caseDetailSchema.parse((await request(app).get(`/api/cases/${id}`).expect(200)).body);
const act = (id: string, what: string, body: object = {}) =>
  request(app).post(`/api/cases/${id}/${what}`).send(body);
const reasonOf = (res: { body: unknown }) => problemSchema.parse(res.body).errors?.[0]?.path;
async function audit(action: AuditAction) {
  const res = await request(app).get(`/api/audit?action=${action}`).expect(200);
  return auditPageSchema.parse(res.body).items;
}
/** What was done in a case, but for its beginning. */
const doneIn = ({ entries }: CaseDetail) =>
  entries.slice(1).map(({ by, action }) => ({ by, action }));

/** Requests of somebody else. */
async function as(role: 'viewer' | 'analyst' | 'admin', username: string) {
  await createTestAccount(db.pool, { username, role });
  const { headers } = await createSignedInSession(deps.config, db.pool, username);
  return (method: 'get' | 'post' | 'patch', path: string, body: object = {}) => {
    const asked = request(app)[method](`/api/${path}`).set(headers);
    return method === 'get' ? asked : asked.send(body);
  };
}

describe('tasks', () => {
  const patch = (id: string, task: string, body: object) =>
    request(app).patch(`/api/cases/${id}/tasks/${task}`).send(body);

  it('are what somebody writes, and stay in the case however they end', async () => {
    const id = await open();
    await act(id, 'tasks', { text: '  Call whoever uses deploy ' }).expect(200);
    await act(id, 'tasks', { text: 'Look at the other servers' }).expect(200);
    const [first, second] = (await read(id)).tasks;
    expect(first).toMatchObject({
      text: 'Call whoever uses deploy',
      state: 'open',
      guide: null,
      addedBy: TEST_USERNAME,
      endedAt: null,
      endedBy: null,
      note: null,
    });

    await patch(id, first?.id ?? '', { state: 'done', note: ' It was not him. ' }).expect(200);
    await patch(id, second?.id ?? '', { state: 'skipped' }).expect(200);
    const detail = await read(id);
    expect(detail.tasks).toMatchObject([
      { state: 'done', note: 'It was not him.', endedBy: TEST_USERNAME },
      { state: 'skipped', note: null, endedBy: TEST_USERNAME },
    ]);
    expect(doneIn(detail)).toEqual([
      {
        by: TEST_USERNAME,
        action: { kind: 'tasks', count: 1, first: ['Call whoever uses deploy'] },
      },
      {
        by: TEST_USERNAME,
        action: { kind: 'tasks', count: 1, first: ['Look at the other servers'] },
      },
      {
        by: TEST_USERNAME,
        action: {
          kind: 'task',
          text: 'Call whoever uses deploy',
          state: 'done',
          note: 'It was not him.',
        },
      },
      {
        by: TEST_USERNAME,
        action: { kind: 'task', text: 'Look at the other servers', state: 'skipped', note: null },
      },
    ]);

    // It has to be done after all. Saying the same twice is not another thing done.
    await patch(id, second?.id ?? '', { state: 'open' }).expect(200);
    await patch(id, second?.id ?? '', { state: 'open' }).expect(200);
    const again = await read(id);
    expect(again.tasks[1]).toMatchObject({ state: 'open', endedAt: null, endedBy: null });
    expect(again.entries).toHaveLength(detail.entries.length + 1);
    expect(await audit('case.task')).toHaveLength(5);
  });

  it('can be steps of the guides of its rules, each one once', async () => {
    const id = await open([await alert(), await alert(RULES.removed), await alert()]);
    const guides = async (lang: string) =>
      caseGuidesSchema.parse(
        (await request(app).get(`/api/cases/${id}/guides?lang=${lang}`).expect(200)).body,
      ).items;
    const [guide, ...others] = await guides('es');
    // The one of a rule that is not there any more has nothing to offer.
    expect(others).toEqual([]);
    expect(guide).toMatchObject({ ruleId: RULES.bruteforce.id, level: 'high' });
    expect(new Set(guide?.steps.map(({ part }) => part))).toEqual(new Set(['triage', 'response']));
    expect(guide?.steps.every(({ added }) => !added)).toBe(true);

    const { id: ruleId } = RULES.bruteforce;
    const steps = [
      { ruleId, part: 'triage', index: 1 },
      { ruleId, part: 'response', index: 0 },
    ];
    await act(id, 'tasks', { steps, lang: 'es' }).expect(200);
    const textOf = (part: string, index: number) =>
      guide?.steps.find((step) => step.part === part && step.index === index)?.text;
    const { tasks } = await read(id);
    expect(tasks).toMatchObject([
      { text: textOf('triage', 1), guide: { ruleId, part: 'triage' } },
      {
        text: textOf('response', 0),
        guide: { ruleId, part: 'response', title: RULES.bruteforce.title },
      },
    ]);
    // In the other language they are the same steps.
    const inEnglish = (await guides('en'))[0]?.steps.filter(({ added }) => added);
    expect(inEnglish?.map(({ part, index }) => [part, index])).toEqual([
      ['triage', 1],
      ['response', 0],
    ]);
    const before = (await read(id)).entries.length;
    await act(id, 'tasks', { steps, lang: 'en' }).expect(200);
    const after = await read(id);
    expect(after.tasks).toHaveLength(2);
    expect(after.entries).toHaveLength(before);
  });

  it('are not steps of guides that have nothing to do with the case', async () => {
    const id = await open([await alert()]);
    const { id: ruleId } = RULES.bruteforce;
    for (const step of [
      { ruleId: RULES.suspiciousAgent.id, part: 'triage', index: 0 },
      { ruleId, part: 'triage', index: 99 },
    ]) {
      const res = await act(id, 'tasks', { steps: [step], lang: 'en' }).expect(400);
      expect(reasonOf(res)).toBe('steps.0');
    }
    await act(id, 'tasks', { steps: [], lang: 'en' }).expect(400);
    await act(id, 'tasks', { text: ' ' }).expect(400);
    await act(id, 'tasks', { text: 'a', steps: [], lang: 'en' }).expect(400);
    expect((await read(id)).tasks).toEqual([]);
  });

  it('are as many as somebody can look at, and only of a case that is open', async () => {
    const id = await open();
    await db.pool.query(
      `INSERT INTO case_tasks (tenant_id, id, case_id, text, added_at, added_by)
       SELECT tenant_id, gen_random_uuid(), id, 'one more', now(), 'admin'
         FROM cases, generate_series(1, $1) WHERE cases.id = $2`,
      [MAX_CASE_TASKS - 1, id],
    );
    await act(id, 'tasks', { text: 'The last one' }).expect(200);
    const full = await act(id, 'tasks', { text: 'One too many' }).expect(409);
    expect(reasonOf(full)).toBe('too-many-tasks');
    const { tasks } = await read(id);
    expect(tasks).toHaveLength(MAX_CASE_TASKS);

    await patch(id, UNKNOWN, { state: 'done' }).expect(404);
    const other = await open();
    // One of another case is not found through this one.
    await patch(other, tasks[0]?.id ?? '', { state: 'done' }).expect(404);
    await act(id, 'close', { resolution: 'benign', summary: 'Nothing' }).expect(200);
    const closed = await patch(id, tasks[0]?.id ?? '', { state: 'done' }).expect(409);
    expect(reasonOf(closed)).toBe('closed');
  });
});

describe('actions', () => {
  const block: ActionCreateBody = {
    name: 'Block an address',
    description: 'The firewall of the office drops what comes from it for a day.',
    target: 'address',
    approvers: 'other',
    credentials: { url: 'https://firewall.example.org/block?key=s3cret' },
  };
  async function add(more: Partial<ActionCreateBody> = {}) {
    const res = await request(app)
      .post('/api/actions')
      .send({ ...block, ...more })
      .expect(201);
    const { action, signingSecret } = actionCreatedSchema.parse(res.body);
    return { action, secret: signingSecret ?? '' };
  }
  const ask = (id: string, action: Action, more: Partial<RunCreateBody> = {}) =>
    act(id, 'runs', {
      actionId: action.id,
      target: ATTACKER,
      reason: 'It guessed the password of deploy.',
      ...more,
    });

  it('are asked for by one person, approved by another, and only then sent', async () => {
    const changed = vi.spyOn(deps.hub, 'caseChanged');
    const { action, secret } = await add();
    const id = await open([await alert()]);
    await ask(id, action).expect(200);
    await deps.responder.runOnce();
    expect(sent).toEqual([]);

    const [run] = (await read(id)).runs;
    expect(run).toMatchObject({
      action: { id: action.id, name: 'Block an address', host: 'firewall.example.org' },
      target: { kind: 'address', name: ATTACKER },
      named: true,
      about: { importance: 'normal', owner: null, address: { network: 'documentation' } },
      state: 'waiting',
      askedBy: TEST_USERNAME,
      decidedAt: null,
      endedAt: null,
      error: null,
    });
    const hours = (Date.parse(run?.expiresAt ?? '') - Date.parse(run?.askedAt ?? '')) / HOUR;
    expect(hours).toBe(APPROVAL_HOURS);
    const list = casePageSchema.parse((await request(app).get('/api/cases').expect(200)).body);
    expect(list.items).toMatchObject([{ waitingActions: 1 }]);

    // Whoever asked for it is not whoever approves it.
    const own = await act(id, `runs/${run?.id}/approve`).expect(409);
    expect(reasonOf(own)).toBe('own-request');
    await deps.responder.runOnce();
    expect(sent).toEqual([]);

    const maria = await as('analyst', 'maria');
    await maria('post', `cases/${id}/runs/${run?.id}/approve`).expect(200);
    changed.mockClear();
    await vi.waitFor(async () => expect((await read(id)).runs[0]?.state).toBe('done'), 20_000);
    // Whoever has the case open sees how it ended without asking.
    expect(changed).toHaveBeenCalledExactlyOnceWith(id);

    expect(sent).toHaveLength(1);
    const [message] = sent;
    expect(message?.url).toBe('https://firewall.example.org/block?key=s3cret');
    const body = actionBodySchema.parse(JSON.parse(message?.body ?? ''));
    expect(body).toMatchObject({
      type: 'action.run',
      data: {
        action: 'Block an address',
        target: { kind: 'address', name: ATTACKER },
        reason: 'It guessed the password of deploy.',
        case: { number: 1, title: 'Somebody got into bastion-01' },
        askedBy: TEST_USERNAME,
        approvedBy: 'maria',
      },
    });
    const { 'webhook-id': messageId = '', 'webhook-timestamp': at = '' } = message?.headers ?? {};
    expect(messageId).toBe(`msg_${run?.id}`);
    expect(message?.headers['webhook-signature']).toBe(
      signatureOf(secret, messageId, Number(at), message?.body ?? ''),
    );

    const detail = await read(id);
    expect(detail.case.waitingActions).toBe(0);
    expect(detail.runs).toMatchObject([{ state: 'done', decidedBy: 'maria', error: null }]);
    const told = {
      run: run?.id,
      action: 'Block an address',
      target: { kind: 'address', name: ATTACKER },
    };
    expect(doneIn(detail)).toEqual([
      {
        by: TEST_USERNAME,
        action: { kind: 'asked', ...told, reason: 'It guessed the password of deploy.' },
      },
      { by: 'maria', action: { kind: 'approved', ...told } },
      { by: 'Ámbar', action: { kind: 'ran', ...told, state: 'done', error: null } },
    ]);
    expect(await audit('action.ask')).toMatchObject([{ actor: TEST_USERNAME }]);
    expect(await audit('action.approve')).toMatchObject([
      { actor: 'maria', target: id, details: { number: 1, run: run?.id, askedBy: TEST_USERNAME } },
    ]);
    expect(await audit('action.run')).toMatchObject([
      { actor: null, target: run?.id, details: { case: id, state: 'done' } },
    ]);
    // Nothing that is shown or kept has the address of the firewall, which has a key.
    const everything = JSON.stringify([
      (await request(app).get('/api/actions')).body,
      (await request(app).get('/api/audit')).body,
      detail,
    ]);
    expect(everything).not.toMatch(/s3cret|whsec_/);
  });

  it('can be approved by whoever asks, where the action says so', async () => {
    const { action } = await add({ approvers: 'anyone' });
    const id = await open();
    await ask(id, action).expect(200);
    const [run] = (await read(id)).runs;
    // It is of no alert of the case, which whoever approves it is told.
    expect(run).toMatchObject({ named: false, state: 'waiting' });
    await act(id, `runs/${run?.id}/approve`).expect(200);
    await vi.waitFor(async () => expect((await read(id)).runs[0]?.state).toBe('done'), 20_000);
  });

  it('are decided once', async () => {
    const { action } = await add({ approvers: 'anyone' });
    const id = await open();
    await ask(id, action).expect(200);
    const run = (await read(id)).runs[0]?.id;
    const answers = await Promise.all([
      act(id, `runs/${run}/approve`),
      act(id, `runs/${run}/approve`),
      act(id, `runs/${run}/reject`, { note: 'It is our own office.' }),
    ]);
    expect(answers.map((res) => res.status).toSorted()).toEqual([200, 409, 409]);
    expect(answers.filter((res) => res.status === 409).map(reasonOf)).toEqual([
      'not-waiting',
      'not-waiting',
    ]);
    await deps.responder.runOnce();
    expect(sent.length).toBeLessThanOrEqual(1);
  });

  it('are not sent when somebody says no, or when the case is closed', async () => {
    const { action } = await add();
    const id = await open([await alert()]);
    await ask(id, action).expect(200);
    const again = await ask(id, action).expect(409);
    expect(reasonOf(again)).toBe('asked-already');
    const run = (await read(id)).runs[0]?.id;
    // Whoever asked can also think again.
    await act(id, `runs/${run}/reject`, { note: 'It is our own office.' }).expect(200);
    await ask(id, action, { target: '198.51.100.7' }).expect(200);
    await act(id, 'close', { resolution: 'false_positive', summary: 'It was us.' }).expect(200);

    const detail = await read(id);
    expect(detail.runs).toMatchObject([
      { target: { name: '198.51.100.7' }, state: 'rejected', note: null },
      { target: { name: ATTACKER }, state: 'rejected', note: 'It is our own office.' },
    ]);
    expect(doneIn(detail).map(({ action }) => action?.kind)).toEqual([
      'asked',
      'rejected',
      'asked',
      'rejected',
      'closed',
    ]);
    // One row for each thing that somebody did: closing it said no to what was waiting.
    expect(await audit('action.reject')).toHaveLength(1);
    expect((await audit('case.close'))[0]?.details).toMatchObject({
      rejected: [detail.runs[0]?.id],
    });
    const over = await act(id, `runs/${detail.runs[0]?.id}/approve`).expect(409);
    expect(reasonOf(over)).toBe('closed');
    await deps.responder.runOnce();
    expect(sent).toEqual([]);
  });

  it('are the ones that were asked for: a change since then has to be asked for again', async () => {
    const { action } = await add({ approvers: 'anyone' });
    const id = await open();
    await ask(id, action).expect(200);
    const run = (await read(id)).runs[0]?.id;
    const change = (body: object) =>
      request(app).patch(`/api/actions/${action.id}`).send(body).expect(200);
    await change({ credentials: { url: 'https://another.example.org/' } });
    const changed = await act(id, `runs/${run}/approve`).expect(409);
    expect(reasonOf(changed)).toBe('action-changed');

    await change({ enabled: false });
    expect(reasonOf(await act(id, `runs/${run}/approve`).expect(409))).toBe('action-off');
    const off = await ask(id, action, { target: '198.51.100.7' }).expect(409);
    expect(reasonOf(off)).toBe('action-off');

    await request(app).delete(`/api/actions/${action.id}`).expect(204);
    expect(reasonOf(await act(id, `runs/${run}/approve`).expect(409))).toBe('action-off');
    // What was asked for says what it was, also when the action is not there any more.
    expect((await read(id)).runs[0]).toMatchObject({
      action: { id: null, name: 'Block an address' },
    });
    const gone = await ask(id, action).expect(409);
    expect(reasonOf(gone)).toBe('action-off');
    await deps.responder.runOnce();
    expect(sent).toEqual([]);
  });

  it('take a target of their kind, and nothing else', async () => {
    const { action: address } = await add();
    const { action: user } = await add({ name: 'Disable a user', target: 'user' });
    const id = await open();
    for (const target of ['bastion-01', '10.0.0.0/8', '10.0.0.1; reboot', 'fe80::1%eth0', ' ']) {
      expect(reasonOf(await ask(id, address, { target }).expect(400)), target).toBe('target');
    }
    for (const target of ['two\nlines', 'hid\u202eden', 'a'.repeat(513)]) {
      expect(reasonOf(await ask(id, user, { target }).expect(400)), target).toBe('target');
    }
    await ask(id, user, { target: 'ANDES\\maría' }).expect(200);
    await ask(id, address, { target: '2001:db8::7' }).expect(200);
    await ask(id, address, { reason: '  ' }).expect(400);
    await ask(id, address, { actionId: UNKNOWN }).expect(409);
    expect((await read(id)).runs.map(({ target }) => target)).toEqual([
      { kind: 'address', name: '2001:db8::7' },
      { kind: 'user', name: 'ANDES\\maría' },
    ]);
  });

  it('are about the same address however it is written', async () => {
    // Whoever approves sees what is known of the target, so that nobody blocks their own office.
    await request(app)
      .patch(`/api/entities/address/${ATTACKER}`)
      .send({ importance: 'critical', owner: 'The office' })
      .expect(200);
    const { action } = await add({ approvers: 'anyone' });
    const id = await open([await alert()]);
    // The same address, as it can also be written inside one of IPv6.
    const mapped = await ask(id, action, { target: `::ffff:${ATTACKER}` }).expect(200);
    const [run] = caseDetailSchema.parse(mapped.body).runs;
    expect(run).toMatchObject({
      target: { kind: 'address', name: ATTACKER },
      named: true,
      about: { importance: 'critical', owner: 'The office' },
    });
    // It waits already: written another way it is not another request.
    const again = await ask(id, action, { target: '::FFFF:CB00:712D' }).expect(409);
    expect(reasonOf(again)).toBe('asked-already');

    await ask(id, action, { target: '2001:DB8:0:0:0:0:0:7' }).expect(200);
    expect((await read(id)).runs[0]?.target).toEqual({ kind: 'address', name: '2001:db8::7' });

    // What is sent is the address as everybody else writes it.
    await act(id, `runs/${run?.id}/approve`).expect(200);
    await vi.waitFor(() => expect(sent).toHaveLength(1), 20_000);
    const body = actionBodySchema.parse(JSON.parse(sent[0]?.body ?? ''));
    expect(body.data.target).toEqual({ kind: 'address', name: ATTACKER });
  });

  it('say when the address is one that people of the team sign in from', async () => {
    const signedIn = (actor: string, ip: string, daysAgo: number) =>
      withTransaction(db.pool, async (client) => {
        await recordAudit(client, { actor, action: 'auth.login', origin: { ip, key: null } });
        // Only for the test: a row of the audit log is never changed.
        await client.query(
          `UPDATE audit_log SET at = now() - make_interval(days => $1)
            WHERE seq = (SELECT max(seq) FROM audit_log)`,
          [daysAgo],
        );
      });
    await signedIn('ana', '198.51.100.7', 2);
    await signedIn('ana', '198.51.100.7', 1);
    await signedIn('luis', '198.51.100.7', 29);
    await signedIn('eva', '198.51.100.7', 31);
    await signedIn('eva', '198.51.100.8', 31);
    const { action } = await add({ approvers: 'other' });
    const { action: isolate } = await add({ name: 'Isolate', target: 'host' });
    const id = await open([await alert()]);
    for (const target of ['198.51.100.7', '198.51.100.8', ATTACKER]) {
      await ask(id, action, { target }).expect(200);
    }
    await ask(id, isolate, { target: 'bastion-01' }).expect(200);
    const said = new Map(
      (await read(id)).runs.map(({ target, signedIn: from }) => [target.name, from]),
    );
    expect(said.get('198.51.100.7')?.people).toBe(2);
    const since = Date.now() - Date.parse(said.get('198.51.100.7')?.lastAt ?? '');
    expect(Math.round(since / (24 * HOUR))).toBe(1);
    // Nobody in a month, somebody who attacks, and what is not an address.
    expect([...said.values()].filter((from) => from === null)).toHaveLength(3);
  });

  it('are of whoever works on the case, and not of whoever looks', async () => {
    const { action } = await add();
    const id = await open();
    await ask(id, action).expect(200);
    const run = (await read(id)).runs[0]?.id;
    const luis = await as('viewer', 'luis');
    expect((await luis('get', `cases/${id}`).expect(200)).body).toMatchObject({
      runs: [{ state: 'waiting' }],
    });
    await luis('get', `cases/${id}/guides`).expect(200);
    await luis('post', `cases/${id}/runs/${run}/approve`).expect(403);
    await luis('post', `cases/${id}/runs/${run}/reject`, {}).expect(403);
    await luis('post', `cases/${id}/tasks`, { text: 'x' }).expect(403);
    // Another case does not decide on what was asked for in this one.
    const maria = await as('analyst', 'maria');
    await maria('post', `cases/${await open()}/runs/${run}/approve`).expect(404);
    expect((await read(id)).runs[0]?.state).toBe('waiting');
  });
});
