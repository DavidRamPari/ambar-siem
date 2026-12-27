import {
  MAX_OWN_RULES,
  auditPageSchema,
  exceptionCreatedSchema,
  problemSchema,
  ruleCheckSchema,
  ruleDetailResponseSchema,
  ruleDraftSchema,
  ruleMetaSchema,
  ruleTrySchema,
  ruleVersionsSchema,
  rulesPageSchema,
  type Alert,
  type NormalizedEvent,
  type RuleTryBody,
} from '@centinela/shared';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { DEV_INGEST_TOKEN } from '../../src/config.js';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { RULES } from '../helpers/seed.js';

const ID = '0b9e3c1a-5a0f-4a57-9f7e-2b1f6f0f7a01';
const OTHER = '0b9e3c1a-5a0f-4a57-9f7e-2b1f6f0f7a02';
const REPOSITORY = RULES.notInSudoers.id;
const UNKNOWN = '00000000-0000-4000-8000-00000000abcd';

interface Written {
  id?: string;
  title?: string;
  name?: string;
  word?: string;
}

/** Somebody signs in with a user that has no business there. */
const rule = ({
  id = ID,
  title = 'Someone uses backup',
  name = 'backup-login',
  word = 'backup',
}: Written = {}) =>
  `title: ${title}
id: ${id}
name: ${name}
author: David
description: The account of the backups is for a program
logsource:
    product: linux
    service: sshd
detection:
    words:
        - 'for ${word} from'
    condition: words
level: high
`;

/** Three times in five minutes, by who does it. */
const repeated = (rules = 'backup-login', id = OTHER) => `title: Someone insists with backup
id: ${id}
correlation:
    type: event_count
    rules:
        - ${rules}
    group-by:
        - source.ip
    timespan: 5m
    condition:
        gte: 3
level: critical
`;

function signIn(user: string, minutesAgo = 1, ip = '203.0.113.9'): string {
  const ts = new Date(Date.now() - minutesAgo * 60_000).toISOString().replace('Z', '+00:00');
  return `${ts} db-01 sshd[77]: Failed password for ${user} from ${ip} port 4022 ssh2`;
}

/** Why a change was not made: what the dashboard says in its language. */
const refusal = ({ body }: { body: unknown }) =>
  problemSchema.parse(body).errors?.map(({ path, message }) => [path, message]);

describe('rules written in the dashboard', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];

  beforeEach(async () => {
    db = await createTestDatabase();
    ({ app } = createTestApp({ pool: db.pool }));
  });
  afterEach(() => db.cleanup());

  async function ingest(...lines: string[]) {
    const res = await request(app)
      .post('/api/ingest?source=linux_auth&host=db-01')
      .set('Authorization', `Bearer ${DEV_INGEST_TOKEN}`)
      .type('text/plain')
      .send(lines.join('\n'))
      .expect(200);
    return (res.body as { alertsCreated: number }).alertsCreated;
  }

  async function alerts(ruleId = ID): Promise<Alert[]> {
    const res = await request(app).get(`/api/alerts?ruleId=${ruleId}`).expect(200);
    return (res.body as { items: Alert[] }).items;
  }

  async function events(): Promise<NormalizedEvent[]> {
    const res = await request(app).get('/api/events').expect(200);
    return (res.body as { items: NormalizedEvent[] }).items;
  }

  async function create(source = rule()) {
    const res = await request(app).post('/api/rules').send({ source }).expect(201);
    return ruleMetaSchema.parse(res.body);
  }

  const turn = (enabled: boolean, id = ID) =>
    request(app).patch(`/api/rules/${id}`).send({ enabled }).expect(200);

  async function detail(id = ID) {
    const res = await request(app).get(`/api/rules/${id}`).expect(200);
    return ruleDetailResponseSchema.parse(res.body);
  }

  async function check(source: string, id?: string) {
    const res = await request(app).post('/api/rules/check').send({ source, id }).expect(200);
    return ruleCheckSchema.parse(res.body);
  }

  const tryWith = (source: string, using: RuleTryBody['with']) =>
    request(app).post('/api/rules/try').send({ source, with: using });

  async function audit(action: string) {
    const res = await request(app).get(`/api/audit?action=${action}`).expect(200);
    return auditPageSchema.parse(res.body).items;
  }

  describe('keeping one', () => {
    it('keeps it off, and it raises alerts once somebody turns it on', async () => {
      expect(await create()).toMatchObject({
        id: ID,
        title: 'Someone uses backup',
        origin: 'own',
        author: 'David',
        level: 'high',
        enabled: false,
        supported: true,
        url: null,
        license: null,
      });
      expect(await ingest(signIn('backup', 9))).toBe(0);

      await turn(true);
      expect(await ingest(signIn('backup', 5), signIn('root', 4))).toBe(1);
      const [alert, ...rest] = await alerts();
      expect(rest).toEqual([]);
      expect(alert).toMatchObject({
        ruleTitle: 'Someone uses backup',
        level: 'high',
        author: 'David',
        license: null,
      });
    });

    it('waits for its logs as any other, from the moment that it is kept', async () => {
      await request(app).get('/api/rules').expect(200);
      await create(rule().replace('product: linux', 'product: windows').replace('sshd', 'sysmon'));
      expect(await detail()).toMatchObject({ waiting: true });
    });

    it('is among the others, by who wrote it', async () => {
      await create();
      const res = await request(app).get('/api/rules?origin=own').expect(200);
      expect(rulesPageSchema.parse(res.body).items.map(({ id }) => id)).toEqual([ID]);
      const { own, source } = await detail();
      expect(source).toBe(rule());
      expect(own).toMatchObject({
        version: 1,
        createdBy: TEST_USERNAME,
        changedBy: TEST_USERNAME,
      });
      expect((await detail(REPOSITORY)).own).toBeNull();
      expect(await audit('rule.create')).toMatchObject([
        { actor: TEST_USERNAME, target: ID, details: { title: 'Someone uses backup', version: 1 } },
      ]);
    });

    it('is there when the server starts again, as it was left', async () => {
      await create();
      await create(repeated());
      await turn(true);
      ({ app } = createTestApp({ pool: db.pool }));
      expect((await detail()).rule).toMatchObject({ enabled: true, supported: true });
      expect((await detail(OTHER)).rule).toMatchObject({ enabled: false, supported: true });
      expect(await ingest(signIn('backup'))).toBe(1);
    });

    it.each([
      ['an error', rule().replace('level: high', 'level: hihg'), /^line 13: level \(hihg\)$/],
      ['no text of a rule', 'hello', /^not-a-rule$/],
      ['the id of another', rule({ id: REPOSITORY }), /^line 2: id-taken/],
      ['the name of another', rule({ name: 'centinela-ssh-auth-failure' }), /^line 3: name-taken/],
    ])('refuses one that has %s', async (_what, source, message) => {
      const res = await request(app).post('/api/rules').send({ source }).expect(400);
      expect(problemSchema.parse(res.body).errors).toEqual([
        { path: 'source', message: expect.stringMatching(message) as string },
      ]);
      expect((await request(app).get('/api/rules?origin=own')).body).toMatchObject({ items: [] });
      expect(await audit('rule.create')).toEqual([]);
    });

    it('takes as many as there can be, and not one more', async () => {
      const many = Array.from({ length: MAX_OWN_RULES }, (_, n) => {
        const id = `5a5a5a5a-0000-4000-8000-${String(n).padStart(12, '0')}`;
        return { id, source: rule({ id, name: `rule-${n}`, word: `user${n}` }) };
      });
      await db.pool.query(
        `INSERT INTO own_rules (rule_id, version, source, written_by, written_at)
         SELECT id, 1, source, 'ana', now() FROM jsonb_to_recordset($1::jsonb) AS t (id text, source text)`,
        [JSON.stringify(many)],
      );
      const res = await request(app).post('/api/rules').send({ source: rule() }).expect(409);
      expect(refusal(res)?.map(([path]) => path)).toEqual(['too-many']);
    });

    /** The rule with this many characters: what is missing are comments, which cost nothing. */
    const ofLength = (length: number, written: Written = {}) => {
      const text = rule(written);
      return `${text}#${' '.repeat(length - text.length - 2)}\n`;
    };

    it('takes no more text than what fits of all of them together (S57)', async () => {
      const ids = Array.from({ length: 17 }, (_, n) => {
        return `5a5a5a5a-0000-4000-8000-${String(n).padStart(12, '0')}`;
      });
      const [first = '', second = ''] = ids;
      const long = (id: string, length = 60_000) =>
        ofLength(length, { id, name: `rule-${ids.indexOf(id)}` });
      // More than the limit, as somebody can have from before there was one.
      await db.pool.query(
        `INSERT INTO own_rules (rule_id, version, source, written_by, written_at)
         SELECT id, 1, source, 'ana', now() - interval '2 days'
           FROM jsonb_to_recordset($1::jsonb) AS t (id text, source text)`,
        [JSON.stringify(ids.map((id) => ({ id, source: long(id) })))],
      );
      const post = (source: string) => request(app).post('/api/rules').send({ source });
      const put = (id: string, source: string, version = 1) =>
        request(app).put(`/api/rules/${id}`).send({ source, version });
      const why = (res: { body: unknown }) => refusal(res)?.map(([path]) => path);

      expect(why(await post(rule()).expect(409))).toEqual(['too-long']);
      // One that takes less room than before is always taken, and so is deleting one.
      await put(first, long(first, 59_000)).expect(200);
      expect(why(await put(first, long(first), 2).expect(409))).toEqual(['too-long']);
      await request(app).delete(`/api/rules/${first}`).expect(204);
      await put(second, long(second, 30_000)).expect(200);

      // 930,000 characters are left, so 70,000 fit.
      await post(ofLength(60_000)).expect(201);
      const another = { id: OTHER, name: 'another' };
      expect(why(await post(ofLength(10_001, another)).expect(409))).toEqual(['too-long']);
      await post(ofLength(10_000, another)).expect(201);
      expect(why(await put(OTHER, ofLength(10_001, another)).expect(409))).toEqual(['too-long']);
      await put(OTHER, ofLength(10_000, { ...another, title: 'As long as before' })).expect(200);
    });

    it('keeps no more text in a day than what a disk can do without (S57)', async () => {
      await create();
      // Written and deleted: each text that it had is there.
      await db.pool.query(
        `INSERT INTO own_rules (rule_id, version, source, written_by, written_at)
         SELECT $1, n, CASE WHEN n < 168 THEN repeat('x', 60000) END, 'ana', now()
           FROM generate_series(1, 168) AS n`,
        [UNKNOWN],
      );
      const change = (source: string) =>
        request(app).put(`/api/rules/${ID}`).send({ source, version: 1 });
      const refused = await change(rule({ title: 'Another title' })).expect(409);
      expect(refusal(refused)?.map(([path]) => path)).toEqual(['too-often']);
      await request(app).post('/api/rules').send({ source: repeated() }).expect(409);
      // The same text is no change, and nothing is written.
      await change(rule()).expect(200);

      await db.pool.query(
        `UPDATE own_rules SET written_at = now() - interval '25 hours' WHERE rule_id = $1`,
        [UNKNOWN],
      );
      await change(rule({ title: 'Another title' })).expect(200);
      await create(repeated());
      await request(app).delete(`/api/rules/${OTHER}`).expect(204);
    });

    it('refuses a second one with the same id', async () => {
      await create();
      const res = await request(app)
        .post('/api/rules')
        .send({ source: rule({ name: 'another' }) })
        .expect(400);
      expect(problemSchema.parse(res.body).errors?.[0]?.message).toMatch(/^line 2: id-taken/);
    });

    it('takes a rule as long as one can be, and nothing longer', async () => {
      const filler = `# ${'ñ'.repeat(98)}\n`;
      const long = rule() + filler.repeat(Math.floor((60_000 - rule().length) / filler.length));
      expect(long.length).toBeGreaterThan(59_800);
      await create(long);
      await request(app)
        .post('/api/rules')
        .send({ source: `${long}${'#'.repeat(300)}` })
        .expect(400);
      await request(app)
        .post('/api/rules')
        .send({ source: '#'.repeat(600_000) })
        .expect(413);
    });

    it('asks for the session and for the token of its page', async () => {
      const { app: bare } = createTestApp({ pool: db.pool, signedIn: false });
      for (const path of ['', '/check', '/try']) {
        await request(bare).post(`/api/rules${path}`).send({ source: rule() }).expect(401);
      }
      await request(bare).put(`/api/rules/${ID}`).send({ source: rule(), version: 1 }).expect(401);
      await request(bare).delete(`/api/rules/${ID}`).expect(401);
      await request(bare).get('/api/rules/new').expect(401);
    });
  });

  describe('changing one', () => {
    const change = (source: string, version: number, id = ID) =>
      request(app).put(`/api/rules/${id}`).send({ source, version });

    it('looks for what it says now from the next event on, and stays on', async () => {
      await create();
      await turn(true);
      // Long enough ago not to be the same alert.
      expect(await ingest(signIn('backup', 90))).toBe(1);
      const text = rule({ title: 'Someone uses deploy', word: 'deploy' });
      const res = await change(text, 1).expect(200);
      expect(ruleMetaSchema.parse(res.body)).toMatchObject({
        title: 'Someone uses deploy',
        enabled: true,
      });
      expect(await ingest(signIn('backup', 8), signIn('deploy', 7))).toBe(1);
      expect((await alerts()).map(({ ruleTitle }) => ruleTitle)).toEqual([
        'Someone uses deploy',
        'Someone uses backup',
      ]);
      expect((await detail()).own?.version).toBe(2);
      expect(await audit('rule.edit')).toMatchObject([
        { target: ID, details: { title: 'Someone uses deploy', version: 2 } },
      ]);
    });

    it('keeps every text that it has had, with who wrote it', async () => {
      await create();
      await change(rule({ word: 'deploy' }), 1).expect(200);
      await change(rule(), 2).expect(200);
      const res = await request(app).get(`/api/rules/${ID}/versions`).expect(200);
      const { items } = ruleVersionsSchema.parse(res.body);
      expect(items.map(({ version, source }) => [version, source])).toEqual([
        [3, rule()],
        [2, rule({ word: 'deploy' })],
        [1, rule()],
      ]);
      expect(new Set(items.map(({ writtenBy }) => writtenBy))).toEqual(new Set([TEST_USERNAME]));
    });

    it('does not undo what somebody else changed meanwhile', async () => {
      await create();
      await change(rule({ word: 'deploy' }), 1).expect(200);
      const late = await change(rule({ word: 'oracle' }), 1).expect(409);
      expect(refusal(late)).toEqual([['changed', 'Somebody changed this rule meanwhile']]);
      expect((await detail()).source).toBe(rule({ word: 'deploy' }));
    });

    it('lets one of two at once in', async () => {
      await create();
      const answers = await Promise.all([
        change(rule({ word: 'deploy' }), 1),
        change(rule({ word: 'oracle' }), 1),
      ]);
      expect(answers.map(({ status }) => status).sort()).toEqual([200, 409]);
      expect((await detail()).own?.version).toBe(2);
    });

    it('writes nothing when the text is the same', async () => {
      await create();
      await change(rule(), 1).expect(200);
      expect((await detail()).own?.version).toBe(1);
      expect(await audit('rule.edit')).toEqual([]);
    });

    it('forgets what a hunt found with the text it had', async () => {
      await create();
      await ingest(signIn('backup'));
      const now = Date.now();
      await request(app)
        .post(`/api/rules/${ID}/hunt`)
        .send({ from: new Date(now - 3_600_000), to: new Date(now), utcOffset: 0 })
        .expect((res) => expect([200, 201, 202]).toContain(res.status));
      await change(rule({ word: 'deploy' }), 1).expect(200);
      const { rows } = await db.pool.query('SELECT * FROM hunts');
      expect(rows).toEqual([]);
    });

    it('refuses an error, another id and a rule that is not of the dashboard', async () => {
      await create();
      await change(rule().replace('words:', 'worlds:'), 1).expect(400);
      const res = await change(rule({ id: OTHER }), 1).expect(400);
      expect(problemSchema.parse(res.body).errors?.[0]?.message).toBe(`line 2: id-changed (${ID})`);
      const others = await change(rule({ id: REPOSITORY }), 1, REPOSITORY).expect(409);
      expect(refusal(others)).toEqual([['not-own', 'This rule is not one of the dashboard']]);
      await change(rule({ id: UNKNOWN }), 1, UNKNOWN).expect(404);
      expect((await detail()).source).toBe(rule());
    });

    it('does not leave a rule that looks at it unable to run', async () => {
      await create();
      await create(repeated());
      const res = await change(rule({ name: 'other-name' }), 1).expect(409);
      expect(refusal(res)).toEqual([['breaks', 'Someone insists with backup']]);
      expect((await detail(OTHER)).rule.supported).toBe(true);
      // By its id it can have any name.
      await change(repeated(ID), 1, OTHER).expect(200);
      await change(rule({ name: 'other-name' }), 1).expect(200);
      expect((await detail(OTHER)).rule.supported).toBe(true);
    });
  });

  describe('deleting one', () => {
    it('leaves its alerts, and nothing else of it', async () => {
      await create();
      await turn(true);
      await ingest(signIn('backup', 9));
      const exception = await request(app)
        .post('/api/exceptions')
        .send({
          ruleId: ID,
          conditions: [{ field: 'source.ip', kind: 'is', values: ['203.0.113.7'] }],
          reason: 'The backups',
          days: 30,
        })
        .expect(201);
      await request(app).delete(`/api/rules/${ID}`).expect(204);

      await request(app).get(`/api/rules/${ID}`).expect(404);
      expect(await ingest(signIn('backup', 5))).toBe(0);
      expect(await alerts()).toHaveLength(1);
      const past = await request(app).get('/api/exceptions?state=past').expect(200);
      expect(past.body).toMatchObject({
        items: [
          { id: exceptionCreatedSchema.parse(exception.body).exception.id, endedBy: TEST_USERNAME },
        ],
      });
      expect(await audit('rule.delete')).toMatchObject([
        {
          target: ID,
          details: { title: 'Someone uses backup', version: 2, exceptions: 1 },
        },
      ]);
    });

    it('can be written again, and starts off', async () => {
      await create();
      await turn(true);
      await request(app).delete(`/api/rules/${ID}`).expect(204);
      expect(await create()).toMatchObject({ enabled: false });
      expect((await detail()).own?.version).toBe(3);
      const res = await request(app).get(`/api/rules/${ID}/versions`).expect(200);
      expect(ruleVersionsSchema.parse(res.body).items.map(({ source }) => source)).toEqual([
        rule(),
        null,
        rule(),
      ]);
    });

    it('is refused while another rule looks at it, and for one of the repository', async () => {
      await create();
      await create(repeated());
      await request(app).delete(`/api/rules/${ID}`).expect(409);
      await request(app).delete(`/api/rules/${OTHER}`).expect(204);
      await request(app).delete(`/api/rules/${ID}`).expect(204);
      await request(app).delete(`/api/rules/${REPOSITORY}`).expect(409);
      await request(app).delete(`/api/rules/${UNKNOWN}`).expect(404);
    });
  });

  describe('while it is written', () => {
    it('begins with an example that only lacks a title', async () => {
      const res = await request(app).get('/api/rules/new?language=es').expect(200);
      const { source } = ruleDraftSchema.parse(res.body);
      expect(source).toContain(`author: ${TEST_USERNAME}`);
      const { problems, rule: read } = await check(source);
      expect(problems.map(({ severity, code, detail }) => [severity, code, detail])).toEqual([
        ['error', 'missing', 'title'],
      ]);
      expect(read).toBeNull();
    });

    it('begins with an event, or with another rule', async () => {
      await ingest(signIn('backup'));
      const [event] = await events();
      const fromEvent = await request(app).get(`/api/rules/new?event=${event?.id}`).expect(200);
      const text = ruleDraftSchema.parse(fromEvent.body).source.replace(/^title:.*$/m, 'title: x');
      const tried = await tryWith(text, { kind: 'event', id: event?.id ?? '' }).expect(200);
      expect(ruleTrySchema.parse(tried.body)).toMatchObject({ matched: 1, hours: null });

      const copy = await request(app).get(`/api/rules/new?from=${REPOSITORY}`).expect(200);
      const { source } = ruleDraftSchema.parse(copy.body);
      expect(source).toContain(`id: ${REPOSITORY}`);
      expect((await check(source)).rule?.id).not.toBe(REPOSITORY);

      await request(app).get(`/api/rules/new?from=${UNKNOWN}`).expect(404);
      await request(app).get(`/api/rules/new?event=${UNKNOWN}`).expect(404);
      await request(app).get(`/api/rules/new?from=${ID}&event=${event?.id}`).expect(400);
    });

    it('says what is wrong with its line, and what was probably meant', async () => {
      const {
        problems,
        rule: read,
        logs,
      } = await check(
        rule().replace('level: high', 'level: hihg').replace('condition: words', 'condition: wrds'),
      );
      expect(problems).toEqual([
        {
          severity: 'error',
          code: 'condition-name',
          detail: 'wrds',
          suggestion: 'words',
          line: 12,
        },
        { severity: 'error', code: 'level', detail: 'hihg', suggestion: 'high', line: 13 },
      ]);
      expect({ read, logs }).toEqual({ read: null, logs: null });
    });

    it('says whether its logs arrive and which fields they have', async () => {
      const before = await check(rule());
      expect(before.problems).toEqual([]);
      expect(before.logs).toMatchObject({ arrive: false });
      expect(before.logs?.feeds.length).toBeGreaterThan(0);

      ({ app } = createTestApp({ pool: db.pool }));
      const ts = new Date(Date.now() - 30_000).toISOString().replace('Z', '+00:00');
      const what = 'TTY=pts/0 ; PWD=/home/ana ; USER=root ; COMMAND=/usr/bin/id';
      await ingest(signIn('backup'), `${ts} db-01 sudo:      ana : ${what}`);
      const after = await check(rule());
      expect(after.logs).toMatchObject({ arrive: true });
      expect(after.fields).toContain('source.ip');
      // The other line is of the same file, and of a program that this rule does not look at.
      const [sudo, sshd] = await events();
      const others = Object.keys(sudo?.fields ?? {}).filter(
        (key) => !(key in (sshd?.fields ?? {})),
      );
      expect(others.length).toBeGreaterThan(0);
      expect(after.fields).not.toEqual(expect.arrayContaining(others));
    });

    it('says which rules it silences', async () => {
      await create();
      const { silences } = await check(repeated());
      expect(silences).toEqual([{ id: ID, title: 'Someone uses backup' }]);
      expect(
        (await check(repeated().replace('    type:', '    generate: true\n    type:'))).silences,
      ).toEqual([]);
      // It already raises none of its own: a correlation of the repository looks at it.
      const { problems, silences: none } = await check(repeated('centinela-ssh-auth-failure'));
      expect([problems, none]).toEqual([[], []]);
    });

    it('does not take the rule that is being changed for another', async () => {
      await create();
      expect((await check(rule())).problems.map(({ code }) => code)).toContain('id-taken');
      expect((await check(rule({ title: 'New title' }), ID)).problems).toEqual([]);
    });
  });

  describe('trying one', () => {
    it('says what it would have found', async () => {
      await ingest(signIn('backup', 50), signIn('root', 40), signIn('backup', 30));
      const res = await tryWith(rule(), { kind: 'recent' }).expect(200);
      const tried = ruleTrySchema.parse(res.body);
      expect(tried).toMatchObject({ hours: 168, matched: 2 });
      expect(tried.times).toHaveLength(2);
      expect(tried.examples.map(({ matched, event }) => [matched, event.user])).toEqual([
        [true, 'backup'],
        [true, 'backup'],
      ]);
      expect(await alerts()).toEqual([]);
      expect(
        rulesPageSchema.parse((await request(app).get('/api/rules?origin=own')).body).items,
      ).toEqual([]);
    });

    it('shows the event that comes closest when it finds nothing', async () => {
      await ingest(signIn('root', 40));
      const res = await tryWith(rule(), { kind: 'recent' }).expect(200);
      expect(ruleTrySchema.parse(res.body)).toMatchObject({
        hours: 168,
        matched: 0,
        times: [],
        examples: [
          {
            matched: false,
            otherLogs: false,
            parts: [{ name: 'words', matched: false, leavesOut: false }],
          },
        ],
      });
    });

    it('tries a correlation with the rules it looks at', async () => {
      await create();
      await ingest(...[50, 49, 48, 20].map((minutes) => signIn('backup', minutes)));
      const res = await tryWith(repeated(), { kind: 'recent' }).expect(200);
      expect(ruleTrySchema.parse(res.body)).toMatchObject({ matched: 1, examples: [] });
    });

    it('counts what a correlation finds inside the period, and not what its rules do', async () => {
      await create();
      const all = repeated().replace('timespan: 5m', 'timespan: 5m\n    generate: true');
      const week = 7 * 24 * 60;
      // The first three are whole before it, near enough to be read with it.
      const before = [week + 4, week + 3, week + 2].map((minutes) => signIn('backup', minutes));
      await ingest(...before, ...[50, 49, 48].map((minutes) => signIn('backup', minutes)));
      const res = await tryWith(all, { kind: 'recent' }).expect(200);
      expect(ruleTrySchema.parse(res.body)).toMatchObject({ hours: 168, matched: 1 });
    });

    it('shows the closest of the events of its logs, and none of others', async () => {
      const ts = new Date(Date.now() - 30_000).toISOString().replace('Z', '+00:00');
      const cron = `${ts} db-01 CRON[9]: pam_unix(cron:session): session opened for user root(uid=0)`;
      const close = rule().replace(
        /words:[^]*condition: words/,
        'who:\n        user.name: backup\n        source.ip: 203.0.113.9\n    condition: who',
      );
      const look = async () => {
        const res = await tryWith(close, { kind: 'recent' }).expect(200);
        return ruleTrySchema.parse(res.body).examples.map(({ event }) => event.srcIp);
      };
      await ingest(cron);
      expect(await look()).toEqual([]);
      await ingest(signIn('root', 40), signIn('root', 30, '198.51.100.4'));
      expect(await look()).toEqual(['203.0.113.9']);
    });

    it('goes over a line, or says why it cannot be read', async () => {
      const line = (text: string) => ({
        kind: 'line' as const,
        source: 'linux_auth' as const,
        text,
      });
      const yes = await tryWith(rule(), line(signIn('backup'))).expect(200);
      expect(ruleTrySchema.parse(yes.body)).toMatchObject({ matched: 1 });
      const no = await tryWith(rule(), line(signIn('root'))).expect(200);
      expect(ruleTrySchema.parse(no.body)).toMatchObject({ matched: 0 });
      const res = await tryWith(rule(), line('hello')).expect(400);
      expect(problemSchema.parse(res.body).errors?.[0]).toMatchObject({ path: 'with.text' });
      expect(await events()).toEqual([]);
    });

    it.each([
      ['with nothing after it', (text: string) => text.replace(/^title: .*$/m, 'title:')],
      ['empty', (text: string) => text.replace(/^title: .*$/m, "title: '' # later")],
      ['that is not there', (text: string) => text.replace(/^title: .*\n/m, '')],
    ])('does not need a title to try one: %s', async (_, without) => {
      await ingest(signIn('backup', 50), signIn('root', 40));
      const source = without(rule());
      const res = await tryWith(source, { kind: 'recent' }).expect(200);
      expect(ruleTrySchema.parse(res.body)).toMatchObject({ hours: 168, matched: 1 });
      // It is still needed to keep it.
      const refused = await request(app).post('/api/rules').send({ source }).expect(400);
      expect(problemSchema.parse(refused.body).errors?.[0]?.message).toContain('missing (title)');
    });

    it('says what else is wrong with one that has no title', async () => {
      const source = rule()
        .replace(/^title: .*$/m, 'title:')
        .replace('condition: words', '');
      const res = await tryWith(source, { kind: 'recent' }).expect(400);
      expect(problemSchema.parse(res.body).errors).toEqual([
        { path: 'source', message: expect.stringContaining('missing (condition)') as string },
      ]);
    });

    it('needs a rule that can run and an event that is there', async () => {
      await tryWith('hello', { kind: 'recent' }).expect(400);
      const id = '01930f6e-8a4b-7c2d-9e1f-0000000000e1';
      await tryWith(rule(), { kind: 'event', id }).expect(404);
    });
  });
});
