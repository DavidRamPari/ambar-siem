/**
 * What was done is sealed when it is written, and what somebody changes by hand in the database
 * shows (S41, `src/records`).
 */
import { randomUUID } from 'node:crypto';
import { auditPageSchema, recordCheckSchema, type RecordCheck } from '@centinela/shared';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { recordAudit } from '../../src/auth/audit.js';
import { writeEntry } from '../../src/db/cases.js';
import { withTransaction } from '../../src/db/sql.js';
import { createRecords, type Records } from '../../src/records/index.js';
import { linkRow, sealRecordsOf } from '../../src/records/links.js';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const quiet = { error: vi.fn(), info: vi.fn(), warn: vi.fn() };
const DAY_MS = 24 * 60 * 60_000;

let db: TestDatabase;
let clock: number;
let records: Records;

beforeEach(async () => {
  db = await createTestDatabase();
  clock = Date.parse('2026-12-25T10:00:00Z');
  records = watch();
});
afterEach(async () => {
  vi.clearAllMocks();
  await db.cleanup();
});

const watch = () => createRecords({ pool: db.pool, log: quiet, now: () => new Date(clock) });
/** As many entries as names, each one in a transaction of its own. */
async function write(...actors: string[]): Promise<void> {
  for (const actor of actors) {
    await withTransaction(db.pool, (client) =>
      recordAudit(client, {
        actor,
        action: 'rule.update',
        target: 'a-rule',
        origin: { ip: '2001:DB8:0:0:1:0:0:1', key: null },
        details: { zeta: 1, a: [1.5, 1e21, null, { ñ: 'ü 漢 \\ "' }], enabled: false },
      }),
    );
  }
}
const sql = (text: string, values?: unknown[]) => db.pool.query(text, values);
const links = async () =>
  (await sql('SELECT link::int, kind, row_id FROM record_links ORDER BY link')).rows as {
    link: number;
    kind: string;
    row_id: string;
  }[];

describe('what is written', () => {
  it('has a link for each entry, one after another, and nothing is wrong', async () => {
    await write('ana', 'luis', 'eva');
    expect(await links()).toMatchObject([{ link: 1 }, { link: 2 }, { link: 3 }]);
    expect(await records.look()).toMatchObject({ entries: 3, found: [], total: 0 });
  });

  it('keeps its order when many write at once', async () => {
    await write('first');
    await Promise.all(Array.from({ length: 40 }, (_, i) => write(`user-${i}`)));
    expect((await links()).map(({ link }) => link)).toEqual(
      Array.from({ length: 41 }, (_, i) => i + 1),
    );
    expect(await records.look()).toMatchObject({ entries: 41, total: 0 });
  });

  it('says in the log of the server where the chain ends, each time that it looks', async () => {
    await write('ana', 'luis');
    await records.look();
    const { rows } = await sql('SELECT encode(seal, $1) AS seal FROM record_links WHERE link = 2', [
      'hex',
    ]);
    const [{ seal }] = rows as [{ seal: string }];
    expect(quiet.info).toHaveBeenCalledWith({ link: 2, seal }, 'the last link of what was done');
  });

  it('is written with the change that it is about, or neither is', async () => {
    await write('ana');
    const failed = withTransaction(db.pool, async (client) => {
      await recordAudit(client, { actor: 'luis', origin: null, action: 'rule.update' });
      throw new Error('the change could not be made');
    });
    await expect(failed).rejects.toThrow('the change could not be made');
    await write('eva');
    expect((await sql('SELECT actor FROM audit_log ORDER BY seq')).rows).toEqual([
      { actor: 'ana' },
      { actor: 'eva' },
    ]);
    expect(await records.look()).toMatchObject({ entries: 2, total: 0 });
  });

  it('cannot be written without a transaction or without a key', async () => {
    const client = await db.pool.connect();
    try {
      const row = { kind: 'audit' as const, id: randomUUID(), says: '[]' };
      expect(() => linkRow(client, row)).toThrow('inside withTransaction');
    } finally {
      client.release();
    }
    const other = await createTestDatabase();
    const pool = Object.create(other.pool) as typeof other.pool;
    const without = withTransaction(pool, (one) =>
      recordAudit(one, { actor: 'ana', origin: null, action: 'rule.update' }),
    );
    await expect(without).rejects.toThrow('sealRecordsOf()');
    expect((await other.pool.query('SELECT FROM audit_log')).rowCount).toBe(0);
    await other.cleanup();
  });
});

describe('what somebody changes in the database', () => {
  it('shows when an entry says something else', async () => {
    await write('ana', 'luis', 'eva');
    await sql(`UPDATE audit_log SET actor = 'nobody' WHERE actor = 'luis'`);
    expect(await records.look()).toMatchObject({
      entries: 3,
      total: 1,
      otherSecret: false,
      found: [
        {
          what: 'changed',
          entry: { by: 'nobody', action: 'rule.update', at: expect.any(String) as string },
        },
      ],
    });
    expect(quiet.error).toHaveBeenCalledOnce();
  });

  it.each([
    ['its time', `at = at + interval '1 microsecond'`],
    ['its target', `target = NULL`],
    ['its address', `ip = '192.0.2.1'`],
    ['its details', `details = details || '{"enabled":true}'`],
    ['its action', `action = 'rule.create'`],
    ['its id', `id = gen_random_uuid()`],
  ])('shows when it is only %s', async (_, change) => {
    await write('ana', 'luis', 'eva');
    await sql(`UPDATE audit_log SET ${change} WHERE actor = 'luis'`);
    expect((await records.look()).total).toBeGreaterThan(0);
  });

  it('does not show when only what is not said of it changes', async () => {
    await write('ana');
    await sql(`UPDATE audit_log SET details = details`);
    await sql('VACUUM FULL audit_log');
    expect(await records.look()).toMatchObject({ entries: 1, total: 0 });
  });

  it('shows when entries are gone, also with their links', async () => {
    await write('a', 'b', 'c', 'd', 'e', 'f', 'g');
    await sql(`DELETE FROM audit_log WHERE actor IN ('b', 'c')`);
    const { rows } = await sql(`DELETE FROM audit_log WHERE actor = 'e' RETURNING id`);
    await sql('DELETE FROM record_links WHERE row_id = $1', [(rows[0] as { id: string }).id]);
    // The seal of `f` was made with the link of `e`, which is not there to compare it with.
    expect((await records.look()).found).toEqual([
      { what: 'missing', entries: 2, at: expect.any(String) as string },
      { what: 'missing', entries: 1, at: expect.any(String) as string },
      {
        what: 'unchecked',
        entry: { by: 'f', action: 'rule.update', at: expect.any(String) as string, case: null },
      },
    ]);
  });

  /** Takes away the entry of `actor` with its link, as whoever wants a hole in the chain would. */
  async function cutOut(actor: string): Promise<void> {
    const { rows } = await sql(`DELETE FROM audit_log WHERE actor = $1 RETURNING id`, [actor]);
    await sql('DELETE FROM record_links WHERE row_id = $1', [(rows[0] as { id: string }).id]);
  }

  it('does not take the entry after a hole for one that is as it was written', async () => {
    await write('ana', 'luis', 'eva', 'raul');
    await cutOut('luis');
    // Nobody could tell: it said the same with any text, and so the hole was a way to change it.
    await sql(`UPDATE audit_log SET actor = 'somebody else' WHERE actor = 'eva'`);
    const { found, total } = await records.look();
    expect(total).toBe(2);
    expect(found).toMatchObject([
      { what: 'missing', entries: 1 },
      { what: 'unchecked', entry: { by: 'somebody else' } },
    ]);
  });

  it('shows when somebody writes one', async () => {
    await write('ana');
    await sql(
      `INSERT INTO audit_log (id, at, actor, action, details)
       VALUES (gen_random_uuid(), '2026-12-24T03:00:00Z', 'luis', 'rule.delete', '{}')`,
    );
    expect((await records.look()).found).toEqual([
      {
        what: 'added',
        entry: { at: '2026-12-24T03:00:00.000Z', by: 'luis', action: 'rule.delete', case: null },
      },
    ]);
  });

  it('is not in the page of the audit log when it is an entry that nobody looks at', async () => {
    const { app } = createTestApp({ pool: db.pool });
    await write('ana');
    // What is looked at is of the tenant of this installation. The page had those of any.
    const other = '00000000-0000-7000-8000-0000000000ff';
    await sql(`INSERT INTO tenants (id, slug, name) VALUES ($1, 'other', 'Other')`, [other]);
    await sql(
      `INSERT INTO audit_log (id, at, actor, action, details, tenant_id)
       VALUES (gen_random_uuid(), now(), 'forged', 'rule.delete', '{}', $1)`,
      [other],
    );
    const page = auditPageSchema.parse((await request(app).get('/api/audit').expect(200)).body);
    expect(page.items.map(({ actor }) => actor)).toEqual(['ana']);
    expect(await records.look()).toMatchObject({ entries: 1, total: 0 });
  });

  it('shows when they make its link too, because they do not have the key', async () => {
    await write('ana', 'luis');
    // Everything as Ámbar does it, with the key of another installation.
    sealRecordsOf(db.pool, 'the-session-secret-of-somebody-else');
    await write('eva');
    const { total, found } = await createRecords({ pool: db.pool, log: quiet }).look();
    expect(total).toBe(2);
    expect(found).toMatchObject([{ what: 'changed' }, { what: 'changed' }]);
  });

  it('shows when the last ones are gone, while the server runs', async () => {
    await write('ana', 'luis');
    await records.watchOnce();
    clock += 60_000;
    await sql('DELETE FROM record_links WHERE link = 2');
    await sql(`DELETE FROM audit_log WHERE actor = 'luis'`);
    await write('eva');
    await records.watchOnce();
    expect(records.last()).toMatchObject({
      total: 1,
      found: [{ what: 'cut', at: '2026-12-25T10:00:00.000Z' }],
    });
  });

  it('shows in the history of a case too', async () => {
    const { app } = createTestApp({ pool: db.pool });
    const opened = await request(app).post('/api/cases').send({ title: 'A case' }).expect(201);
    const { id } = (opened.body as { case: { id: string } }).case;
    await withTransaction(db.pool, (client) =>
      writeEntry(
        client,
        id,
        { username: 'ana', key: null },
        { kind: 'comment', text: 'It was me' },
        new Date(clock),
      ),
    );
    expect((await records.look()).total).toBe(0);
    await sql(`UPDATE case_entries SET action = jsonb_set(action, '{text}', '"It was luis"')
                WHERE made_by = 'ana'`);
    expect((await records.look()).found).toEqual([
      {
        what: 'changed',
        entry: { at: new Date(clock).toISOString(), by: 'ana', action: null, case: id },
      },
    ]);
  });

  it('is said of the first ones, and how many more there are', async () => {
    await write(...Array.from({ length: 30 }, (_, i) => `user-${i}`));
    await sql(`UPDATE audit_log SET target = 'x' WHERE actor <> 'user-0'`);
    const { found, total, otherSecret } = await records.look();
    expect([found.length, total, otherSecret]).toEqual([20, 29, false]);
  });

  it('is told apart from another SESSION_SECRET', async () => {
    await write(...Array.from({ length: 12 }, (_, i) => `user-${i}`));
    sealRecordsOf(db.pool, 'another-session-secret-since-now');
    await write('after');
    expect(await records.look()).toMatchObject({ entries: 13, total: 12, otherSecret: true });
  });
});

describe('what a version without links wrote', () => {
  it('gets them at the start, as it is then', async () => {
    await write('ana', 'luis');
    await sql('DELETE FROM record_links');
    await sql(`UPDATE audit_log SET actor = 'old' WHERE actor = 'ana'`);
    await records.watchOnce();
    expect(records.last()).toMatchObject({ entries: 2, total: 0 });
    await sql(`UPDATE audit_log SET actor = 'ana' WHERE actor = 'old'`);
    expect((await records.look()).total).toBe(1);
  });

  it('gets them with the first thing that is written, when that comes before', async () => {
    await write(...Array.from({ length: 5 }, (_, i) => `user-${i}`));
    await sql('DELETE FROM record_links');
    await Promise.all([write('new'), write('newer'), records.watchOnce()]);
    expect(await records.look()).toMatchObject({ entries: 7, total: 0 });
  });
});

describe('the watch', () => {
  it('looks at all of it once a day', async () => {
    await write('ana');
    await records.watchOnce();
    const first = records.last();
    expect(first).toMatchObject({ at: '2026-12-25T10:00:00.000Z', entries: 1 });
    await sql(`UPDATE audit_log SET actor = 'x'`);
    clock += DAY_MS - 60_000;
    await records.watchOnce();
    expect(records.last()).toBe(first);
    clock += 60_000;
    await records.watchOnce();
    expect(records.last().total).toBe(1);
  });

  it('starts and stops, and goes on after a round that failed', async () => {
    const pool = { ...db.pool, connect: () => Promise.reject(new Error('there is no database')) };
    const failing = createRecords({ pool: pool as unknown as typeof db.pool, log: quiet });
    failing.start();
    await failing.stop();
    expect(quiet.error).toHaveBeenCalledOnce();
    expect(failing.last().at).toBeNull();
    records.start();
    await records.stop();
    expect(records.last().at).not.toBeNull();
  });
});

describe('/api/audit/check', () => {
  const check = (body: unknown): RecordCheck => recordCheckSchema.parse(body);

  it('says it, and an administrator can take note of it', async () => {
    const { app, deps } = createTestApp({ pool: db.pool });
    await write('ana', 'luis', 'eva', 'raul');
    const never = check((await request(app).get('/api/audit/check').expect(200)).body);
    expect(never).toMatchObject({ at: null, entries: 0, total: 0 });
    const nothing = { reason: 'nothing' };
    await request(app).post('/api/audit/accept').send(nothing).expect(409);

    await sql(`UPDATE audit_log SET actor = 'x' WHERE actor IN ('ana', 'luis')`);
    await sql(`DELETE FROM audit_log WHERE actor = 'eva'`);
    await sql(`INSERT INTO audit_log (id, at, actor, action, details)
               VALUES (gen_random_uuid(), now(), 'by hand', 'rule.delete', '{}')`);
    const found = check((await request(app).post('/api/audit/check').expect(200)).body);
    expect(found.found.map(({ what }) => what)).toEqual(['changed', 'changed', 'missing', 'added']);
    expect(check((await request(app).get('/api/audit/check')).body)).toEqual(found);
    expect((await deps.health.read()).problems).toEqual([{ code: 'records_changed', entries: 4 }]);

    await request(app).post('/api/audit/accept').send({ reason: ' ' }).expect(400);
    const reason = 'A test of the restore by ana';
    const after = check((await request(app).post('/api/audit/accept').send({ reason })).body);
    expect(after).toMatchObject({ found: [], total: 0 });
    expect((await deps.health.read()).problems).toEqual([]);
    const { rows } = await sql(
      `SELECT actor, details FROM audit_log WHERE action = 'audit.accept'`,
    );
    expect(rows).toMatchObject([
      {
        actor: TEST_USERNAME,
        details: { reason, changed: [[1, 2]], missing: [[3, 3]], cut: null },
      },
    ]);

    // Another server knows it too, and what changes later is said again.
    expect(await watch().look()).toMatchObject({ total: 0 });
    await sql(`UPDATE audit_log SET actor = 'y' WHERE actor = 'raul'`);
    expect((await watch().look()).total).toBe(1);
  });

  it('does not take for a note one that somebody changed', async () => {
    const { app } = createTestApp({ pool: db.pool });
    await write('ana', 'luis');
    await sql(`UPDATE audit_log SET actor = 'x' WHERE actor = 'ana'`);
    await request(app).post('/api/audit/accept').send({ reason: 'It was me' }).expect(200);
    await sql(`UPDATE audit_log SET actor = 'x' WHERE actor = 'luis'`);
    await sql(`UPDATE audit_log SET details = jsonb_set(details, '{changed}', '[[1, 100]]')
                WHERE action = 'audit.accept'`);
    // Both, and the note.
    expect((await watch().look()).total).toBe(3);
  });

  it('does not take for a note an entry that comes after a hole, which nobody can check', async () => {
    await write('ana', 'luis', 'eva', 'raul', 'sara');
    const chain = await links();
    // What somebody wants to hide: an entry that says something else, and one of their own.
    await sql(`UPDATE audit_log SET actor = 'somebody else' WHERE actor = 'ana'`);
    const added = '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f';
    await sql(
      `INSERT INTO audit_log (id, at, actor, action, details)
       VALUES ($1, now(), 'by hand', 'rule.delete', '{}')`,
      [added],
    );
    expect((await watch().look()).total).toBe(2);
    // A hole, and after it an entry made into the note of an administrator about everything.
    await sql('DELETE FROM record_links WHERE link = 3');
    await sql('DELETE FROM audit_log WHERE id = $1', [chain[2]?.row_id]);
    const note = { reason: 'a test', changed: [[1, 1e9]], missing: [[1, 1e9]], added: [added] };
    await sql(
      `UPDATE audit_log SET action = 'audit.accept', actor = $2, details = $3 WHERE id = $1`,
      [chain[3]?.row_id, TEST_USERNAME, JSON.stringify(note)],
    );
    const { found } = await watch().look();
    expect(found.map(({ what }) => what)).toEqual(['changed', 'missing', 'unchecked', 'added']);
  });

  it('says it again when what somebody took note of changes once more', async () => {
    const { app } = createTestApp({ pool: db.pool });
    await write('ana', 'luis', 'eva', 'raul', 'sara');
    const chain = await links();
    await sql(`UPDATE audit_log SET actor = 'x' WHERE actor = 'ana'`);
    await sql('DELETE FROM record_links WHERE link = 3');
    await sql('DELETE FROM audit_log WHERE id = $1', [chain[2]?.row_id]);
    const added = '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f';
    await sql(
      `INSERT INTO audit_log (id, at, actor, action, details)
       VALUES ($1, now(), 'by hand', 'rule.delete', '{}')`,
      [added],
    );
    const found = async () => (await watch().look()).found.map(({ what }) => what);
    const takeNote = (reason: string) =>
      request(app).post('/api/audit/accept').send({ reason }).expect(200);
    expect(await found()).toEqual(['changed', 'missing', 'unchecked', 'added']);
    await takeNote('A test');
    expect(await found()).toEqual([]);

    // Each of them was known as it said then. An entry that somebody knew about was one that
    // anybody could go on changing: now the entries of that note are said again. The one that is
    // missing says nothing, and goes on being known.
    const again = ['changed', 'unchecked', 'added'];
    await sql(`UPDATE audit_log SET actor = 'y' WHERE actor = 'x'`);
    expect(await found()).toEqual(again);
    await takeNote('Again');
    expect(await found()).toEqual([]);
    await sql(`UPDATE audit_log SET target = 'another' WHERE id = $1`, [chain[3]?.row_id]);
    expect(await found()).toEqual(again);
    await takeNote('And again');
    expect(await found()).toEqual([]);
    await sql(`UPDATE audit_log SET actor = 'the administrator' WHERE id = $1`, [added]);
    expect(await found()).toEqual(again);
    await takeNote('Once more');
    // One that is gone since then does not say what it said, either.
    await sql(`DELETE FROM audit_log WHERE id = $1`, [added]);
    expect(await found()).toEqual(['changed', 'unchecked']);
  });

  it('takes a note that does not say what its entries said only for what is missing', async () => {
    await write('ana', 'luis', 'eva', 'raul');
    await sql(`UPDATE audit_log SET actor = 'x' WHERE actor = 'ana'`);
    await sql(`DELETE FROM audit_log WHERE actor = 'eva'`);
    const found = async () => (await watch().look()).found.map(({ what }) => what);
    expect(await found()).toEqual(['changed', 'missing']);
    // As the version before wrote it. Nobody can tell what the changed entry said then.
    await withTransaction(db.pool, (client) =>
      recordAudit(client, {
        actor: TEST_USERNAME,
        action: 'audit.accept',
        origin: { ip: '192.0.2.1', key: null },
        details: { reason: 'A test', changed: [[1, 1]], missing: [[3, 3]], added: [], cut: null },
      }),
    );
    expect(await found()).toEqual(['changed']);
  });

  it('is only for administrators', async () => {
    const { app } = createTestApp({ pool: db.pool, signedIn: false });
    await request(app).get('/api/audit/check').expect(401);
  });
});
