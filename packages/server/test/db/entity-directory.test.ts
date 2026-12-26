/** What the inventory notes of what arrives (S28, `src/db/entity-directory.ts`). */
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createEntityDirectory, FORGET_AFTER_DAYS } from '../../src/db/entity-directory.js';
import type { SeenName } from '../../src/pipeline/types.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const NOW = new Date('2026-12-24T12:00:00Z');
const after = (hours: number) => new Date(NOW.getTime() + hours * 3_600_000);

let db: TestDatabase;
beforeAll(async () => {
  db = await createTestDatabase();
});
afterAll(() => db.cleanup());
beforeEach(() => db.pool.query('DELETE FROM entities'));

const user = (name: string, by = 'bastion-01'): SeenName => ({ kind: 'user', name, by });
const host = (name: string, by = name): SeenName => ({ kind: 'host', name, by });

async function noted(): Promise<string[]> {
  const { rows } = await db.pool.query<{
    kind: string;
    key: string;
    name: string;
    known_since: Date;
    last_seen: Date;
    seen_by: string;
  }>('SELECT * FROM entities ORDER BY kind, key');
  return rows.map(
    (row) =>
      `${row.kind} ${row.key} (${row.name}) ${row.known_since.toISOString().slice(11, 16)} ` +
      `${row.last_seen.toISOString().slice(11, 16)} by ${row.seen_by}`,
  );
}

describe('createEntityDirectory', () => {
  it('keeps since when each name is known, and when it was last seen', async () => {
    const directory = createEntityDirectory(db.pool);
    await directory.note([host('WEB-01'), user('ana', 'WEB-01')], NOW);
    await directory.note([host('web-01'), user('Ana', 'db-01')], after(3));
    expect(await noted()).toEqual([
      'host web-01 (WEB-01) 12:00 15:00 by web-01',
      'user ana (ana) 12:00 15:00 by web-01',
    ]);
  });

  it('writes a name again only after an hour, also when the server started again', async () => {
    const write = vi.spyOn(db.pool, 'query');
    const inserts = () => write.mock.calls.filter(([sql]) => /INSERT/.test(String(sql))).length;
    const directory = createEntityDirectory(db.pool);
    await directory.note([user('ana')], NOW);
    expect(inserts()).toBe(1);
    await directory.note([user('ana'), user('ANA')], after(0.9));
    expect(inserts()).toBe(1);
    await createEntityDirectory(db.pool).note([user('ana')], after(0.9));
    expect(inserts()).toBe(1);
    await directory.note([user('ana')], after(1));
    expect(inserts()).toBe(2);
    write.mockRestore();
  });

  it('does not go back when two processes note the same name', async () => {
    const [server, commandLine] = [createEntityDirectory(db.pool), createEntityDirectory(db.pool)];
    await commandLine.note([user('luis')], NOW);
    await server.note([user('ana')], after(5));
    // This one read the inventory before the other wrote, so it takes the name for a new one.
    await commandLine.note([user('ana', 'web-01')], after(2));
    expect(await noted()).toEqual([
      'user ana (ana) 14:00 17:00 by bastion-01',
      'user luis (luis) 12:00 12:00 by bastion-01',
    ]);
  });

  it('takes so many names from one host, and none of the others is lost', async () => {
    const onFull = vi.fn();
    const directory = createEntityDirectory(db.pool, { maxBrought: 50, onFull });
    await directory.note([user('ana', 'web-01'), user('deploy', 'web-01')], NOW);
    // Somebody took db-01 and writes that a million people got in.
    const made = (from: number) =>
      Array.from({ length: 200 }, (_, i) => user(`x${from + i}`, 'DB-01'));
    for (let from = 0; from < 1_000; from += 200) await directory.note(made(from), NOW);
    await directory.note([user('luis', 'web-01'), user('ana', 'db-01')], after(2));
    const count = `SELECT count(*)::int AS n FROM entities WHERE seen_by = 'db-01'`;
    expect((await db.pool.query<{ n: number }>(count)).rows).toEqual([{ n: 50 }]);
    expect((await noted()).filter((line) => line.endsWith('web-01'))).toEqual([
      'user ana (ana) 12:00 14:00 by web-01',
      'user deploy (deploy) 12:00 12:00 by web-01',
      'user luis (luis) 14:00 14:00 by web-01',
    ]);
    expect(onFull.mock.calls).toEqual([['db-01']]);

    // It is the same after a restart, which counts what there is.
    const again = createEntityDirectory(db.pool, { maxBrought: 50 });
    await again.note([user('one-more', 'db-01')], after(3));
    expect((await db.pool.query<{ n: number }>(count)).rows).toEqual([{ n: 50 }]);
  });

  it('takes so many names in all', async () => {
    const onFull = vi.fn();
    const directory = createEntityDirectory(db.pool, { maxNoted: 3, onFull });
    await directory.note(
      ['a', 'b', 'c', 'd', 'e'].map((name) => user(name, `host-${name}`)),
      NOW,
    );
    expect(await noted()).toHaveLength(3);
    expect(onFull.mock.calls).toEqual([[null]]);
  });

  it('forgets who was not seen in a year, but for those that somebody said something of', async () => {
    const long = after(-(FORGET_AFTER_DAYS + 1) * 24);
    await createEntityDirectory(db.pool).note([user('gone'), user('kept')], long);
    await db.pool.query(
      `UPDATE entities SET stated_by = 'admin', stated_at = now(), note = 'x' WHERE key = 'kept'`,
    );
    await createEntityDirectory(db.pool).note([user('ana')], NOW);
    expect((await noted()).map((line) => line.split(' ')[1])).toEqual(['ana', 'kept']);
  });

  it('writes a name that PostgreSQL makes the same of two', async () => {
    // Each one is another text for JavaScript, and the same one in lower case for the database.
    const names = [user('ÑUSTA'), user('ñusta'), user('Ñusta')];
    await createEntityDirectory(db.pool).note(names, NOW);
    expect(await noted()).toHaveLength(1);
    await expect(
      createEntityDirectory(db.pool).note([user('K-1'), user('k-1'), user('\u212a-1')], NOW),
    ).resolves.toBeUndefined();
  });

  it('tries again what could not be written', async () => {
    const directory = createEntityDirectory(db.pool);
    await directory.note([user('ana')], NOW);
    const query = vi.spyOn(db.pool, 'query').mockImplementationOnce(() => {
      throw new Error('the disk is full');
    });
    await expect(directory.note([user('luis')], NOW)).rejects.toThrow('the disk is full');
    query.mockRestore();
    await directory.note([user('luis')], NOW);
    expect((await noted()).map((line) => line.split(' ')[1])).toEqual(['ana', 'luis']);
  });
});
