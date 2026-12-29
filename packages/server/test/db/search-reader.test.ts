/** The limits of what searches take of the database (S20, ARCHITECTURE §8.7). */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createSearches,
  SearchAbandoned,
  SearchTimeout,
  TooManySearches,
  type Reader,
  type RunSearch,
} from '../../src/db/search-reader.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const PLENTY = { ms: 30_000, atOnce: 4, waiting: 40 };

/** Searches of one statement each. */
const statementsOf = (run: RunSearch): Reader => ({
  query: (text, values) => run((db) => db.query(text, values)),
});

describe('what searches read through', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  /** Statements that sleep in this test's database under a name of their own. */
  const sleeping = async (name: string): Promise<number> => {
    const { rows } = await db.pool.query<{ n: number }>(
      `SELECT count(*)::int AS n FROM pg_stat_activity
        WHERE state = 'active' AND pid <> pg_backend_pid() AND query LIKE $1`,
      [`%pg_sleep%${name}%`],
    );
    return rows[0]?.n ?? 0;
  };
  const until = async (holds: () => Promise<boolean>) => {
    for (let tries = 0; tries < 500; tries += 1) {
      if (await holds()) return;
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    throw new Error('it never happened');
  };

  it('answers like the pool when it is in time, and fails like it when it is wrong', async () => {
    const reader = statementsOf(createSearches(db.pool, PLENTY)());
    const { rows } = await reader.query<{ n: number }>('SELECT $1::int AS n', [7]);
    expect(rows).toEqual([{ n: 7 }]);
    const wrong = reader.query('SELECT nothing_here');
    await expect(wrong).rejects.toMatchObject({ code: '42703' });
    await expect(wrong).rejects.not.toThrow(SearchTimeout);
  });

  it('gives a statement up when its time runs out, and the connection serves the next', async () => {
    const reader = statementsOf(createSearches(db.pool, { ...PLENTY, ms: 50 })());
    const slow = reader.query('SELECT pg_sleep($1)', [10]);
    await expect(slow).rejects.toThrow(SearchTimeout);
    await expect(slow).rejects.toMatchObject({ ms: 50 });
    // The limit belonged to that statement: the pool hands the same connection out again.
    const { rows } = await db.pool.query<{ limit: string }>(
      `SELECT current_setting('statement_timeout') AS limit`,
    );
    expect(rows).toEqual([{ limit: '0' }]);
    expect(db.pool.idleCount).toBe(db.pool.totalCount);
  });

  it('has one limit for all the statements of a search', async () => {
    const run = createSearches(db.pool, { ...PLENTY, ms: 1500 })();
    let ended = 0;
    const slow = run(async (reader) => {
      // Each of them would be in time on its own.
      for (; ended < 100; ended += 1) await reader.query('SELECT pg_sleep(0.2)');
    });
    await expect(slow).rejects.toMatchObject({ name: 'SearchTimeout', ms: 1500 });
    expect(ended).toBeLessThan(8);
    // When its time is over it does not begin another.
    const late = run(async (reader) => {
      await new Promise((resolve) => setTimeout(resolve, 1600));
      await reader.query('INSERT INTO nowhere VALUES (1)');
    });
    await expect(late).rejects.toThrow(SearchTimeout);
  });

  it('gives a search its turn until its last statement', async () => {
    const run = createSearches(db.pool, { ...PLENTY, atOnce: 1 })();
    const ended: string[] = [];
    const search = (name: string) =>
      run(async (reader) => {
        for (const part of [1, 2, 3]) {
          await reader.query('SELECT 1');
          ended.push(`${name}${part}`);
        }
      });
    await Promise.all([search('a'), search('b')]);
    expect(ended).toEqual(['a1', 'a2', 'a3', 'b1', 'b2', 'b3']);
  });

  it('runs a few at the same moment, and the others in the order they came', async () => {
    const run = createSearches(db.pool, { ms: 30_000, atOnce: 2, waiting: 3 })();
    // Which one ends first is up to the machine. In which order they begin is not.
    const begun: string[] = [];
    let most = 0;
    const search = (name: string) =>
      run(async (reader) => {
        begun.push(name);
        const { rows } = await reader.query<{ n: number }>(
          `SELECT pg_sleep(0.05), '${name}' AS turn, (SELECT count(*)::int FROM pg_stat_activity
             WHERE state = 'active' AND query LIKE '%AS turn%') AS n`,
        );
        most = Math.max(most, rows[0]?.n ?? 0);
      });
    const five = ['a', 'b', 'c', 'd', 'e'].map(search);
    // Two run and three wait, so there is no room for this one.
    await expect(search('f')).rejects.toThrow(TooManySearches);
    expect(begun).toEqual(['a', 'b']);
    await Promise.all(five);
    expect(most).toBeLessThanOrEqual(2);
    expect(begun).toEqual(['a', 'b', 'c', 'd', 'e']);
    // Everyone gave their place back, also after a failure.
    const wrong = run((reader) => reader.query('SELECT nothing_here'));
    await expect(wrong).rejects.toMatchObject({ code: '42703' });
    await Promise.all(['g', 'h', 'i', 'j', 'k'].map(search));
    expect(begun).toHaveLength(10);
  });

  it('stops a statement that nobody waits for any more, and no other', async () => {
    const searches = createSearches(db.pool, PLENTY);
    const readerFor = (signal?: AbortSignal) => statementsOf(searches(signal));
    const left = new AbortController();
    const abandoned = readerFor(left.signal).query(`SELECT pg_sleep(30), 'abandoned' AS name`);
    const other = readerFor().query(`SELECT pg_sleep(0.5), 'other' AS name`);
    // Its failure can come before the line that expects it.
    abandoned.catch(() => undefined);
    await until(async () => (await sleeping("'abandoned'")) === 1);
    left.abort();
    await expect(abandoned).rejects.toThrow(SearchAbandoned);
    expect(await sleeping("'abandoned'")).toBe(0);
    await expect(other).resolves.toMatchObject({ rowCount: 1 });
    // What comes next on the same connections is not cancelled.
    const after = Array.from({ length: 8 }, () => db.pool.query('SELECT pg_sleep(0.02)'));
    await expect(Promise.all(after)).resolves.toHaveLength(8);
  });

  it('never starts one whose client left while it waited', async () => {
    const searches = createSearches(db.pool, { ms: 30_000, atOnce: 1, waiting: 5 });
    const readerFor = (signal?: AbortSignal) => statementsOf(searches(signal));
    const left = new AbortController();
    const first = readerFor().query('SELECT pg_sleep(0.2)');
    const second = readerFor(left.signal).query('INSERT INTO nowhere VALUES (1)');
    const third = readerFor().query<{ n: number }>('SELECT 3 AS n');
    left.abort();
    await expect(second).rejects.toThrow(SearchAbandoned);
    await expect(first).resolves.toMatchObject({ rowCount: 1 });
    await expect(third).resolves.toMatchObject({ rows: [{ n: 3 }] });
  });

  it('does not wait for a client that left before asking', async () => {
    const gone = statementsOf(createSearches(db.pool, PLENTY)(AbortSignal.abort()));
    await expect(gone.query('SELECT pg_sleep(30)')).rejects.toThrow(SearchAbandoned);
  });
});
