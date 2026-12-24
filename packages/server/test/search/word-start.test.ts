/**
 * Where a word begins, for a search and for the index (S18-S31 review). The index is made by
 * PostgreSQL's parser of words and a search asks with an expression, and each has its own idea
 * of the characters that are no letters: whenever the search says that a word begins where the
 * index sees none, an event is found when its period is read and missed when the index answers.
 */
import { parseSearch, type NormalizedEvent } from '@centinela/shared';
import { v7 as uuidv7 } from 'uuid';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createEventStore } from '../../src/db/events-write.js';
import { searchConditions, WORD_START } from '../../src/db/search-sql.js';
import { SqlParams } from '../../src/db/sql.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { testEvent } from '../helpers/seed.js';

let db: TestDatabase;
beforeAll(async () => {
  db = await createTestDatabase();
});
afterAll(() => db.cleanup());

describe('where a word begins', () => {
  it('is nowhere that the index does not see, for any character there is', async () => {
    // `b` after an `a` and each character: found by the expression, and not among the words.
    const { rows } = await db.pool.query<{ point: number }>(
      `SELECT point FROM generate_series(128, 1114111) AS point
        WHERE point NOT BETWEEN 55296 AND 57343
          AND ('a' || chr(point) || 'b') ~* $1
          AND NOT to_tsvector('pg_catalog.simple', 'a' || chr(point) || 'b')
                  @@ to_tsquery('simple', '''b'':*')`,
      [`${WORD_START}b`],
    );
    expect(rows.map(({ point }) => point.toString(16))).toEqual([]);
  }, 60_000);

  it.each([
    ['a soft hyphen', '\u00ad'],
    ['a zero-width space', '\u200b'],
    ['a byte order mark', '\ufeff'],
    ['a variation selector', '\ufe0f'],
    ['an accent written apart', '\u0301'],
  ])('is the same with and without the index after %s', async (_, mark) => {
    const said = `update${mark}sekurlsa done`;
    const events: NormalizedEvent[] = [
      testEvent({ id: uuidv7(), message: said, fields: {} }),
      testEvent({ id: uuidv7(), message: 'other', fields: { CommandLine: said } }),
    ];
    await createEventStore(db.pool).insertMany(events);
    const found = async (text: string, indexed: boolean): Promise<number> => {
      const parsed = parseSearch(text);
      if (!parsed.ok) throw new Error(parsed.error.code);
      const params = new SqlParams();
      const conditions = searchConditions(parsed.search, params);
      const [byIndex = '', exact = ''] = conditions;
      expect(conditions).toHaveLength(2);
      // Without the index, its condition lets every event through and its parameter stays.
      const asked = indexed ? conditions : [`(${byIndex} OR true)`, exact];
      const ids = params.add(events.map(({ id }) => id));
      const { rowCount } = await db.pool.query(
        `SELECT 1 FROM events e WHERE e.id = ANY (${ids}::uuid[]) AND ${asked.join(' AND ')}`,
        params.values,
      );
      return rowCount ?? 0;
    };
    // What the search means is the same whether or not an index helps to find it.
    expect(await found('sekurlsa', false)).toBe(await found('sekurlsa', true));
    // And what is written with the character is found as it is.
    expect(await found('update', true)).toBe(2);
    expect(await found(`"${said}"`, true)).toBe(2);
  });
});
