/** The rules of the dashboard as they are stored (S30): who wrote the one that there is now. */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ownRules, versionsOf, writeVersion, type NewVersion } from '../../src/db/own-rules.js';
import { withTransaction } from '../../src/db/sql.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const ID = '5a5a5a5a-0000-4000-8000-000000000001';
const OTHER = '5a5a5a5a-0000-4000-8000-000000000002';
const at = (day: number) => new Date(Date.UTC(2026, 11, day));

describe('the rules of the dashboard that are stored (S25-S30 review)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  const write = (version: Omit<NewVersion, 'writtenAt'>, day: number) =>
    withTransaction(db.pool, (client) => writeVersion(client, { ...version, writtenAt: at(day) }));

  /**
   * A rule that was deleted can be written again with its id, by somebody else, and its texts go
   * on from those that it had. Who created it was read from its first text of all, so the rule of
   * one person was said to be of another, who had deleted theirs.
   */
  it('say who wrote a rule again after it was deleted, and not who wrote the first one', async () => {
    await write({ id: ID, version: 1, source: 'first', writtenBy: 'ana' }, 1);
    await write({ id: ID, version: 2, source: 'changed', writtenBy: 'ana' }, 2);
    await write({ id: ID, version: 3, source: null, writtenBy: 'ana' }, 3);
    await write({ id: ID, version: 4, source: 'another rule', writtenBy: 'luis' }, 4);
    await write({ id: ID, version: 5, source: 'and changed', writtenBy: 'eva' }, 5);
    await write({ id: OTHER, version: 1, source: 'one', writtenBy: 'eva' }, 6);
    await write({ id: OTHER, version: 2, source: 'two', writtenBy: 'luis' }, 7);
    expect(await ownRules(db.pool)).toEqual([
      {
        id: ID,
        version: 5,
        source: 'and changed',
        createdBy: 'luis',
        createdAt: at(4),
        writtenBy: 'eva',
        writtenAt: at(5),
      },
      {
        id: OTHER,
        version: 2,
        source: 'two',
        createdBy: 'eva',
        createdAt: at(6),
        writtenBy: 'luis',
        writtenAt: at(7),
      },
    ]);
    // Every text that it has had is still there.
    expect((await versionsOf(db.pool, ID)).map(({ writtenBy }) => writtenBy)).toEqual([
      ...['eva', 'luis', 'ana', 'ana', 'ana'],
    ]);
  });

  it('have no rule that was deleted and not written again', async () => {
    await write({ id: OTHER, version: 3, source: null, writtenBy: 'ana' }, 8);
    expect((await ownRules(db.pool)).map(({ id }) => id)).toEqual([ID]);
  });
});
