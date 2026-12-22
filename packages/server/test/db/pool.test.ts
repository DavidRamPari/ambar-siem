import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPool } from '../../src/db/pool.js';
import { createLogger } from '../../src/logger.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

describe("the server's connections", () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('do not compile plans, which took longer than running them (S20)', async () => {
    const pool = createPool(db.databaseUrl, createLogger({ logLevel: 'silent' }));
    try {
      const { rows } = await pool.query<{ jit: string; name: string }>(
        `SELECT current_setting('jit') AS jit, current_setting('application_name') AS name`,
      );
      expect(rows).toEqual([{ jit: 'off', name: 'centinela' }]);
    } finally {
      await pool.end();
    }
  });
});
