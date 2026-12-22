/** Searches kept by name (`saved_searches`, ARCHITECTURE §8.7). */
import { MAX_SAVED_SEARCHES, type SavedSearch, type SavedSearchBody } from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { v7 as uuidv7 } from 'uuid';
import { toCount } from './sql.js';

interface SavedSearchRow {
  id: string;
  name: string;
  q: string;
  created_by: string;
  created_at: Date;
}

const COLUMNS = 'id, name, q, created_by, created_at';

const fromRow = (row: SavedSearchRow): SavedSearch => ({
  id: row.id,
  name: row.name,
  q: row.q,
  createdBy: row.created_by,
  createdAt: row.created_at.toISOString(),
});

export async function listSavedSearches(pool: Pool): Promise<SavedSearch[]> {
  const { rows } = await pool.query<SavedSearchRow>(
    `SELECT ${COLUMNS} FROM saved_searches ORDER BY lower(name), id`,
  );
  return rows.map(fromRow);
}

/** Keeps a search; `taken` when another has its name, `full` when there is no room for more. */
export async function saveSearch(
  client: PoolClient,
  { name, q }: SavedSearchBody,
  createdBy: string,
): Promise<SavedSearch | 'taken' | 'full'> {
  const { rows: counted } = await client.query<{ n: string }>(
    'SELECT count(*) AS n FROM saved_searches',
  );
  if (toCount(counted[0]?.n) >= MAX_SAVED_SEARCHES) return 'full';
  const { rows } = await client.query<SavedSearchRow>(
    `INSERT INTO saved_searches (id, name, q, created_by) VALUES ($1, $2, $3, $4)
     ON CONFLICT (tenant_id, lower(name)) DO NOTHING RETURNING ${COLUMNS}`,
    [uuidv7(), name, q, createdBy],
  );
  return rows[0] === undefined ? 'taken' : fromRow(rows[0]);
}

/** Forgets a search and returns it; undefined when there is none with that id. */
export async function deleteSavedSearch(
  client: PoolClient,
  id: string,
): Promise<SavedSearch | undefined> {
  const { rows } = await client.query<SavedSearchRow>(
    `DELETE FROM saved_searches WHERE id = $1 RETURNING ${COLUMNS}`,
    [id],
  );
  return rows[0] === undefined ? undefined : fromRow(rows[0]);
}
