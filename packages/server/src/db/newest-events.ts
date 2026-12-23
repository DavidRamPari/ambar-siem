/** The last events of some sources, to see what they are like (S30, ARCHITECTURE §5.12). */
import type { NormalizedEvent, SourceType } from '@centinela/shared';
import type { Pool } from 'pg';
import { EVENT_COLUMNS, eventFromRow, type EventRow } from './rows.js';
import { isCancelled, withTransaction } from './sql.js';

/** Of a source that has sent nothing for days there may be millions of others to go over. */
const LIMIT_MS = 2_000;

/** Newest first; none when finding them would take too long. */
export async function newestEvents(
  pool: Pool,
  sources: readonly SourceType[],
  since: Date,
  limit: number,
): Promise<NormalizedEvent[]> {
  try {
    return await withTransaction(pool, async (client) => {
      await client.query(`SELECT set_config('statement_timeout', $1, true)`, [String(LIMIT_MS)]);
      const { rows } = await client.query<EventRow>(
        `SELECT ${EVENT_COLUMNS} FROM events e
          WHERE e.source = ANY ($1::text[]) AND e.ts >= $2
          ORDER BY e.ts DESC, e.id DESC LIMIT $3`,
        [sources, since, limit],
      );
      return rows.map(eventFromRow);
    });
  } catch (err) {
    if (isCancelled(err)) return [];
    throw err;
  }
}
