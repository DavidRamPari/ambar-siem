/**
 * How many times some events are stored already, for a file that is uploaded twice (S80,
 * ARCHITECTURE §2.3).
 */
import type { NormalizedEvent } from '@centinela/shared';
import type { Pool } from 'pg';
import { saidBy } from '../pipeline/same-event.js';

/**
 * Of events of one source, how many times each is stored with an id before `before`, by what it
 * says. The ones that are not stored are not in the answer. The database compares the lines: a
 * file with one line of a second of which a million are stored takes no memory for the others.
 */
export async function timesStored(
  pool: Pool,
  events: readonly NormalizedEvent[],
  before: string,
): Promise<Map<string, number>> {
  const [first] = events;
  if (first === undefined) return new Map();
  const { rows } = await pool.query<{ ts: Date; host: string; message: string; times: number }>(
    `SELECT e.ts, e.host, e.message, count(*)::int AS times FROM events e
      WHERE e.ts = ANY ($1::timestamptz[]) AND e.id < $2 AND e.source = $3
        AND e.host = ANY ($4::text[]) AND e.message = ANY ($5::text[])
      GROUP BY e.ts, e.host, e.message`,
    [
      [...new Set(events.map(({ ts }) => ts))],
      before,
      first.source,
      [...new Set(events.map(({ host }) => host))],
      [...new Set(events.map(({ message }) => message))],
    ],
  );
  return new Map(
    rows.map(({ ts, host, message, times }) => [
      saidBy({ ts: ts.toISOString(), host, message }),
      times,
    ]),
  );
}
