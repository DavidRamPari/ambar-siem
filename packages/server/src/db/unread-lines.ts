/** The lines that came and that are no event (S59, ARCHITECTURE §8.24), as they are stored. */
import {
  DEFAULT_TENANT_ID,
  UNREAD_KEPT_AT_EACH_END,
  unreadSampleSchema,
  type UnreadLines as UnreadLinesOf,
} from '@centinela/shared';
import type { Pool } from 'pg';
import { z } from 'zod';
import type { UnreadNote } from '../pipeline/unread.js';
import { toCount } from './sql.js';

/** What nobody sent again for this long says nothing of today. */
const KEEP_DAYS = 30;
/** Reasons that the page of a host shows, the last ones first. */
const MAX_SHOWN = 50;

/**
 * One row for each reason of a stream: with those that it had, the first ones and the last ones. A
 * stream that somebody took out meanwhile has none, and does not stop the others.
 */
const NOTE = `
INSERT INTO unread_lines AS known (tenant_id, stream_id, reason, lines, first_at, last_at, samples)
SELECT $1, stream_id, reason, lines, first_at, last_at, samples
  FROM jsonb_to_recordset($2::jsonb) AS note (
         stream_id uuid, reason text, lines bigint, first_at timestamptz, last_at timestamptz,
         samples jsonb)
 WHERE EXISTS (SELECT 1 FROM ingest_streams AS stream WHERE stream.id = note.stream_id)
ON CONFLICT (tenant_id, stream_id, reason) DO UPDATE SET
  lines = known.lines + excluded.lines,
  last_at = greatest(known.last_at, excluded.last_at),
  samples = (
    SELECT jsonb_agg(sample ORDER BY i)
      FROM jsonb_array_elements(known.samples || excluded.samples)
           WITH ORDINALITY AS together (sample, i)
     WHERE i <= ${UNREAD_KEPT_AT_EACH_END}
        OR i > jsonb_array_length(known.samples || excluded.samples) - ${UNREAD_KEPT_AT_EACH_END})`;

export async function noteUnread(pool: Pool, notes: readonly UnreadNote[]): Promise<void> {
  const rows = notes.map(({ streamId, reason, lines, firstAt, lastAt, samples }) => ({
    stream_id: streamId,
    reason,
    lines,
    first_at: firstAt.toISOString(),
    last_at: lastAt.toISOString(),
    samples,
  }));
  await pool.query(NOTE, [DEFAULT_TENANT_ID, JSON.stringify(rows)]);
}

/** Those that nobody sent again leave. */
export async function forgetUnread(pool: Pool, now: Date): Promise<void> {
  await pool.query(
    `DELETE FROM unread_lines WHERE tenant_id = $1 AND last_at < $2::timestamptz - make_interval(days => $3)`,
    [DEFAULT_TENANT_ID, now, KEEP_DAYS],
  );
}

interface UnreadRow {
  source: string;
  reason: string;
  lines: string;
  first_at: Date;
  last_at: Date;
  samples: unknown;
}

/** What a host sent that nobody could read. Two tokens can send the same log of the same host. */
export async function unreadOf(pool: Pool, host: string): Promise<UnreadLinesOf['items']> {
  const { rows } = await pool.query<UnreadRow>(
    `SELECT stream.source, unread.reason, unread.lines, unread.first_at, unread.last_at,
            unread.samples
       FROM unread_lines AS unread
       JOIN ingest_streams AS stream ON stream.id = unread.stream_id
      WHERE unread.tenant_id = $1 AND stream.host = $2
      ORDER BY unread.last_at DESC, stream.source, unread.reason, unread.stream_id
      LIMIT ${MAX_SHOWN}`,
    [DEFAULT_TENANT_ID, host],
  );
  return rows.map((row) => ({
    source: row.source,
    reason: row.reason,
    lines: toCount(row.lines),
    firstAt: row.first_at.toISOString(),
    lastAt: row.last_at.toISOString(),
    samples: z.array(unreadSampleSchema).parse(row.samples),
  }));
}
