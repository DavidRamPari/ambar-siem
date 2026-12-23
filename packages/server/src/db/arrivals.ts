/**
 * Who has sent something lately, and what (S29, ARCHITECTURE §5.11): `ingest_streams.arrivals`,
 * which the stream registry writes (`streams.ts`), as `detection/coverage.ts` reads it.
 */
import { CONNECTED_DAYS, DEFAULT_TENANT_ID, REMEMBERED_DAYS } from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { z } from 'zod';
import type { Sender } from '../detection/coverage.js';
import { dayName } from './event-days.js';

const DAY_MS = 24 * 60 * 60 * 1000;

const SENDERS = `
SELECT host, kind IN ('upload', 'cli') AS by_hand, arrivals
  FROM ingest_streams
 WHERE tenant_id = $1 AND last_seen_at >= $2::timestamptz
 ORDER BY host, id`;

interface SenderRow {
  host: string;
  by_hand: boolean;
  arrivals: unknown;
}

const arrivalsSchema = z.record(z.string(), z.iso.date());

/** What cannot be read is what is not known: another version wrote it. */
function keysSince(arrivals: unknown, since: string): string[] | null {
  const read = arrivalsSchema.safeParse(arrivals);
  if (!read.success) return null;
  return Object.entries(read.data)
    .filter(([, day]) => day >= since)
    .map(([key]) => key);
}

/** Those of the last `CONNECTED_DAYS`, with what each has sent in the last `REMEMBERED_DAYS`. */
export async function recentSenders(db: Pool | PoolClient, now: Date): Promise<Sender[]> {
  const { rows } = await db.query<SenderRow>(SENDERS, [
    DEFAULT_TENANT_ID,
    new Date(now.getTime() - CONNECTED_DAYS * DAY_MS),
  ]);
  const since = dayName(now.getTime() - REMEMBERED_DAYS * DAY_MS);
  return rows.map(({ host, by_hand, arrivals }) => ({
    host,
    byHand: by_hand,
    arrivals: keysSince(arrivals, since),
  }));
}
