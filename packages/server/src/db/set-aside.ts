/** What left the server stuck (S74, ARCHITECTURE §7.9), as it is stored. */
import { DEFAULT_TENANT_ID } from '@centinela/shared';
import type { ClientBase, Pool } from 'pg';
import type { Held } from '../watch/hands.js';

/** After this long nobody sends the same line again. */
const KEEP_DAYS = 30;

const PUT = `
INSERT INTO set_aside (tenant_id, version, source, host, length, digest, sample, event_id, at)
SELECT $1, $2, coalesce(event.source, $3), coalesce(event.host, $4), $5, $6, $7, $8, $9
  FROM (SELECT) AS one
  LEFT JOIN events AS event ON event.id = $8::uuid`;

/** Written by the thread that watches, while the one of the server does nothing. */
export async function putAside(
  client: Pick<ClientBase, 'query'>,
  held: Held,
  version: string,
  at: Date,
): Promise<void> {
  const line = held.what === 'line' ? held : null;
  await client.query(PUT, [
    DEFAULT_TENANT_ID,
    version,
    line?.source ?? '',
    line?.host ?? '',
    line?.length ?? null,
    line?.digest ?? null,
    // PostgreSQL takes no NUL.
    line?.sample.replaceAll('\0', '\u2400') ?? null,
    held.what === 'event' ? held.id : null,
    at,
  ]);
}

export interface SetAside {
  source: string;
  host: string;
  length: number | null;
  digest: string | null;
  eventId: string | null;
  at: Date;
}

const SELECT = `SELECT source, host, length, digest, event_id AS "eventId", at FROM set_aside`;

/** What this version could not finish with, the oldest first. */
export async function readAside(pool: Pool, version: string): Promise<SetAside[]> {
  const { rows } = await pool.query<SetAside>(
    `${SELECT} WHERE tenant_id = $1 AND version = $2 ORDER BY at, id`,
    [DEFAULT_TENANT_ID, version],
  );
  return rows;
}

/** What was set aside since then, whatever the version, the newest first. */
export async function setAsideSince(pool: Pool, since: Date): Promise<SetAside[]> {
  const { rows } = await pool.query<SetAside>(
    `${SELECT} WHERE tenant_id = $1 AND at >= $2 ORDER BY at DESC, id DESC`,
    [DEFAULT_TENANT_ID, since],
  );
  return rows;
}

export async function forgetAside(pool: Pool, now: Date): Promise<void> {
  await pool.query(
    `DELETE FROM set_aside WHERE tenant_id = $1 AND at < $2::timestamptz - make_interval(days => $3)`,
    [DEFAULT_TENANT_ID, now, KEEP_DAYS],
  );
}
