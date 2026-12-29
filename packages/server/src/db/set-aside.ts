/** What left the server stuck (S74, ARCHITECTURE §7.9), as it is stored. */
import { DEFAULT_TENANT_ID } from '@centinela/shared';
import type { ClientBase, Pool } from 'pg';
import type { Held } from '../watch/hands.js';

/** After this long nobody sends the same line again. */
const KEEP_DAYS = 30;

// An event is of the log that brought it, which is what is closed after three (S74-03). A line of
// syslog names its own machine, and one sender can bring those of several.
const PUT = `
INSERT INTO set_aside (tenant_id, version, source, host, length, digest, sample, event_id, at)
SELECT $1, $2, coalesce(stream.source, event.source, $3), coalesce(stream.host, event.host, $4),
       $5, $6, $7, $8, $9
  FROM (SELECT) AS one
  LEFT JOIN events AS event ON event.id = $8::uuid
  LEFT JOIN ingest_streams AS stream ON stream.id = event.stream_id`;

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

/** What an event says, by which its line is known when it comes again. */
export interface Said {
  source: string;
  host: string;
  /** As an event has it: ISO 8601, in UTC. */
  ts: string;
  message: string;
}

export interface SetAside {
  source: string;
  host: string;
  length: number | null;
  digest: string | null;
  eventId: string | null;
  at: Date;
  /** Of an event that is still stored, for the server that starts. */
  said?: Said | null;
}

const SELECT = `SELECT source, host, length, digest, event_id AS "eventId", at FROM set_aside`;

interface KnownRow extends SetAside {
  eventSource: string | null;
  eventHost: string | null;
  eventTs: Date | null;
  message: string | null;
}

// An event is known by its id, which another one has when its line comes again: the server ended
// before it answered whoever sent it, so the same line is sent to the one that starts.
const KNOWN = `
SELECT aside.source, aside.host, aside.length, aside.digest, aside.event_id AS "eventId", aside.at,
       event.source AS "eventSource", event.host AS "eventHost", event.ts AS "eventTs",
       event.message
  FROM set_aside AS aside
  LEFT JOIN events AS event ON event.id = aside.event_id
 WHERE aside.tenant_id = $1 AND aside.version = $2
 ORDER BY aside.at, aside.id`;

/** What this version could not finish with, the oldest first. */
export async function readAside(pool: Pool, version: string): Promise<SetAside[]> {
  const { rows } = await pool.query<KnownRow>(KNOWN, [DEFAULT_TENANT_ID, version]);
  return rows.map(({ eventSource, eventHost, eventTs, message, ...row }) => ({
    ...row,
    said:
      eventSource === null || eventHost === null || eventTs === null || message === null
        ? null
        : { source: eventSource, host: eventHost, ts: eventTs.toISOString(), message },
  }));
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
