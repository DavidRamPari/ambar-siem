/**
 * Hosts (S14, ARCHITECTURE §8.3): what Centinela observes about each machine, from its
 * delivery streams (`ingest_streams`), joined with what an analyst stated (`hosts`).
 *
 * Uploads and the command line are not the host sending, so their streams are left out:
 * an old file uploaded today must not make a silent machine look alive. Events of the last
 * 24 hours are counted by arrival, through the event id: ids are UUIDv7 and follow the
 * server's clock, so an index finds them without reading the rest of the table.
 */
import {
  DEFAULT_SILENT_AFTER_SECONDS,
  DEFAULT_TENANT_ID,
  SOURCE_TYPES,
  type HostStatus,
  type HostSummary,
  type SourceType,
  type StillAllowed,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { firstIdOf } from '../pipeline/event-ids.js';
import { toCount } from './sql.js';

type Queryable = Pool | PoolClient;

/** The page lists at most this many hosts, by name. */
export const MAX_LISTED_HOSTS = 1000;
const DAY_MS = 24 * 60 * 60 * 1000;

interface HostRow {
  name: string;
  declared: boolean;
  silent_after_seconds: number | null;
  note: string | null;
  retired_at: Date | null;
  retired_by: string | null;
  expected_since: Date | null;
  sources: string[] | null;
  chosen: string[] | null;
  first_seen_at: Date | null;
  last_seen_at: Date | null;
  last_event_ts: Date | null;
  rejected: string | null;
  last_rejected_at: Date | null;
  events_24h: string | null;
}

/**
 * Declared hosts joined with observed ones. `$1` tenant, `$2` one host's name or null for
 * all, `$3` a limit or null for none and, with `counts`, `$4` the smallest event id of the
 * last 24 hours. Without `counts`, those events are not counted: the monitor, every
 * minute, needs only the last signal.
 *
 * What was chosen for a host when it was added is in the keys that are only its own (S68).
 */
function hostsSql(counts: boolean): string {
  return `
WITH declared AS (
  SELECT name, silent_after_seconds, note, retired_at, retired_by, expected_since
    FROM hosts WHERE tenant_id = $1
), observed AS (
  SELECT host,
         array_agg(DISTINCT source ORDER BY source) AS sources,
         min(first_seen_at) AS first_seen_at,
         max(last_seen_at) AS last_seen_at,
         max(last_event_ts) AS last_event_ts,
         sum(rejected) AS rejected
    FROM ingest_streams
   WHERE tenant_id = $1 AND kind NOT IN ('upload', 'cli')
   GROUP BY host
)${
    counts
      ? `, unread AS (
  SELECT s.host, max(u.last_at) AS last_rejected_at
    FROM unread_lines u
    JOIN ingest_streams s ON s.id = u.stream_id
   WHERE u.tenant_id = $1
   GROUP BY s.host
), recent AS (
  SELECT s.host, count(*) AS events_24h
    FROM events e
    JOIN ingest_streams s ON s.id = e.stream_id
   WHERE e.id >= $4::uuid AND s.tenant_id = $1 AND s.kind NOT IN ('upload', 'cli')
   GROUP BY s.host
), chosen AS (
  SELECT t.allowed_hosts[1] AS host, array_agg(DISTINCT s.source ORDER BY s.source) AS chosen
    FROM ingest_tokens t, unnest(t.allowed_sources) AS s(source)
   WHERE t.revoked_at IS NULL AND cardinality(t.allowed_hosts) = 1
   GROUP BY 1
)`
      : ''
  }
SELECT coalesce(d.name, o.host) AS name,
       d.name IS NOT NULL AS declared,
       CASE WHEN d.name IS NULL THEN ${DEFAULT_SILENT_AFTER_SECONDS} ELSE d.silent_after_seconds END
         AS silent_after_seconds,
       d.note, d.retired_at, d.retired_by, d.expected_since,
       o.sources, o.first_seen_at, o.last_seen_at, o.last_event_ts, o.rejected,
       ${
         counts
           ? 'r.events_24h, u.last_rejected_at, c.chosen'
           : 'NULL::bigint AS events_24h, NULL::timestamptz AS last_rejected_at, NULL::text[] AS chosen'
       }
  FROM declared d
  FULL OUTER JOIN observed o ON o.host = d.name
  ${
    counts
      ? `LEFT JOIN recent r ON r.host = coalesce(d.name, o.host)
  LEFT JOIN unread u ON u.host = coalesce(d.name, o.host)
  LEFT JOIN chosen c ON c.host = lower(coalesce(d.name, o.host))`
      : ''
  }
 WHERE ($2::text IS NULL OR coalesce(d.name, o.host) = $2)
 ORDER BY 1
 LIMIT $3`;
}

const HOSTS_WITH_COUNTS = hostsSql(true);
const HOSTS_WITHOUT_COUNTS = hostsSql(false);

const KNOWN_SOURCES: ReadonlySet<string> = new Set(SOURCE_TYPES);

/** What was on its way when a host was retired still arrives, and does not bring it back (S67). */
const ON_ITS_WAY_MS = 60_000;

/**
 * `silent` past the limit, `waiting` before the first signal; null limit: never silent. One that
 * was retired is `retired` until it sends again. One that was added again after that is waited
 * for since then: its last signal is of before, and says nothing.
 */
export function hostStatus(
  lastSeenAt: Date | null,
  silentAfterSeconds: number | null,
  now: Date,
  { retiredAt = null, expectedSince = null }: HostWord = {},
): HostStatus {
  const seen = lastSeenAt?.getTime() ?? -Infinity;
  if (retiredAt !== null && seen <= retiredAt.getTime() + ON_ITS_WAY_MS) return 'retired';
  if (lastSeenAt === null || (expectedSince !== null && lastSeenAt <= expectedSince)) {
    return 'waiting';
  }
  if (silentAfterSeconds === null) return 'ok';
  return now.getTime() - seen > silentAfterSeconds * 1000 ? 'silent' : 'ok';
}

/** What somebody said of a host: that it is not going to send, or that it is again. */
export interface HostWord {
  retiredAt?: Date | null;
  expectedSince?: Date | null;
}

const known = (sources: readonly string[] | null): SourceType[] =>
  (sources ?? []).filter((source): source is SourceType => KNOWN_SOURCES.has(source));

function summary(row: HostRow, now: Date): HostSummary {
  const sources = known(row.sources);
  const lag =
    row.last_seen_at !== null && row.last_event_ts !== null
      ? Math.round((row.last_seen_at.getTime() - row.last_event_ts.getTime()) / 1000)
      : null;
  return {
    name: row.name,
    sources,
    awaited: known(row.chosen).filter((source) => !sources.includes(source)),
    firstSeenAt: row.first_seen_at?.toISOString() ?? null,
    lastSeenAt: row.last_seen_at?.toISOString() ?? null,
    lastEventAt: row.last_event_ts?.toISOString() ?? null,
    lagSeconds: lag,
    eventsLast24h: toCount(row.events_24h ?? '0'),
    linesRejected: toCount(row.rejected ?? '0'),
    lastRejectedAt: row.last_rejected_at?.toISOString() ?? null,
    silentAfterSeconds: row.silent_after_seconds,
    note: row.note,
    declared: row.declared,
    retiredAt: row.retired_at?.toISOString() ?? null,
    retiredBy: row.retired_by,
    status: hostStatus(row.last_seen_at, row.silent_after_seconds, now, {
      retiredAt: row.retired_at,
      expectedSince: row.expected_since,
    }),
  };
}

interface HostQuery {
  name: string | null;
  limit: number | null;
  counts: boolean;
}

async function queryHosts(db: Queryable, now: Date, query: HostQuery): Promise<HostSummary[]> {
  const params: unknown[] = [DEFAULT_TENANT_ID, query.name, query.limit];
  const { rows } = query.counts
    ? await db.query<HostRow>(HOSTS_WITH_COUNTS, [...params, firstIdOf(now.getTime() - DAY_MS)])
    : await db.query<HostRow>(HOSTS_WITHOUT_COUNTS, params);
  return rows.map((row) => summary(row, now));
}

/** The hosts page: at most `MAX_LISTED_HOSTS`, by name. */
export function listHosts(db: Queryable, now: Date): Promise<HostSummary[]> {
  return queryHosts(db, now, { name: null, limit: MAX_LISTED_HOSTS, counts: true });
}

/** What the monitor needs to know of a host. */
export type HostState = Pick<HostSummary, 'name' | 'lastSeenAt' | 'silentAfterSeconds' | 'status'>;

/** Every host with its status, without the counts of the last 24 hours (the monitor). */
export async function hostStates(db: Queryable, now: Date): Promise<HostState[]> {
  const hosts = await queryHosts(db, now, { name: null, limit: null, counts: false });
  return hosts.map(({ name, lastSeenAt, silentAfterSeconds, status }) => ({
    name,
    lastSeenAt,
    silentAfterSeconds,
    status,
  }));
}

export async function getHost(
  db: Queryable,
  name: string,
  now: Date,
): Promise<HostSummary | undefined> {
  return (await queryHosts(db, now, { name, limit: 1, counts: true }))[0];
}

/** Give a host the row where what somebody says of it goes, if it has none yet. */
async function declareHost(client: Queryable, name: string): Promise<void> {
  await client.query(
    `INSERT INTO hosts (tenant_id, name) VALUES ($1, $2) ON CONFLICT (tenant_id, name) DO NOTHING`,
    [DEFAULT_TENANT_ID, name],
  );
}

/** Add a host that somebody named, or one that they had retired and that is back (S67). */
export async function addHost(client: Queryable, name: string, at: Date): Promise<void> {
  await declareHost(client, name);
  await client.query(
    `UPDATE hosts SET retired_at = NULL, retired_by = NULL, expected_since = $3, updated_at = now()
      WHERE tenant_id = $1 AND name = $2 AND retired_at IS NOT NULL`,
    [DEFAULT_TENANT_ID, name, at],
  );
}

/** It is not going to send any more (S67). What it sent stays with it. */
export async function retireHost(
  client: Queryable,
  name: string,
  { by, at }: { by: string; at: Date },
): Promise<void> {
  await declareHost(client, name);
  await client.query(
    `UPDATE hosts SET retired_at = $3, retired_by = $4, updated_at = now()
      WHERE tenant_id = $1 AND name = $2`,
    [DEFAULT_TENANT_ID, name, at, by],
  );
}

/**
 * What may still bring events of a host once its own keys are revoked (S67): the keys that it has
 * sent with and that are valid for others too, and the connector that asks for its log.
 */
export async function stillAllowed(client: Queryable, name: string): Promise<StillAllowed[]> {
  const { rows } = await client.query<StillAllowed>(
    `SELECT DISTINCT CASE WHEN s.token_id IS NULL THEN 'environment' ELSE 'token' END AS by, t.label
       FROM ingest_streams s
       LEFT JOIN ingest_tokens t ON t.id = s.token_id
      WHERE s.tenant_id = $1 AND s.host = $2 AND s.kind = 'token' AND t.revoked_at IS NULL
      UNION ALL
     SELECT 'connector', NULL FROM connectors WHERE tenant_id = $1 AND name = $2
      ORDER BY 1 DESC, 2`,
    [DEFAULT_TENANT_ID, name],
  );
  return rows;
}

/** Whether a host has sent anything in the last day that did not come by the syslog collector. */
export async function sendsOtherwise(client: Queryable, name: string, now: Date): Promise<boolean> {
  const { rowCount } = await client.query(
    `SELECT 1 FROM ingest_streams
      WHERE tenant_id = $1 AND host = $2 AND kind NOT IN ('upload', 'cli', 'collector')
        AND last_seen_at > $3 LIMIT 1`,
    [DEFAULT_TENANT_ID, name, new Date(now.getTime() - DAY_MS)],
  );
  return rowCount === 1;
}

/** Add one that is expected to send: without a limit of silence, nobody would know that it stopped. */
export async function expectHost(client: Queryable, name: string, at: Date): Promise<void> {
  await addHost(client, name, at);
  await client.query(
    `UPDATE hosts SET silent_after_seconds = DEFAULT, updated_at = now()
      WHERE tenant_id = $1 AND name = $2 AND silent_after_seconds IS NULL`,
    [DEFAULT_TENANT_ID, name],
  );
}

/** State a limit or a note for a host; a host only seen so far becomes declared. */
export async function updateHost(
  client: Queryable,
  name: string,
  patch: { silentAfterSeconds?: number | null | undefined; note?: string | null | undefined },
): Promise<void> {
  await declareHost(client, name);
  if (patch.silentAfterSeconds !== undefined) {
    await client.query(
      `UPDATE hosts SET silent_after_seconds = $3, updated_at = now() WHERE tenant_id = $1 AND name = $2`,
      [DEFAULT_TENANT_ID, name, patch.silentAfterSeconds],
    );
  }
  if (patch.note !== undefined) {
    await client.query(
      `UPDATE hosts SET note = $3, updated_at = now() WHERE tenant_id = $1 AND name = $2`,
      [DEFAULT_TENANT_ID, name, patch.note],
    );
  }
}

/** Takes out a host that somebody added and that never sent anything; false when it did. */
export async function forgetHost(client: Queryable, name: string): Promise<boolean> {
  const { rowCount } = await client.query(
    `DELETE FROM hosts h
      WHERE h.tenant_id = $1 AND h.name = $2
        AND NOT EXISTS (SELECT 1 FROM ingest_streams s
                         WHERE s.tenant_id = h.tenant_id AND s.host = h.name
                           AND s.kind NOT IN ('upload', 'cli'))`,
    [DEFAULT_TENANT_ID, name],
  );
  return rowCount === 1;
}
