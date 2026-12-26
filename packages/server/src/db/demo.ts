/**
 * What `npm run demo` does in the database besides its events (S54): to empty it again, and to
 * say which machines the events are of.
 */
import { DEFAULT_TENANT_ID } from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { withTransaction } from './sql.js';

/** By which its hosts are known, to take them out again. */
export const DEMO_NOTE = 'npm run demo';

/**
 * What the demo fills, with what hangs from it. A table that refers to one of these has to be here
 * too, or nothing can be emptied: a test asks PostgreSQL which ones do. The counts of the days are
 * of events that are gone. The links of what was done go as well, because those of the cases would
 * be of nothing; the server makes them again for the audit log, which stays.
 */
const TABLES = [
  'action_runs',
  'case_tasks',
  'case_entries',
  'case_alerts',
  'cases',
  'alert_events',
  'alerts',
  'events',
  'event_day_counts',
  'event_day_addresses',
  'event_day_users',
  'record_links',
] as const;

/** The database as it was before the demo, but for accounts, rules and settings. */
export async function clearDemo(pool: Pool): Promise<void> {
  await withTransaction(pool, async (client) => {
    await client.query(`TRUNCATE ${TABLES.join(', ')}`);
    // Streams of a running server stay: it keeps their ids in memory.
    await client.query(
      `DELETE FROM ingest_streams
        WHERE tenant_id = $1 AND (kind = 'cli' OR (kind = 'token' AND token_id IS NULL
          AND host IN (SELECT name FROM hosts WHERE tenant_id = $1 AND note = $2)))`,
      [DEFAULT_TENANT_ID, DEMO_NOTE],
    );
    await client.query('DELETE FROM hosts WHERE tenant_id = $1 AND note = $2', [
      DEFAULT_TENANT_ID,
      DEMO_NOTE,
    ]);
  });
}

/**
 * The hosts of the demo, as if they sent what is in its files: without it the page of hosts and
 * the panel of sources are empty beside the alerts of those hosts. They have no limit of silence,
 * because nothing more comes from them.
 */
export async function nameDemoHosts(
  client: Pool | PoolClient,
  hosts: readonly string[],
): Promise<void> {
  await client.query(
    `INSERT INTO hosts (tenant_id, name, silent_after_seconds, note)
     SELECT $1, name, NULL, $3 FROM unnest($2::text[]) AS name
         ON CONFLICT (tenant_id, name) DO NOTHING`,
    [DEFAULT_TENANT_ID, hosts, DEMO_NOTE],
  );
  await client.query(
    `UPDATE ingest_streams s SET kind = 'token'
      WHERE s.tenant_id = $1 AND s.kind = 'cli' AND s.host = ANY($2::text[])
        AND EXISTS (SELECT 1 FROM hosts h
                     WHERE h.tenant_id = $1 AND h.name = s.host AND h.note = $3)
        AND NOT EXISTS (SELECT 1 FROM ingest_streams o
                         WHERE o.tenant_id = $1 AND o.kind = 'token' AND o.token_id IS NULL
                           AND o.source = s.source AND o.host = s.host)`,
    [DEFAULT_TENANT_ID, hosts, DEMO_NOTE],
  );
}
