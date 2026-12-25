/**
 * Events on their way to a file of the archive and back (S22, ARCHITECTURE §8.8).
 *
 * A day comes back into a table of its own, which nobody reads, and takes its place in
 * `events` once it is whole and has its indexes. Loading it takes a while and gets in nobody's
 * way; putting it in its place takes a moment.
 */
import { pipeline } from 'node:stream/promises';
import type { ArchivedEvent } from '@centinela/shared';
import type { Pool, PoolClient, QueryResultRow } from 'pg';
import { from as copyFrom } from 'pg-copy-streams';
import { ArchiveError } from '../archive/files.js';
import { firstIdOf } from '../pipeline/event-ids.js';
import { noteRestored, readDayFiles } from './event-archives.js';
import {
  changeDays,
  DAY_MS,
  dayName,
  dayTable,
  forgetCounts,
  hasDay,
  rebuiltComment,
} from './event-days.js';
import { copyInto, copyRow } from './events-write.js';
import { archivedEventFromRow, EVENT_COLUMNS } from './rows.js';
import { queryUntil, SqlParams, toCount, withClient } from './sql.js';

/** Events read at a time. Between two of these the server attends to everything else. */
const PAGE = 1000;

/** Adds its values to the parameters and returns a condition over `events e`. */
type Condition = (params: SqlParams) => string;

type Row = Parameters<typeof archivedEventFromRow>[0];

function eventToArchive(row: Row): ArchivedEvent {
  try {
    return archivedEventFromRow(row);
  } catch (err) {
    throw new ArchiveError('unreadable', `the event ${row.id} cannot be read`, { cause: err });
  }
}

/**
 * The events of a table, the oldest first and some at a time. Each page is a statement of its
 * own, so nothing is held meanwhile, and an event that arrives behind the page being read is
 * missed: whoever removes the table counts what it has.
 */
export async function* readStoredEvents(
  pool: Pool,
  table: string,
  signal: AbortSignal,
  condition: Condition = () => 'true',
): AsyncGenerator<ArchivedEvent[]> {
  let last: Row | undefined;
  do {
    signal.throwIfAborted();
    const params = new SqlParams();
    const where = [condition(params)];
    if (last) where.push(`(e.ts, e.id) > (${params.add(last.ts)}, ${params.add(last.id)})`);
    const { rows } = await pool.query<Row>(
      `SELECT ${EVENT_COLUMNS}, e.stream_id FROM ${table} e
        WHERE ${where.join(' AND ')} ORDER BY e.ts, e.id LIMIT ${PAGE}`,
      params.values,
    );
    yield rows.map(eventToArchive);
    last = rows.length < PAGE ? undefined : rows.at(-1);
  } while (last !== undefined);
}

export async function countEvents(db: Pool | PoolClient, table: string): Promise<number> {
  const { rows } = await db.query<{ events: string }>(`SELECT count(*) AS events FROM ${table}`);
  return toCount(rows[0]?.events);
}

// ---- events without a day of their own -------------------------------------------------

/**
 * Those of `events_other` that arrived before `before` and no alert holds. More of them cannot
 * arrive: the id says when an event did.
 */
const strays =
  (before: Date): Condition =>
  (params) =>
    `e.id < ${params.add(firstIdOf(before.getTime()))}
     AND NOT EXISTS (SELECT 1 FROM alert_events ae WHERE ae.event_id = e.id)`;
const straysOf =
  (startMs: number, before: Date): Condition =>
  (params) =>
    `e.ts >= ${params.add(new Date(startMs))} AND e.ts < ${params.add(new Date(startMs + DAY_MS))}
     AND ${strays(before)(params)}`;

export interface StrayDay {
  startMs: number;
  /** About what they take of the disk, with their indexes. */
  bytes: number;
}

/** The days of the strays that arrived before `before`, oldest first. */
export async function readStrayDays(pool: Pool, before: Date): Promise<StrayDay[]> {
  const params = new SqlParams();
  const { rows } = await pool.query<{ day: Date; bytes: number }>(
    `SELECT date_trunc('day', e.ts, 'UTC') AS day,
            count(*) * (SELECT pg_total_relation_size('events_other')::float8 / greatest(count(*), 1)
                          FROM events_other) AS bytes
       FROM events_other e WHERE ${strays(before)(params)} GROUP BY 1 ORDER BY 1`,
    params.values,
  );
  return rows.map(({ day, bytes }) => ({ startMs: day.getTime(), bytes: Math.round(bytes) }));
}

export const readStrays = (pool: Pool, startMs: number, before: Date, signal: AbortSignal) =>
  readStoredEvents(pool, 'events_other', signal, straysOf(startMs, before));

/** Delete the strays of a day; returns how many there were. */
export async function deleteStrays(
  client: PoolClient,
  startMs: number,
  before: Date,
): Promise<number> {
  const params = new SqlParams();
  const { rowCount } = await client.query(
    `DELETE FROM events_other e WHERE ${straysOf(startMs, before)(params)}`,
    params.values,
  );
  return rowCount ?? 0;
}

// ---- a day that comes back -------------------------------------------------------------

/** Where the events of a day are until all of them are. */
const loadingTable = (startMs: number): string => dayTable(startMs).replace('events', 'loading');
/** A table divided like `events`, only to take its indexes from. */
const LIKE_EVENTS = 'loading_like_events';

const bounds = (startMs: number) => ({
  from: new Date(startMs).toISOString(),
  to: new Date(startMs + DAY_MS).toISOString(),
});

/** Drop what a load that did not end left. */
export async function dropLoading(pool: Pool): Promise<void> {
  const { rows } = await pool.query<{ name: string }>(
    `SELECT relname AS name FROM pg_class
      WHERE relnamespace = current_schema()::regnamespace AND relname ~ '^loading_[0-9]{8}$'`,
  );
  for (const { name } of rows) await pool.query(`DROP TABLE IF EXISTS ${name}`);
  await pool.query(`DROP TABLE IF EXISTS ${LIKE_EVENTS}`);
}

/**
 * Load the events of a day in a table of their own, with the indexes that the other days have.
 * Returns how many there are. The same event can come twice, in two files, and counts once.
 * When `signal` is aborted PostgreSQL stops too: the indexes of a day can take it minutes.
 */
export async function loadDay(
  pool: Pool,
  startMs: number,
  pages: AsyncIterable<readonly ArchivedEvent[]>,
  signal: AbortSignal,
): Promise<number> {
  const table = loadingTable(startMs);
  const { from, to } = bounds(startMs);
  async function* rows() {
    for await (const page of pages) {
      if (page.length > 0) yield page.map((event) => copyRow(event, event.streamId)).join('');
    }
  }
  await dropLoading(pool);
  return withClient(pool, async (client) => {
    const { rows: found } = await client.query<{ pid: number }>('SELECT pg_backend_pid() AS pid');
    const process = { client, pid: found[0]?.pid };
    const run = <R extends QueryResultRow>(text: string) =>
      queryUntil<R>(pool, process, signal, text);
    // None of these takes parameters; both dates come from `toISOString`. The condition on
    // `ts` is what the table has to promise to be put in its place without being read again.
    await run(
      `CREATE TABLE ${table} (LIKE events INCLUDING DEFAULTS,
         CONSTRAINT ${table}_day CHECK (ts >= '${from}' AND ts < '${to}'))`,
    );
    await pipeline(rows(), client.query(copyFrom(copyInto(table))), { signal });
    // An event never changes, so two files that have it say the same. When they do not, one
    // of them was not written by a server: whoever writes in the folder could tell an event
    // another way with a file of his own, which is read before the one that has it.
    // Only the events that are there twice are read again, each by its place: comparing every
    // row with every other would take hours for a large day.
    const { rows: told } = await run<{ id: string }>(
      `WITH copies AS MATERIALIZED (
         SELECT id, array_agg(ctid) AS places FROM ${table} GROUP BY id HAVING count(*) > 1
       )
       SELECT c.id FROM copies c
        WHERE (SELECT count(DISTINCT e) FROM ${table} e WHERE e.ctid = ANY (c.places)) > 1
        LIMIT 1`,
    );
    if (told[0] !== undefined) {
      const what = `the files of ${dayName(startMs)} tell the event ${told[0].id} in two ways`;
      throw new ArchiveError('changed', what);
    }
    await run(`DELETE FROM ${table} a USING ${table} b WHERE a.id = b.id AND a.ctid > b.ctid`);
    // PostgreSQL builds the indexes that a table lacks when it becomes part of a divided one,
    // and leaves them when it stops being so. Built at once they take less than event by event.
    await run(
      `CREATE TABLE ${LIKE_EVENTS} (LIKE events INCLUDING DEFAULTS INCLUDING INDEXES)
         PARTITION BY RANGE (ts)`,
    );
    await run(
      `ALTER TABLE ${LIKE_EVENTS} ATTACH PARTITION ${table} FOR VALUES FROM ('${from}') TO ('${to}')`,
    );
    await run(`ALTER TABLE ${LIKE_EVENTS} DETACH PARTITION ${table}`);
    await run(`DROP TABLE ${LIKE_EVENTS}`);
    await run(`ANALYZE ${table}`);
    return countEvents(client, table);
  });
}

/**
 * Put a loaded day in its place, with the events of that day that the database had: the ones
 * an alert holds, and those that arrived after the day had left. Leaves everything as it was
 * when nobody wants the day any more, or when `parts`, which it was loaded from, are not all
 * its files.
 */
export function placeDay(
  pool: Pool,
  startMs: number,
  loaded: { readonly events: number; readonly parts: readonly number[] },
  now: Date,
): Promise<'placed' | 'unwanted' | 'incomplete'> {
  const table = dayTable(startMs);
  const loading = loadingTable(startMs);
  const day = dayName(startMs);
  const { from, to } = bounds(startMs);
  return changeDays(pool, async (client) => {
    const files = await readDayFiles(client, day);
    if (files.map((file) => file.part).join() !== loaded.parts.join()) return 'incomplete';
    if (!(await noteRestored(client, day, loaded.events, now))) return 'unwanted';
    // What the database has of an event stays, and what a file says of the same one goes: the
    // file is a copy, and it can be one that somebody put in the folder.
    if (await hasDay(client, startMs)) {
      await client.query(`ALTER TABLE events DETACH PARTITION ${table}`);
      await client.query(`DELETE FROM ${loading} a USING ${table} b WHERE a.id = b.id`);
      await client.query(`INSERT INTO ${loading} SELECT * FROM ${table} ON CONFLICT DO NOTHING`);
      await client.query(`DROP TABLE ${table}`);
    }
    // Taken before looking for events to move, so none of that day can arrive in between.
    await client.query('LOCK TABLE events_other IN ACCESS EXCLUSIVE MODE');
    await client.query(
      `DELETE FROM ${loading} a USING events_other b
        WHERE b.ts >= $1 AND b.ts < $2 AND a.id = b.id`,
      [from, to],
    );
    await client.query(
      `WITH moved AS (DELETE FROM events_other WHERE ts >= $1 AND ts < $2 RETURNING *)
       INSERT INTO ${loading} SELECT * FROM moved ON CONFLICT DO NOTHING`,
      [from, to],
    );
    await client.query(`ALTER TABLE ${loading} RENAME TO ${table}`);
    await client.query(
      `ALTER TABLE events ATTACH PARTITION ${table} FOR VALUES FROM ('${from}') TO ('${to}')`,
    );
    await client.query(`ALTER TABLE ${table} DROP CONSTRAINT ${loading}_day`);
    await client.query(`COMMENT ON TABLE ${table} IS '${rebuiltComment(loaded.events)}'`);
    await forgetCounts(client, [day]);
    return 'placed';
  });
}
