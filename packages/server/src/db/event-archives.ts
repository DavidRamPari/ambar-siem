/**
 * What the database knows of the archive (S22, ARCHITECTURE §8.8): the files there are
 * (`event_archives`) and the days that somebody asked back (`event_restores`).
 */
import {
  archivedDayStateSchema,
  archiveProblemSchema,
  type ArchivedDay,
  type ArchiveProblem,
  type ArchiveQuery,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import type { ArchiveFile } from '../archive/files.js';
import { SqlParams, toCount, whereClause } from './sql.js';

type Db = Pool | PoolClient;

// ---- files -----------------------------------------------------------------------------

interface FileRow {
  day: string;
  part: number;
  events: string;
  bytes: string;
  sha256: string;
  stored_bytes: string;
  archived_at: Date;
}

const FILE_COLUMNS = 'day::text AS day, part, events, bytes, sha256, stored_bytes, archived_at';

const fileFromRow = (row: FileRow): ArchiveFile => ({
  day: row.day,
  part: row.part,
  events: toCount(row.events),
  bytes: toCount(row.bytes),
  sha256: row.sha256,
  storedBytes: toCount(row.stored_bytes),
  archivedAt: row.archived_at.toISOString(),
});

/** The files of a day, in the order they were written. */
export async function readDayFiles(db: Db, day: string): Promise<ArchiveFile[]> {
  const { rows } = await db.query<FileRow>(
    `SELECT ${FILE_COLUMNS} FROM event_archives WHERE day = $1 ORDER BY part`,
    [day],
  );
  return rows.map(fileFromRow);
}

/** The last file that was written, of any day; null when there is none. */
export async function readNewestFile(db: Db): Promise<ArchiveFile | null> {
  const { rows } = await db.query<FileRow>(
    `SELECT ${FILE_COLUMNS} FROM event_archives ORDER BY archived_at DESC, day DESC LIMIT 1`,
  );
  return rows[0] === undefined ? null : fileFromRow(rows[0]);
}

/** Note files that the archive has, and return how many were not noted yet. */
export async function noteFiles(db: Db, files: readonly ArchiveFile[]): Promise<number> {
  const { rowCount } = await db.query(
    `INSERT INTO event_archives (day, part, events, bytes, sha256, stored_bytes, archived_at)
     SELECT f.day, f.part, f.events, f.bytes, f.sha256, f."storedBytes", f."archivedAt"
       FROM jsonb_to_recordset($1) AS f(day date, part int, events bigint, bytes bigint,
              sha256 text, "storedBytes" bigint, "archivedAt" timestamptz)
     ON CONFLICT DO NOTHING`,
    [JSON.stringify(files)],
  );
  return rowCount ?? 0;
}

/** Forget files whose place another one takes. */
export async function forgetFiles(
  client: PoolClient,
  day: string,
  parts: readonly number[],
): Promise<void> {
  await client.query('DELETE FROM event_archives WHERE day = $1 AND part = ANY($2)', [day, parts]);
}

interface DayRow {
  day: string;
  events: string;
  bytes: string;
  stored_bytes: string;
  state: string | null;
  problem: string | null;
  keep_until: Date | null;
}

/** The days that have files, oldest first, and where each one is. */
export async function readArchivedDays(
  pool: Pool,
  { from, to }: ArchiveQuery = {},
): Promise<ArchivedDay[]> {
  const params = new SqlParams();
  const conditions: string[] = [];
  if (from !== undefined) conditions.push(`day >= ${params.add(from)}`);
  if (to !== undefined) conditions.push(`day <= ${params.add(to)}`);
  // What a manifest says is noted as it is, and a manifest can be put in the folder: the
  // sums are kept within what is a count for whoever reads the answer.
  const most = params.add(Number.MAX_SAFE_INTEGER);
  const { rows } = await pool.query<DayRow>(
    `SELECT a.day::text AS day, a.events, a.bytes, a.stored_bytes, r.state, r.problem,
            r.keep_until
       FROM (SELECT day, least(sum(events), ${most}::bigint) AS events,
                    least(sum(bytes), ${most}::bigint) AS bytes,
                    least(sum(stored_bytes), ${most}::bigint) AS stored_bytes
               FROM event_archives ${whereClause(conditions)} GROUP BY day) a
       LEFT JOIN event_restores r ON r.day = a.day
      ORDER BY a.day`,
    params.values,
  );
  return rows.map((row) => ({
    day: row.day,
    events: toCount(row.events),
    bytes: toCount(row.bytes),
    storedBytes: toCount(row.stored_bytes),
    state: archivedDayStateSchema.parse(row.state ?? 'archived'),
    until: row.keep_until?.toISOString() ?? null,
    problem: row.problem === null ? null : archiveProblemSchema.parse(row.problem),
  }));
}

// ---- days that somebody asked back -----------------------------------------------------

export interface DayRange {
  /** `2026-09-23`, both included. */
  readonly from: string;
  readonly to: string;
}

/**
 * Ask for the archived days of a range; returns how many it has. The ones that are back
 * already stay `keepDays` from now if that is longer, and the ones that failed are tried again.
 */
export async function askForDays(
  client: PoolClient,
  { from, to }: DayRange,
  keepDays: number,
  now: Date,
): Promise<number> {
  const { rowCount } = await client.query(
    `INSERT INTO event_restores AS r (day, state, keep_days)
     SELECT DISTINCT day, 'waiting', $3::smallint FROM event_archives WHERE day BETWEEN $1 AND $2
     ON CONFLICT (tenant_id, day) DO UPDATE
        SET keep_days = greatest(r.keep_days, excluded.keep_days),
            keep_until = CASE r.state WHEN 'restored' THEN
              greatest(r.keep_until, $4::timestamptz + make_interval(days => excluded.keep_days)) END,
            state = CASE r.state WHEN 'failed' THEN 'waiting' ELSE r.state END,
            problem = NULL`,
    [from, to, keepDays, now],
  );
  return rowCount ?? 0;
}

/**
 * The days of a range are not needed any more; returns how many had been asked for. Those in
 * the database leave with the next run of the retention, and the others are not brought.
 */
export async function releaseDays(
  client: PoolClient,
  { from, to }: DayRange,
  now: Date,
): Promise<number> {
  const back = await client.query(
    `UPDATE event_restores SET keep_until = least(keep_until, $3)
      WHERE day BETWEEN $1 AND $2 AND state = 'restored'`,
    [from, to, now],
  );
  const asked = await client.query(
    `DELETE FROM event_restores WHERE day BETWEEN $1 AND $2 AND state <> 'restored'`,
    [from, to],
  );
  return (back.rowCount ?? 0) + (asked.rowCount ?? 0);
}

/** The day to bring back now, the newest of those that wait; null when none does. */
export async function takeNextDay(pool: Pool): Promise<string | null> {
  const { rows } = await pool.query<{ day: string }>(
    `UPDATE event_restores SET state = 'restoring'
      WHERE day = (SELECT max(day) FROM event_restores WHERE state = 'waiting')
      RETURNING day::text AS day`,
  );
  return rows[0]?.day ?? null;
}

/**
 * A day is back with the events of its files, this many; false when nobody wants it any more.
 * For the transaction that puts it in its place.
 */
export async function noteRestored(
  client: PoolClient,
  day: string,
  events: number,
  now: Date,
): Promise<boolean> {
  const { rowCount } = await client.query(
    `UPDATE event_restores
        SET state = 'restored', events = $2,
            keep_until = $3::timestamptz + make_interval(days => keep_days)
      WHERE day = $1 AND state = 'restoring'`,
    [day, events, now],
  );
  return rowCount === 1;
}

/**
 * The day on its way could not be brought back. Asked for again, it is tried again. When what
 * failed is not its files, those that wait do not come either: a disk that is full, or a
 * database that goes down because of it, would be so again for each one of them.
 */
export async function noteFailed(pool: Pool, problem: ArchiveProblem): Promise<void> {
  await pool.query(
    `UPDATE event_restores SET state = 'failed', problem = $1
      WHERE state = 'restoring' OR (state = 'waiting' AND $1 IN ('no_space', 'error'))`,
    [problem],
  );
}

/** Days that a server left halfway wait again. */
export async function waitAgain(pool: Pool): Promise<void> {
  await pool.query(`UPDATE event_restores SET state = 'waiting' WHERE state = 'restoring'`);
}

export interface AskedDay {
  readonly day: string;
  /** In the database until then; null while it is on its way. */
  readonly until: Date | null;
  /** How many events its files had when it came back. */
  readonly events: number;
}

/** The days that are in the database for a while, or on their way to it. */
export async function readAskedDays(pool: Pool): Promise<AskedDay[]> {
  const { rows } = await pool.query<{
    day: string;
    keep_until: Date | null;
    events: string | null;
  }>(`SELECT day::text AS day, keep_until, events FROM event_restores WHERE state <> 'failed'`);
  return rows.map((row) => ({
    day: row.day,
    until: row.keep_until,
    events: toCount(row.events),
  }));
}

/** A day that was back left the database again. */
export async function forgetRestored(client: PoolClient, day: string): Promise<void> {
  await client.query(`DELETE FROM event_restores WHERE day = $1 AND state = 'restored'`, [day]);
}
