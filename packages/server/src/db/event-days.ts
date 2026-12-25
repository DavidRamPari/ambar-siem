/**
 * The days `events` is divided into (S19, ARCHITECTURE §8.5): one table for each UTC day of
 * `ts`, the time of the event, named `events_YYYYMMDD`. A search reads only the days of its
 * range, and a day leaves whole, which gives its disk back at once.
 *
 * An event whose day has no table goes to `events_other`: one older than any day kept, and
 * one an alert holds after its day left, which stays as long as the alert does.
 */
import pg, { type Pool, type PoolClient } from 'pg';
import type { ArchiveFile } from '../archive/files.js';
import { recordAudit } from '../auth/audit.js';
import { firstIdOf } from '../pipeline/event-ids.js';
import { forgetFiles, forgetRestored, noteFiles } from './event-archives.js';
import { queryUntil, toCount, withClient, withTransaction } from './sql.js';

export const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Days that have their table before they begin, so nothing waits for it at midnight and the
 * events of a clock that runs ahead find theirs.
 */
export const DAYS_AHEAD = 2;

/**
 * How old a day may be and still get a table for the events that arrive: the month of logs a
 * new host may have kept. It also bounds the tables a sender that invents dates can make.
 */
export const MAX_BACKLOG_DAYS = 35;

/**
 * How long a change to the days waits for the searches and writes in progress before it
 * gives up until the next time. New ones wait behind it meanwhile.
 */
const LOCK_TIMEOUT_MS = 3000;

/**
 * Key, in SQL, of the advisory lock that makes processes change the days one at a time. Such
 * locks are for a whole database and the days of another schema are other tables, so each
 * schema has its own. The number is "eventday" in ASCII.
 */
export const EVENT_DAYS_LOCK = `hashtextextended(current_schema()::text, ${0x6576656e74646179n})`;

export const startOfDay = (ms: number): number => Math.floor(ms / DAY_MS) * DAY_MS;
/** `2026-12-22`. */
export const dayName = (startMs: number): string => new Date(startMs).toISOString().slice(0, 10);
/** `events_20261222`: digits after a fixed prefix, so SQL needs no quoting for it. */
export const dayTable = (startMs: number): string =>
  `events_${dayName(startMs).replaceAll('-', '')}`;

/** The first millisecond of `2026-12-22`. */
export const startOfDayNamed = (day: string): number => Date.parse(`${day}T00:00:00Z`);
/** The first millisecond of `20261222`. */
const dayStart = (digits: string): number =>
  startOfDayNamed(`${digits.slice(0, 4)}-${digits.slice(4, 6)}-${digits.slice(6)}`);

/**
 * PostgreSQL could not get a lock: it waited for too long (`lock_timeout`), or for somebody who
 * was waiting for it (a deadlock), as when the indexes of the same day are being rebuilt.
 */
export function isLockFailure(err: unknown): boolean {
  return err instanceof Error && 'code' in err && (err.code === '55P03' || err.code === '40P01');
}

/**
 * Take away what the events of these days (`2026-12-22`) add up to (S53, `day-counts.ts`), after
 * changing them and in the same transaction. In that order: a count that began meanwhile either
 * waited for the change or finds itself gone.
 */
export async function forgetCounts(client: PoolClient, days: readonly string[]): Promise<void> {
  if (days.length === 0) return;
  await client.query('DELETE FROM event_day_counts WHERE day = ANY($1::date[])', [days]);
}

/** The days of these events that can have been counted: those before today. */
export function daysBefore(events: readonly { ts: string }[], nowMs: number): string[] {
  const today = dayName(startOfDay(nowMs));
  const days = new Set<string>();
  for (const { ts } of events) {
    const day = ts.slice(0, 10);
    if (day < today) days.add(day);
  }
  return [...days];
}

/** Run `fn` in a transaction, as the only process that is changing the days. */
export function changeDays<T>(pool: Pool, fn: (client: PoolClient) => Promise<T>): Promise<T> {
  return withTransaction(pool, async (client) => {
    await client.query(`SET LOCAL lock_timeout = ${LOCK_TIMEOUT_MS}`);
    await client.query(`SELECT pg_advisory_xact_lock(${EVENT_DAYS_LOCK})`);
    return fn(client);
  });
}

export interface EventDay {
  /** Its first millisecond. */
  startMs: number;
  /** The disk its events and their indexes take. */
  bytes: number;
}

/** The days that have a table, oldest first. */
export async function readEventDays(db: Pool | PoolClient): Promise<EventDay[]> {
  const { rows } = await db.query<{ day: string; bytes: string }>(
    `SELECT substr(c.relname, 8) AS day, pg_total_relation_size(c.oid) AS bytes
       FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
      WHERE i.inhparent = 'events'::regclass AND c.relname ~ '^events_[0-9]{8}$'
      ORDER BY 1`,
  );
  return rows.map(({ day, bytes }) => ({ startMs: dayStart(day), bytes: toCount(bytes) }));
}

/** Whether the day that begins at `startMs` has a table. */
export async function hasDay(client: PoolClient, startMs: number): Promise<boolean> {
  const { rowCount } = await client.query(
    `SELECT 1 FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
      WHERE i.inhparent = 'events'::regclass AND c.relname = $1`,
    [dayTable(startMs)],
  );
  return rowCount === 1;
}

/**
 * Make the table of the day that begins at `startMs`; false when it is there already.
 * Events of that day that were stored without one move into it.
 */
export function createEventDay(pool: Pool, startMs: number): Promise<boolean> {
  const table = dayTable(startMs);
  const from = new Date(startMs).toISOString();
  const to = new Date(startMs + DAY_MS).toISOString();
  return changeDays(pool, async (client) => {
    if (await hasDay(client, startMs)) return false;
    // Taken before looking for events to move, so none of that day can arrive in between.
    await client.query('LOCK TABLE events_other IN ACCESS EXCLUSIVE MODE');
    await client.query(`CREATE TABLE ${table} (LIKE events INCLUDING DEFAULTS)`);
    await client.query(
      `WITH moved AS (DELETE FROM events_other WHERE ts >= $1 AND ts < $2 RETURNING *)
       INSERT INTO ${table} SELECT * FROM moved`,
      [from, to],
    );
    // This statement takes no parameters; both dates come from `toISOString`.
    await client.query(
      `ALTER TABLE events ATTACH PARTITION ${table} FOR VALUES FROM ('${from}') TO ('${to}')`,
    );
    return true;
  });
}

/** Make the tables of today and the next days, if they lack one; returns the days made. */
export async function ensureEventDays(
  pool: Pool,
  now: Date,
  ahead: number = DAYS_AHEAD,
): Promise<string[]> {
  const made = new Set((await readEventDays(pool)).map((day) => day.startMs));
  const today = startOfDay(now.getTime());
  const created: string[] = [];
  for (let i = 0; i <= ahead; i += 1) {
    const startMs = today + i * DAY_MS;
    if (!made.has(startMs) && (await createEventDay(pool, startMs))) created.push(dayName(startMs));
  }
  return created;
}

// ---- days of the events that arrive ----------------------------------------------------

/** After a day could not be made, events of days without a table wait this long to try again. */
const RETRY_MS = 60_000;

export interface EventDaysOptions {
  /** `EVENT_RETENTION_DAYS`: an older day gets no table either, since it would leave at once. */
  retentionDays?: number | null | undefined;
  now?: (() => number) | undefined;
  /** A day could not be made. Its events are stored all the same, in `events_other`. */
  onError?: ((err: unknown, day: string) => void) | undefined;
}

export interface EventDays {
  /**
   * Make the tables that the days of these events lack, before the events are stored: the
   * logs a new host had kept, an old file uploaded. Never fails: an event does not depend
   * on its day having a table.
   */
  ensureFor(events: readonly { ts: string }[]): Promise<void>;
}

/** The days of the events a process stores. It remembers them, so the usual batch asks nothing. */
export function createEventDays(pool: Pool, options: EventDaysOptions = {}): EventDays {
  const now = options.now ?? Date.now;
  const daysBack = Math.min(options.retentionDays ?? MAX_BACKLOG_DAYS, MAX_BACKLOG_DAYS);
  const known = new Set<string>();
  let retryAt = -Infinity;
  return {
    async ensureFor(events) {
      const clock = now();
      const missing = new Set<string>();
      for (const { ts } of events) {
        const day = ts.slice(0, 10);
        if (!known.has(day)) missing.add(day);
      }
      if (missing.size === 0 || clock < retryAt) return;
      const oldest = startOfDay(clock - daysBack * DAY_MS);
      const newest = startOfDay(clock) + DAYS_AHEAD * DAY_MS;
      for (const day of missing) {
        const startMs = Date.parse(`${day}T00:00:00Z`);
        if (!(startMs >= oldest && startMs <= newest)) continue;
        try {
          await createEventDay(pool, startMs);
          known.add(day);
        } catch (err) {
          retryAt = clock + RETRY_MS;
          options.onError?.(err, day);
          return;
        }
      }
    },
  };
}

// ---- days that ended -------------------------------------------------------------------

/**
 * How long after a day ends its indexes are rebuilt. Events that were late have arrived by
 * then, and those that come later are stored all the same.
 */
export const SETTLED_MS = 2 * 60 * 60 * 1000;
/** Rebuilt again when it has this many times the events it had: a file of old logs, uploaded. */
const GROWN = 1.2;
/** The longest a rebuild may take. Making the next days and removing the old ones wait for it. */
const REBUILD_LIMIT_MS = 60 * 60 * 1000;

/** What the comment of a day's table says once its indexes are rebuilt. */
export const rebuiltComment = (events: number) => `indexes rebuilt when it had ${events} events`;
const REBUILT = /^indexes rebuilt when it had (\d+) events$/;

/**
 * The days that ended and whose indexes were filled event by event, newest first. An index
 * that grows leaves its pages half full, and the ones over words and fields more so; built
 * at once from all the events of a day they take a third less.
 */
export async function daysToRebuild(pool: Pool, now: Date): Promise<number[]> {
  const { rows } = await pool.query<{ day: string; events: number; comment: string | null }>(
    `SELECT substr(c.relname, 8) AS day, c.reltuples::float8 AS events,
            obj_description(c.oid, 'pg_class') AS comment
       FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
      WHERE i.inhparent = 'events'::regclass AND c.relname ~ '^events_[0-9]{8}$'
        AND pg_relation_size(c.oid) > 0
      ORDER BY 1 DESC`,
  );
  return rows.flatMap(({ day, events, comment }) => {
    const startMs = dayStart(day);
    if (startMs + DAY_MS + SETTLED_MS > now.getTime()) return [];
    const before = REBUILT.exec(comment ?? '')?.[1];
    return before !== undefined && events <= Number(before) * GROWN ? [] : [startMs];
  });
}

export interface RebuiltDay {
  day: string;
  /** What its indexes took before and take now. */
  before: number;
  after: number;
}

/**
 * Rebuild the indexes of a day while it is read and written; null when it is gone. If it is
 * stopped halfway, by `signal` or with the server, PostgreSQL is left with an index that
 * serves nothing, which the next attempt removes.
 */
export async function rebuildEventDay(
  pool: Pool,
  startMs: number,
  signal?: AbortSignal,
): Promise<RebuiltDay | null> {
  const table = dayTable(startMs);
  const found = await changeDays(pool, async (client) => {
    if (!(await hasDay(client, startMs))) return false;
    const { rows } = await client.query<{ name: string }>(
      `SELECT c.relname AS name FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
        WHERE i.indrelid = $1::regclass AND NOT i.indisvalid`,
      [table],
    );
    for (const { name } of rows) await client.query(`DROP INDEX ${pg.escapeIdentifier(name)}`);
    return true;
  });
  if (!found) return null;
  return withClient(pool, async (client) => {
    const state = async () => {
      const { rows } = await client.query<{ pid: number; bytes: string; events: number }>(
        `SELECT pg_backend_pid() AS pid, pg_indexes_size(oid) AS bytes, reltuples::float8 AS events
           FROM pg_class WHERE oid = $1::regclass`,
        [table],
      );
      return { pid: rows[0]?.pid, bytes: toCount(rows[0]?.bytes), events: rows[0]?.events ?? 0 };
    };
    const before = await state();
    // Outside a transaction, and so is its limit: it builds each index beside the one in use
    // and then puts it in its place, and waits for whoever was reading the other.
    await client.query(`SET statement_timeout = ${REBUILD_LIMIT_MS}`);
    try {
      const process = { client, pid: before.pid };
      await queryUntil(pool, process, signal, `REINDEX TABLE CONCURRENTLY ${table}`);
    } finally {
      await client.query('RESET statement_timeout');
    }
    const after = await state();
    await client.query(
      `COMMENT ON TABLE ${table} IS '${rebuiltComment(Math.max(0, after.events))}'`,
    );
    return { day: dayName(startMs), before: before.bytes, after: after.bytes };
  });
}

// ---- retention -------------------------------------------------------------------------

export interface RetentionPolicy {
  /** How many days an event is kept after its day ends; null keeps them all. */
  days: number | null;
  /** The most disk the days may take before the oldest ones leave; null for no limit. */
  maxBytes: number | null;
}

/** `restored`: it was brought back from the archive for a while, which is over (S22). */
export type RemovalReason = 'age' | 'size' | 'restored';

export interface Removal {
  day: EventDay;
  reason: RemovalReason;
}

/**
 * The days that ended more than `policy.days` ago, and then as many of the oldest as
 * `policy.maxBytes` asks for. Yesterday and what follows always stay, whatever they take:
 * the detector may still read them back after a restart.
 */
function pastPolicy(days: readonly EventDay[], policy: RetentionPolicy, now: Date): Removal[] {
  const yesterday = startOfDay(now.getTime()) - DAY_MS;
  let left = days.reduce((sum, day) => sum + day.bytes, 0);
  const removals: Removal[] = [];
  for (const day of days) {
    if (day.startMs >= yesterday) break;
    const past =
      policy.days !== null && day.startMs + DAY_MS <= now.getTime() - policy.days * DAY_MS;
    if (!past && (policy.maxBytes === null || left <= policy.maxBytes)) break;
    removals.push({ day, reason: past ? 'age' : 'size' });
    left -= day.bytes;
  }
  return removals;
}

/** The first of the days in a row, each with its table, that lead to today. */
function startOfRun(days: readonly EventDay[], now: Date): number {
  const starts = new Set(days.map((day) => day.startMs));
  let first = startOfDay(now.getTime());
  while (starts.has(first - DAY_MS)) first -= DAY_MS;
  return first;
}

/** How many days in a row the server must have had before it removes everything older. */
export const SETTLED_DAYS = 3;

export interface RemovalPlan {
  /** The days to remove, oldest first. */
  due: Removal[];
  /**
   * Days past their age that are left alone for now. They are all there is from before a
   * gap that ended less than `SETTLED_DAYS` ago: either the server was stopped for longer
   * than the retention, or its clock jumped, and a wrong clock must not erase the history.
   */
  waiting: Removal[];
}

/** What a policy removes from these days. */
export function planRemovals(
  days: readonly EventDay[],
  policy: RetentionPolicy,
  now: Date,
): RemovalPlan {
  const removals = pastPolicy(days, policy, now);
  const run = startOfRun(days, now);
  const leaving = new Set(removals.map(({ day }) => day.startMs));
  const before = days.filter((day) => day.startMs < run);
  const leavesNothing = before.length > 0 && before.every((day) => leaving.has(day.startMs));
  if (!leavesNothing || now.getTime() - run >= SETTLED_DAYS * DAY_MS) {
    return { due: removals, waiting: [] };
  }
  // The disk does not depend on the clock: what is over the limit still leaves.
  const due = pastPolicy(days, { ...policy, days: null }, now);
  return { due, waiting: removals.slice(due.length) };
}

export interface RemovedDay {
  /** `2026-09-23`. */
  day: string;
  reason: RemovalReason;
  /** Events that left, and events that stay because an alert holds them. */
  events: number;
  kept: number;
  /** The disk the day took. */
  bytes: number;
}

/** What the archive has of a day that is about to be removed (S22). */
export interface KeptDay {
  /** How many events the day had when they were written. */
  events: number;
  /** The file with them; null when there are none, or other files have them all. */
  file: ArchiveFile | null;
  /** The parts of the archive whose place that file takes. */
  replaces: readonly number[];
}

/** A day got more events after they were written to its file. */
export class DayChanged extends Error {
  constructor(day: string) {
    super(`${day} changed while it was archived`);
    this.name = 'DayChanged';
  }
}

/**
 * Remove a day, keeping the events an alert holds, and say so in the audit log, all in one
 * transaction; null when another process removed it first. With an archive, `kept` is what it
 * has of the day: it is noted in the same transaction, and the day stays (`DayChanged`) when
 * it has got more events since.
 */
export function removeEventDay(
  pool: Pool,
  { day: { startMs, bytes }, reason }: Removal,
  now: Date,
  kept?: KeptDay,
): Promise<RemovedDay | null> {
  const table = dayTable(startMs);
  const day = dayName(startMs);
  return changeDays(pool, async (client) => {
    if (!(await hasDay(client, startMs))) return null;
    // From here until the end, whatever reads or writes events waits.
    await client.query(`ALTER TABLE events DETACH PARTITION ${table}`);
    const { rows } = await client.query<{ events: string }>(
      `SELECT count(*) AS events FROM ${table}`,
    );
    const all = toCount(rows[0]?.events);
    if (kept !== undefined) {
      if (all !== kept.events) throw new DayChanged(day);
      await forgetFiles(client, day, kept.replaces);
      if (kept.file !== null) await noteFiles(client, [kept.file]);
      await forgetRestored(client, day);
    }
    const { rowCount } = await client.query(
      `INSERT INTO events SELECT * FROM ${table}
        WHERE id IN (SELECT event_id FROM alert_events)`,
    );
    await client.query(`DROP TABLE ${table}`);
    await forgetCounts(client, [day]);
    await client.query('DELETE FROM event_day_addresses WHERE day = $1', [day]);
    await client.query('DELETE FROM event_day_users WHERE day = $1', [day]);
    const held = rowCount ?? 0;
    const removed: RemovedDay = { day, reason, events: all - held, kept: held, bytes };
    await recordAudit(
      client,
      {
        actor: null,
        origin: null,
        action: 'events.expire',
        target: day,
        details: {
          reason,
          events: removed.events,
          kept: removed.kept,
          bytes,
          ...(kept === undefined ? {} : { archived: true }),
        },
      },
      now,
    );
    return removed;
  });
}

/**
 * Delete from `events_other` what no alert holds and arrived more than `days` ago. The id
 * says when: an event from last year uploaded today is kept as long as one from today.
 */
export async function removeOldStrays(pool: Pool, days: number, now: Date): Promise<number> {
  const { rowCount } = await pool.query(
    `DELETE FROM events_other e
      WHERE e.id < $1 AND NOT EXISTS (SELECT 1 FROM alert_events ae WHERE ae.event_id = e.id)`,
    [firstIdOf(now.getTime() - days * DAY_MS)],
  );
  return rowCount ?? 0;
}
