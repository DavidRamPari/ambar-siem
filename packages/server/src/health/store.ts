/** What Ámbar wrote down of itself each minute (S46, ARCHITECTURE §8.17). */
import {
  DEFAULT_TENANT_ID,
  STATUS_BUCKET_MINUTES,
  STATUS_DAYS,
  STATUS_HOURS,
  type Status,
} from '@centinela/shared';
import type { Pool } from 'pg';
import { toCount } from '../db/sql.js';
import type { StreamKind } from '../pipeline/types.js';
import { DEVICE_KEY, ENV_TOKEN } from './room.js';
import type { Copies, CopyRow, StreamCount } from './signs.js';

export interface Sample {
  at: Date;
  events: number;
  rejected: number;
  refused: number;
  busyMs: number;
  evaluated: number;
  rulesMs: number;
  longestWaitMs: number | null;
  waiting: number;
  heldAlerts: number;
  databaseBytes: number;
  disk: { free: number; total: number } | null;
  memoryBytes: number;
  /** What was wrong (signs.ts). */
  signs: readonly string[];
}

/** Days that a sample is kept: those that the page shows, and some more. */
const KEEP_SAMPLES_DAYS = STATUS_DAYS + 5;

/** The disk that the database takes, with its indexes. */
export async function databaseBytes(pool: Pool): Promise<number> {
  const { rows } = await pool.query<{ bytes: string }>(
    'SELECT pg_database_size(current_database()) AS bytes',
  );
  return toCount(rows[0]?.bytes);
}

export async function insertSample(pool: Pool, sample: Sample): Promise<void> {
  await pool.query(
    `INSERT INTO health_samples (at, events, rejected, refused, busy_ms, evaluated, rules_ms,
                                 longest_wait_ms, waiting, held_alerts, database_bytes, disk_free,
                                 disk_total, memory_bytes, signs)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
     ON CONFLICT (at) DO NOTHING`,
    [
      sample.at,
      sample.events,
      sample.rejected,
      sample.refused,
      Math.round(sample.busyMs),
      sample.evaluated,
      Math.round(sample.rulesMs),
      sample.longestWaitMs === null ? null : Math.max(0, Math.round(sample.longestWaitMs)),
      sample.waiting,
      sample.heldAlerts,
      sample.databaseBytes,
      sample.disk?.free ?? null,
      sample.disk?.total ?? null,
      sample.memoryBytes,
      sample.signs,
    ],
  );
}

/** The old ones go, and those that a clock that was wrong left in the future. */
export async function forgetSamples(pool: Pool, now: Date): Promise<void> {
  await pool.query(
    `DELETE FROM health_samples
      WHERE at < $1::timestamptz - make_interval(days => $2)
         OR at > $1::timestamptz + interval '1 day'`,
    [now, KEEP_SAMPLES_DAYS],
  );
}

export interface SignSince {
  sign: string;
  since: Date;
}

/** A minute without it does not end what is wrong: a disk can be about to fill for days. */
const OVER_AFTER_MINUTES = 60;

/**
 * What is wrong in the newest sample, and since when. Nothing when there is no sample of the last
 * five minutes: nobody is looking.
 */
export async function signsNow(pool: Pool, now: Date): Promise<SignSince[]> {
  const { rows } = await pool.query<SignSince>(
    `WITH newest AS (SELECT at, signs FROM health_samples WHERE at <= $1 ORDER BY at DESC LIMIT 1)
     SELECT sign, (
              SELECT max(at) FROM (
                SELECT at, lag(at) OVER (ORDER BY at) AS before
                  FROM health_samples WHERE signs <> '{}' AND signs @> ARRAY[sign] AND at <= $1
              ) seen WHERE before IS NULL OR at - before > make_interval(mins => $2)
            ) AS since
       FROM newest, unnest(newest.signs) AS sign
      WHERE newest.at > $1::timestamptz - interval '5 minutes'
      ORDER BY sign`,
    [now, OVER_AFTER_MINUTES],
  );
  return rows;
}

/** Bytes that the database grew each day, of the last week; null with less than a day of it. */
export async function growthPerDay(pool: Pool, now: Date): Promise<number | null> {
  const end = (order: 'ASC' | 'DESC') => `(
    SELECT at, database_bytes AS bytes FROM health_samples
     WHERE at > $1::timestamptz - interval '7 days' AND at <= $1 ORDER BY at ${order} LIMIT 1)`;
  const { rows } = await pool.query<{ per_day: number }>(
    `SELECT round((b.bytes - a.bytes) / (extract(epoch FROM b.at - a.at) / 86400))::float8 AS per_day
       FROM ${end('ASC')} a, ${end('DESC')} b
      WHERE b.at - a.at >= interval '1 day'`,
    [now],
  );
  return rows[0]?.per_day ?? null;
}

/** What every stream of those who send by themselves has counted: neither files nor commands. */
export async function streamCounts(pool: Pool): Promise<StreamCount[]> {
  const { rows } = await pool.query<{
    id: string;
    kind: StreamKind;
    host: string;
    source: string;
    accepted: string;
    rejected: string;
  }>(
    `SELECT id, kind, host, source, accepted, rejected FROM ingest_streams
      WHERE tenant_id = $1 AND kind NOT IN ('upload', 'cli')`,
    [DEFAULT_TENANT_ID],
  );
  return rows.map(({ accepted, rejected, ...stream }) => ({
    ...stream,
    accepted: toCount(accepted),
    rejected: toCount(rejected),
  }));
}

export interface History {
  /** Of the last 24 hours. */
  events: number;
  rejected: number;
  /** The part of the last hour in which it was taking something in. */
  busy: number | null;
  /** Events in a minute, of the last five, and the longest that one waited for the rules. */
  perMinute: number;
  delayMs: number | null;
  hours: Status['hours'];
  days: Status['days'];
}

/** What the page shows of the past. */
export async function readHistory(pool: Pool, now: Date): Promise<History> {
  const { rows: hours } = await pool.query<{ at: Date; events: string; delay_ms: number | null }>(
    `SELECT date_bin(make_interval(mins => $2), at, 'epoch') AS at, sum(events) AS events,
            max(longest_wait_ms) AS delay_ms
       FROM health_samples WHERE at > $1::timestamptz - make_interval(hours => $3) AND at <= $1
      GROUP BY 1 ORDER BY 1`,
    [now, STATUS_BUCKET_MINUTES, STATUS_HOURS],
  );
  // One row of each day by the index, and not the tens of thousands that they have.
  const { rows: days } = await pool.query<{ day: string; bytes: string }>(
    `SELECT to_char(day, 'YYYY-MM-DD') AS day, last.bytes
       FROM (SELECT date_trunc('day', $1::timestamptz AT TIME ZONE 'UTC') AS today) t,
            generate_series(today - make_interval(days => $2 - 1), today, interval '1 day') AS day,
            LATERAL (
              SELECT database_bytes AS bytes FROM health_samples
               WHERE at >= day AT TIME ZONE 'UTC'
                 AND at < (day + interval '1 day') AT TIME ZONE 'UTC' AND at <= $1
               ORDER BY at DESC LIMIT 1
            ) last
      ORDER BY 1`,
    [now, STATUS_DAYS],
  );
  const { rows: sums } = await pool.query<{
    events: string | null;
    rejected: string | null;
    busy: number | null;
    per_minute: number | null;
    delay_ms: number | null;
  }>(
    `SELECT sum(events) AS events, sum(rejected) AS rejected,
            (sum(busy_ms) FILTER (WHERE at > $1::timestamptz - interval '1 hour')
              / nullif(count(*) FILTER (WHERE at > $1::timestamptz - interval '1 hour'), 0)
              / 60000.0)::float8 AS busy,
            avg(events) FILTER (WHERE at > $1::timestamptz - interval '5 minutes')::float8 AS per_minute,
            max(longest_wait_ms) FILTER (WHERE at > $1::timestamptz - interval '5 minutes') AS delay_ms
       FROM health_samples WHERE at > $1::timestamptz - make_interval(hours => $2) AND at <= $1`,
    [now, STATUS_HOURS],
  );
  const [sum] = sums;
  return {
    events: toCount(sum?.events ?? undefined),
    rejected: toCount(sum?.rejected ?? undefined),
    // One that ended in this minute may have begun in the one before.
    busy: typeof sum?.busy === 'number' ? Math.min(1, sum.busy) : null,
    perMinute: sum?.per_minute ?? 0,
    delayMs: sum?.delay_ms ?? null,
    hours: hours.map(({ at, events, delay_ms: delayMs }) => ({
      at: at.toISOString(),
      events: toCount(events),
      delayMs,
    })),
    days: days.map(({ day, bytes }) => ({ day, bytes: toCount(bytes) })),
  };
}

type StepsDone = Omit<Status['steps'], 'retention'>;

/** What was done of what there is to do after installing it (S43). */
export async function stepsDone(pool: Pool): Promise<StepsDone> {
  const { rows } = await pool.query<StepsDone>(
    `SELECT EXISTS (SELECT 1 FROM ingest_streams
                     WHERE tenant_id = $1 AND kind <> 'upload' AND accepted > 0) AS host,
            EXISTS (SELECT 1 FROM destinations
                     WHERE tenant_id = $1 AND enabled AND worked_at IS NOT NULL) AS notices,
            EXISTS (SELECT 1 FROM destinations
                     WHERE tenant_id = $1 AND enabled) AS "noticesAdded",
            (SELECT count(*) > 1 FROM accounts
              WHERE tenant_id = $1 AND disabled_at IS NULL) AS people`,
    [DEFAULT_TENANT_ID],
  );
  return rows[0] ?? { host: false, notices: false, noticesAdded: false, people: false };
}

/** The last copy that somebody tried to take, and the last one that was good (S45). */
export async function lastCopies(pool: Pool): Promise<Copies> {
  const read = async (which: string): Promise<CopyRow | null> => {
    const { rows } = await pool.query<{
      at: Date;
      problem: CopyRow['problem'];
      events: string;
      bytes: string;
    }>(
      `SELECT started_at AS at, problem, events, bytes FROM backups
        WHERE ${which} ORDER BY started_at DESC LIMIT 1`,
    );
    const [row] = rows;
    if (row === undefined) return null;
    return { ...row, events: toCount(row.events), bytes: toCount(row.bytes) };
  };
  return { last: await read('true'), good: await read('problem IS NULL') };
}

/**
 * What the tokens with these ids are called, in the order of their names: `INGEST_TOKEN` as it is,
 * and a device by its name.
 */
export async function labelsOfTokens(pool: Pool, tokens: readonly string[]): Promise<string[]> {
  if (tokens.length === 0) return [];
  const { rows } = await pool.query<{ label: string }>(
    'SELECT label FROM ingest_tokens WHERE id::text = ANY($1::text[])',
    [tokens],
  );
  const names = [
    ...rows.map(({ label }) => label),
    ...tokens.filter((one) => one === ENV_TOKEN),
    ...tokens
      .filter((one) => one.startsWith(DEVICE_KEY))
      .map((one) => one.slice(DEVICE_KEY.length)),
  ];
  return names.sort((a, b) => a.localeCompare(b, 'en'));
}

/** When the last event arrived, whoever sent it. */
export async function lastArrival(pool: Pool): Promise<Date | null> {
  const { rows } = await pool.query<{ at: Date | null }>(
    'SELECT max(last_seen_at) AS at FROM ingest_streams WHERE accepted > 0',
  );
  return rows[0]?.at ?? null;
}
