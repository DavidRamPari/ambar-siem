/**
 * What the events of a day that ended add up to, counted once (S53, ARCHITECTURE §8.23): how many
 * each five minutes have, and how many each address and each user. With it the numbers of a month
 * are thirty rows and the events of the two days that are only in part of it, and not ten million.
 *
 * A count that is there is right. Whoever stores, moves or removes events of a day takes its count
 * away in the same transaction (`forgetCounts`), and later it is counted again. Without one the
 * events are read, as those of today are.
 */
import { randomUUID } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import {
  DAY_MS,
  SETTLED_MS,
  changeDays,
  dayName,
  dayTable,
  hasDay,
  readEventDays,
  startOfDay,
  startOfDayNamed,
} from './event-days.js';
import { withTransaction } from './sql.js';

/** As long as the shortest step of a chart. */
export const SLOT_MS = 5 * 60_000;
const SLOTS = DAY_MS / SLOT_MS;

/**
 * Of a day with more addresses than this, or more users, that list is not kept: whoever attacks
 * chooses how many there are, and adding them up would take as long as reading the events.
 */
export const MAX_NAMES = 50_000;

/** The days that ended and are not counted, newest first. */
export async function daysToCount(pool: Pool, now: Date): Promise<number[]> {
  const ended = (await readEventDays(pool))
    .map(({ startMs }) => startMs)
    .filter((startMs) => startMs + DAY_MS + SETTLED_MS <= now.getTime());
  // One that was counted later than now is of a clock that ran ahead: the day had not ended.
  const { rows } = await pool.query<{ day: string }>(
    `SELECT day::text FROM event_day_counts WHERE slots IS NOT NULL AND counted_at <= $1`,
    [now],
  );
  const counted = new Set(rows.map(({ day }) => day));
  return ended.filter((startMs) => !counted.has(dayName(startMs))).reverse();
}

export interface CountedDay {
  day: string;
  events: number;
  /** How many different ones there are; null when they are too many to keep. */
  addresses: number | null;
  users: number | null;
}

/** Counts a day; null when it is gone, or got events meanwhile and has to be counted again. */
export async function countDay(
  pool: Pool,
  startMs: number,
  now: Date,
  maxNames: number = MAX_NAMES,
): Promise<CountedDay | null> {
  const table = dayTable(startMs);
  const day = dayName(startMs);
  const id = randomUUID();
  const there = await changeDays(pool, async (client) => {
    if (!(await hasDay(client, startMs))) return false;
    // Whoever is storing events in it ends first, and whoever comes later finds the row below.
    await client.query(`LOCK TABLE ${table} IN SHARE MODE`);
    await client.query(
      `INSERT INTO event_day_counts (day, id, counted_at) VALUES ($1, $2, $3)
       ON CONFLICT (day) DO UPDATE SET id = excluded.id, counted_at = excluded.counted_at,
         slots = NULL, addresses = false, users = false`,
      [day, id, now],
    );
    await client.query('DELETE FROM event_day_addresses WHERE day = $1', [day]);
    await client.query('DELETE FROM event_day_users WHERE day = $1', [day]);
    return true;
  });
  if (!there) return null;

  return withTransaction(pool, async (client) => {
    const { rows } = await client.query<{ slot: number; events: number }>(
      `SELECT floor(extract(epoch FROM ts - $1::timestamptz) / $2)::int AS slot,
              count(*)::int AS events
         FROM ${table} GROUP BY 1`,
      [new Date(startMs), SLOT_MS / 1000],
    );
    const slots = new Array<number>(SLOTS).fill(0);
    for (const { slot, events } of rows) slots[slot] = events;

    const keep = async (column: 'src_ip' | 'user_name', into: string): Promise<number | null> => {
      const { rows: found } = await client.query<{ names: number }>(
        `WITH named AS MATERIALIZED (
           SELECT ${column} AS name, count(*)::int AS events FROM ${table}
            WHERE ${column} IS NOT NULL GROUP BY 1),
         kept AS (
           INSERT INTO ${into} (day, ${column}, events)
           SELECT $1, name, events FROM named WHERE (SELECT count(*) FROM named) <= $2)
         SELECT count(*)::int AS names FROM named`,
        [day, maxNames],
      );
      const names = found[0]?.names ?? 0;
      return names <= maxNames ? names : null;
    };
    const addresses = await keep('src_ip', 'event_day_addresses');
    const users = await keep('user_name', 'event_day_users');

    const { rowCount } = await client.query(
      `UPDATE event_day_counts SET slots = $3, addresses = $4, users = $5
        WHERE day = $1 AND id = $2`,
      [day, id, slots, addresses !== null, users !== null],
    );
    if (rowCount === 0) throw new DayChanged();
    return { day, events: slots.reduce((sum, events) => sum + events, 0), addresses, users };
  }).catch((err: unknown) => {
    if (err instanceof DayChanged) return null;
    throw err;
  });
}

/** Events of the day were stored while it was counted. */
class DayChanged extends Error {}

/** A day whose events are counted, and whether by address and by user too. */
export interface Counted {
  startMs: number;
  addresses: boolean;
  users: boolean;
}

/** The days between these two moments that are whole there and counted, oldest first. */
export async function countedBetween(
  db: Pool | PoolClient,
  from: Date,
  to: Date,
): Promise<Counted[]> {
  const first = startOfDay(from.getTime() + DAY_MS - 1);
  const end = startOfDay(to.getTime());
  if (first >= end) return [];
  const { rows } = await db.query<{ day: string; addresses: boolean; users: boolean }>(
    `SELECT day::text, addresses, users FROM event_day_counts
      WHERE day >= $1 AND day < $2 AND slots IS NOT NULL ORDER BY day`,
    [dayName(first), dayName(end)],
  );
  return rows.map(({ day, ...lists }) => ({ startMs: startOfDayNamed(day), ...lists }));
}
