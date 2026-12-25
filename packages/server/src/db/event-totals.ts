/**
 * How many events there are in a range, over time and by address and user (ARCHITECTURE §8.23).
 * The days that are whole in it and counted are added up from their counts, and the rest is read
 * from the events. The result is the same with and without counts, and only takes longer.
 */
import type { Pool, PoolClient } from 'pg';
import { SLOT_MS, countedBetween, type Counted } from './day-counts.js';
import { DAY_MS, dayName } from './event-days.js';
import { SqlParams, toCount, withTransaction } from './sql.js';
import { stepOf, toSeries, type SeriesRow, type Steps } from './time-series.js';

type Db = Pool | PoolClient;

/** From one moment to another; `closed` when what happens at the end is of it too. */
export interface Span {
  from: Date;
  to: Date;
  closed: boolean;
}

/** What is left of a span without these days, which are whole in it and in order. */
export function without({ from, to, closed }: Span, days: readonly { startMs: number }[]): Span[] {
  const left: Span[] = [];
  let at = from;
  for (const { startMs } of days) {
    if (startMs > at.getTime()) left.push({ from: at, to: new Date(startMs), closed: false });
    at = new Date(startMs + DAY_MS);
  }
  if (closed || at < to) left.push({ from: at, to, closed });
  return left;
}

/** One query over the events of each span, whose rows go together. */
function ofEvents(
  spans: readonly Span[],
  params: SqlParams,
  select: (where: string) => string,
): string[] {
  return spans.map(({ from, to, closed }) =>
    select(`ts >= ${params.add(from)} AND ts ${closed ? '<=' : '<'} ${params.add(to)}`),
  );
}

const daysIn = (days: readonly Counted[], params: SqlParams) =>
  `day = ANY(${params.add(days.map(({ startMs }) => dayName(startMs)))}::date[])`;

const together = (parts: readonly string[]) => parts.map((sql) => `(${sql})`).join(' UNION ALL ');

async function overTime(db: Db, span: Span, steps: Steps, counted: readonly Counted[]) {
  // A step of a clock that is a minute away from ours is in two of the five minutes counted.
  const days = (steps.utcOffset * 60_000) % SLOT_MS === 0 ? counted : [];
  const params = new SqlParams();
  const slot = `day::timestamp AT TIME ZONE 'UTC' + (place - 1) * ${params.add(SLOT_MS)} * interval '1 millisecond'`;
  const { rows } = await db.query<SeriesRow>(
    `SELECT t, sum(events) AS count FROM (${together([
      `SELECT ${stepOf(slot, steps, params)} AS t, events
         FROM event_day_counts, unnest(slots) WITH ORDINALITY AS slot (events, place)
        WHERE ${daysIn(days, params)} AND events > 0`,
      ...ofEvents(
        without(span, days),
        params,
        (where) =>
          `SELECT ${stepOf('ts', steps, params)} AS t, count(*) AS events
             FROM events WHERE ${where} GROUP BY 1`,
      ),
    ])}) counted GROUP BY 1 ORDER BY 1`,
    params.values,
  );
  return toSeries(rows);
}

const LISTS = {
  addresses: { table: 'event_day_addresses', column: 'src_ip', name: 'host(src_ip)' },
  users: { table: 'event_day_users', column: 'user_name', name: 'user_name' },
} as const;

/** The addresses or the users of most events. */
async function most(
  db: Db,
  span: Span,
  list: keyof typeof LISTS,
  counted: readonly Counted[],
  limit: number,
) {
  const { table, column, name } = LISTS[list];
  const days = counted.filter((day) => day[list]);
  const params = new SqlParams();
  const { rows } = await db.query<{ name: string; count: string }>(
    `SELECT ${name} AS name, sum(events) AS count FROM (${together([
      `SELECT ${column}, events FROM ${table} WHERE ${daysIn(days, params)}`,
      ...ofEvents(
        without(span, days),
        params,
        (where) =>
          `SELECT ${column}, count(*) AS events
             FROM events WHERE ${where} AND ${column} IS NOT NULL GROUP BY 1`,
      ),
    ])}) counted GROUP BY ${column} ORDER BY sum(events) DESC, ${column} LIMIT ${params.add(limit)}`,
    params.values,
  );
  return rows.map((row) => ({ name: row.name, count: toCount(row.count) }));
}

export interface EventTotals {
  total: number;
  overTime: { t: string; count: number }[];
  addresses: { name: string; count: number }[];
  users: { name: string; count: number }[];
}

export async function eventTotals(
  pool: Pool,
  range: { from: Date; to: Date },
  steps: Steps,
  limit: number,
): Promise<EventTotals> {
  const span: Span = { ...range, closed: true };
  const totals = ([series, addresses, users]: [
    Awaited<ReturnType<typeof overTime>>,
    Awaited<ReturnType<typeof most>>,
    Awaited<ReturnType<typeof most>>,
  ]): EventTotals => ({
    total: series.reduce((sum, { count }) => sum + count, 0),
    overTime: series,
    addresses,
    users,
  });
  if ((await countedBetween(pool, range.from, range.to)).length === 0) {
    return totals(
      await Promise.all([
        overTime(pool, span, steps, []),
        most(pool, span, 'addresses', [], limit),
        most(pool, span, 'users', [], limit),
      ]),
    );
  }
  // All in one moment, so that no day changes between knowing that it is counted and adding it.
  return withTransaction(pool, async (client) => {
    await client.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY');
    const days = await countedBetween(client, range.from, range.to);
    return totals([
      await overTime(client, span, steps, days),
      await most(client, span, 'addresses', days, limit),
      await most(client, span, 'users', days, limit),
    ]);
  });
}

/** How many events are from one moment to another, the last one left out. */
export async function countEvents(client: PoolClient, from: Date, to: Date): Promise<number> {
  const days = await countedBetween(client, from, to);
  const params = new SqlParams();
  const { rows } = await client.query<{ events: string }>(
    `SELECT coalesce(sum(events), 0) AS events FROM (${together([
      `SELECT events FROM event_day_counts, unnest(slots) AS events WHERE ${daysIn(days, params)}`,
      ...ofEvents(
        without({ from, to, closed: false }, days),
        params,
        (where) => `SELECT count(*) AS events FROM events WHERE ${where}`,
      ),
    ])}) counted`,
    params.values,
  );
  return toCount(rows[0]?.events);
}
