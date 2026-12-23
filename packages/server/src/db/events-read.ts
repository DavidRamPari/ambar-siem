/**
 * Event queries for `GET /api/events` and `GET /api/events/:id` (ARCHITECTURE §9):
 * filters on the indexed columns, the search language (§8.7), keyset pagination newest
 * first by `(ts, id)`.
 */
import {
  MAX_SEARCH_LENGTH,
  type EventHistogram,
  type EventValues,
  type FieldValues,
  type NormalizedEvent,
  type Outcome,
  type Page,
  type Search,
  type SourceType,
} from '@centinela/shared';
import type { Pool } from 'pg';
import { encodeCursor, type KeysetPosition } from './cursor.js';
import { DAY_MS } from './event-days.js';
import { EVENT_COLUMNS, eventFromRow, type EventRow } from './rows.js';
import type { Reader } from './search-reader.js';
import { columnConditions, searchConditions, searchValueSql } from './search-sql.js';
import { SqlParams, toCount, whereClause } from './sql.js';
import { stepOf, toSeries, type SeriesRow, type Steps } from './time-series.js';

export interface TimeRange {
  from: Date;
  to: Date;
}

/** What is asked of the events of a period. */
export interface EventConditions extends TimeRange {
  source?: SourceType | undefined;
  /** Case-insensitive. */
  host?: string | undefined;
  user?: string | undefined;
  /** A valid IPv4 or IPv6 address (validated by the caller). */
  ip?: string | undefined;
  action?: string | undefined;
  outcome?: Outcome | undefined;
  /** What was asked for in the search language, already parsed. */
  search?: Search | undefined;
}

export interface EventFilter extends EventConditions {
  after?: KeysetPosition | undefined;
  limit: number;
}

function eventConditions(filter: EventConditions, params: SqlParams): string[] {
  const conditions = [`e.ts >= ${params.add(filter.from)}`, `e.ts <= ${params.add(filter.to)}`];
  for (const name of ['source', 'host', 'action', 'outcome'] as const) {
    const value = filter[name];
    if (value) conditions.push(...columnConditions(name, value, params));
  }
  if (filter.user) conditions.push(`e.user_name = ${params.add(filter.user)}`);
  if (filter.ip) conditions.push(`e.src_ip = ${params.add(filter.ip)}::inet`);
  if (filter.search) conditions.push(...searchConditions(filter.search, params));
  return conditions;
}

export async function listEvents(db: Reader, filter: EventFilter): Promise<Page<NormalizedEvent>> {
  const params = new SqlParams();
  const conditions = eventConditions(filter, params);
  if (filter.after) {
    conditions.push(
      `(e.ts, e.id) < (${params.add(filter.after.ts)}::timestamptz, ${params.add(filter.after.id)}::uuid)`,
    );
  }
  // One extra row tells whether another page exists.
  const { rows } = await db.query<EventRow>(
    `SELECT ${EVENT_COLUMNS} FROM events e ${whereClause(conditions)}
      ORDER BY e.ts DESC, e.id DESC LIMIT ${params.add(filter.limit + 1)}`,
    params.values,
  );
  const items = rows.slice(0, filter.limit).map(eventFromRow);
  const last = items[items.length - 1];
  return {
    items,
    nextCursor: rows.length > filter.limit && last ? encodeCursor(last) : null,
  };
}

/** The most events that are counted to say how frequent a value is: the newest ones. */
export const MAX_COUNTED_EVENTS = 100_000;

/** The most frequent values of some fields among the events that a search finds. */
export async function frequentValues(
  db: Reader,
  fields: readonly string[],
  filter: EventConditions,
  limit: number,
  most: number = MAX_COUNTED_EVENTS,
): Promise<EventValues> {
  const params = new SqlParams();
  const values = fields.map((field, n) => `${searchValueSql(field, params)} AS v${n}`);
  const each = fields.map((_, n) => `(${n}, found.v${n})`);
  const { rows } = await db.query<{
    field: number;
    value: string | null;
    events: string;
    different: string;
    with_field: string | null;
    looked_at: string;
  }>(
    `WITH found AS (
       SELECT ${values.join(', ')} FROM events e ${whereClause(eventConditions(filter, params))}
        ORDER BY e.ts DESC, e.id DESC LIMIT ${params.add(most + 1)}
     ), counted AS (
       SELECT f.field, f.value, count(*) AS events
         FROM found CROSS JOIN LATERAL (VALUES ${each.join(', ')}) AS f(field, value)
        GROUP BY f.field, f.value
     ), placed AS (
       SELECT field, value, events,
              count(value) OVER one AS different,
              sum(events) FILTER (WHERE value IS NOT NULL) OVER one AS with_field,
              sum(events) OVER one AS looked_at,
              row_number() OVER (PARTITION BY field
                                 ORDER BY value IS NULL, events DESC, value COLLATE "C") AS place
         FROM counted WINDOW one AS (PARTITION BY field)
     )
     SELECT field, left(value, ${MAX_SEARCH_LENGTH + 1}) AS value, events, different, with_field,
            looked_at
       FROM placed WHERE place <= ${params.add(limit)} ORDER BY field, place`,
    params.values,
  );
  const lookedAt = toCount(rows[0]?.looked_at);
  return {
    events: Math.min(lookedAt, most),
    complete: lookedAt <= most,
    fields: fields.map((field, n): FieldValues => {
      const own = rows.filter((row) => row.field === n);
      return {
        field,
        events: Math.min(toCount(own[0]?.with_field), most),
        different: toCount(own[0]?.different),
        values: own.flatMap((row) =>
          row.value === null ? [] : [{ value: row.value, events: toCount(row.events) }],
        ),
      };
    }),
  };
}

/** How many events a search finds, and when they were. */
export async function eventHistogram(
  db: Reader,
  filter: EventConditions,
  steps: Steps,
): Promise<EventHistogram> {
  const params = new SqlParams();
  const { rows } = await db.query<SeriesRow>(
    `SELECT ${stepOf('e.ts', steps, params)} AS t, count(*) AS count
       FROM events e ${whereClause(eventConditions(filter, params))} GROUP BY 1 ORDER BY 1`,
    params.values,
  );
  const overTime = toSeries(rows);
  return { events: overTime.reduce((sum, { count }) => sum + count, 0), overTime };
}

/** How many events a search finds, counting `most` at most. */
export async function countEvents(
  db: Reader,
  filter: EventConditions,
  most: number,
): Promise<number> {
  const params = new SqlParams();
  const { rows } = await db.query<{ n: string }>(
    `SELECT count(*) AS n FROM (
       SELECT FROM events e ${whereClause(eventConditions(filter, params))}
        LIMIT ${params.add(most)}) AS found`,
    params.values,
  );
  return toCount(rows[0]?.n);
}

export async function getEvent(pool: Pool, id: string): Promise<NormalizedEvent | undefined> {
  const { rows } = await pool.query<EventRow>(
    `SELECT ${EVENT_COLUMNS} FROM events e WHERE e.id = $1`,
    [id],
  );
  const row = rows[0];
  return row === undefined ? undefined : eventFromRow(row);
}

/**
 * These events, those that are still stored. An id does not say the day of its event, so
 * each comes with its time and PostgreSQL goes straight to it.
 */
export async function eventsAt(
  pool: Pool,
  places: readonly { readonly t: string; readonly eventId: string }[],
): Promise<NormalizedEvent[]> {
  if (places.length === 0) return [];
  const { rows } = await pool.query<EventRow>(
    `SELECT ${EVENT_COLUMNS} FROM unnest($1::timestamptz[], $2::uuid[]) AS place (ts, id)
       JOIN events e ON e.ts = place.ts AND e.id = place.id`,
    [places.map(({ t }) => t), places.map(({ eventId }) => eventId)],
  );
  return rows.map(eventFromRow);
}

/**
 * How far from an alert's first and last times its events are looked for. None happened
 * before the first, and one can be dated after the last by as much as the pipeline accepts,
 * a week at most (`MAX_FUTURE_SKEW_SECONDS`). A day more on each side costs nothing.
 */
const BEFORE_ALERT_MS = DAY_MS;
const AFTER_ALERT_MS = 8 * DAY_MS;

/** The events linked to each of these alerts, in no order. An alert without any is not there. */
export async function eventsOfAlerts(
  pool: Pool,
  alertIds: readonly string[],
): Promise<Map<string, NormalizedEvent[]>> {
  // The ids as an array, and not a join, so PostgreSQL looks each one up in the few days that
  // an alert can have instead of reading all that happened in them.
  const { rows } = await pool.query<EventRow & { alert_id: string }>(
    `SELECT a.id AS alert_id, linked.*
       FROM alerts a
      CROSS JOIN LATERAL (
        SELECT ${EVENT_COLUMNS} FROM events e
         WHERE e.id = ANY(ARRAY(
                 SELECT ae.event_id FROM alert_events ae WHERE ae.alert_id = a.id
               ))
           AND e.ts >= a.first_seen - $2 * interval '1 millisecond'
           AND e.ts <= a.last_seen + $3 * interval '1 millisecond'
      ) AS linked
      WHERE a.id = ANY($1::uuid[])`,
    [alertIds, BEFORE_ALERT_MS, AFTER_ALERT_MS],
  );
  const found = new Map<string, NormalizedEvent[]>();
  for (const row of rows) {
    const events = found.get(row.alert_id);
    if (events) events.push(eventFromRow(row));
    else found.set(row.alert_id, [eventFromRow(row)]);
  }
  return found;
}

/** Events linked to an alert, oldest first (the alert timeline). */
export async function eventsForAlert(
  pool: Pool,
  alertId: string,
  limit: number,
): Promise<NormalizedEvent[]> {
  const { rows: links } = await pool.query<{ event_id: string; first_seen: Date; last_seen: Date }>(
    `SELECT ae.event_id, a.first_seen, a.last_seen
       FROM alert_events ae JOIN alerts a ON a.id = ae.alert_id
      WHERE ae.alert_id = $1`,
    [alertId],
  );
  const [alert] = links;
  if (alert === undefined) return [];
  // An id does not say its event's day. With the times PostgreSQL reads a few days, not all.
  const { rows } = await pool.query<EventRow>(
    `SELECT ${EVENT_COLUMNS} FROM events e
      WHERE e.id = ANY($1::uuid[]) AND e.ts >= $2 AND e.ts <= $3
      ORDER BY e.ts, e.id
      LIMIT $4`,
    [
      links.map((link) => link.event_id),
      new Date(alert.first_seen.getTime() - BEFORE_ALERT_MS),
      new Date(alert.last_seen.getTime() + AFTER_ALERT_MS),
      limit,
    ],
  );
  return rows.map(eventFromRow);
}
