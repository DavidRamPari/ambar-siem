/**
 * The stored events that have something of a list (S27, ARCHITECTURE §5.13), found without
 * reading them all: first the different values that the events of a day have, which are few, and
 * then the events with the ones that a list has.
 */
import { THREAT_FIELDS, type NormalizedEvent, type SourceType } from '@centinela/shared';
import type { Pool } from 'pg';
import { saysLessThan, VALUE_FIELDS } from '../indicators/values.js';
import { DAY_MS, readEventDays, startOfDay } from './event-days.js';
import { fieldValueSql } from './event-field-sql.js';
import { EVENT_COLUMNS, eventFromRow, type EventRow } from './rows.js';
import { queryUntil, SqlParams, toCount, withTransaction } from './sql.js';

/** What the events of a day say: a field and one of its values. */
export interface DayValue {
  readonly field: string;
  readonly value: string;
}

/**
 * The sources whose events can have one of `VALUE_FIELDS`. The others only have who asked.
 * Sysmon for Linux arrives as `sysmon_linux` from a file and as `journald` from the journal. A
 * source that is missing here is compared when it arrives and never looked for afterwards: a test
 * goes over every kind of log that there is and fails when one of them is.
 */
export const SOURCES_WITH_VALUES: readonly SourceType[] = [
  'sysmon',
  'windows_event',
  'sysmon_linux',
  'journald',
  'fortigate',
  'mikrotik',
];
/** The address of who asked, which is a column of the table. */
const SOURCE_IP = 'source.ip';

const VALUES_AT_ONCE = 5_000;
const EVENTS_AT_ONCE = 200;
/** The longest that PostgreSQL may take with a day. */
const DAY_LIMIT_MS = 5 * 60 * 1000;

/** The days that have events, the newest first, by their first millisecond. */
export async function daysWithEvents(pool: Pool): Promise<number[]> {
  const days = new Set((await readEventDays(pool)).map(({ startMs }) => startMs));
  const { rows } = await pool.query<{ day: Date }>(
    `SELECT DISTINCT date_trunc('day', ts, 'UTC') AS day FROM events_other`,
  );
  for (const { day } of rows) days.add(startOfDay(day.getTime()));
  return [...days].sort((a, b) => b - a);
}

/** Events of a day; `$1` and `$2` are its limits. */
const OF_DAY = 'e.ts >= $1 AND e.ts < $2';
const UNMARKED = `e.fields->>'${THREAT_FIELDS.value}' IS NULL`;
/** Whether nothing was found in the event yet, or only something that says less than these. */
const canSay = (less: string) =>
  `(${UNMARKED} OR e.fields->>'${THREAT_FIELDS.field}' = ANY(${less}))`;

const limitsOf = (dayMs: number): SqlParams => {
  const params = new SqlParams();
  params.add(new Date(dayMs));
  params.add(new Date(dayMs + DAY_MS));
  return params;
};

/** Reads what a statement gives some rows at a time, inside a transaction of its own. */
async function readThrough<R extends object>(
  pool: Pool,
  signal: AbortSignal,
  sql: string,
  values: unknown[],
  size: number,
  onRows: (rows: R[]) => Promise<boolean> | boolean,
): Promise<void> {
  await withTransaction(pool, async (client) => {
    const { rows } = await client.query<{ pid: number }>(
      `SELECT pg_backend_pid() AS pid, set_config('statement_timeout', $1, true),
              set_config('cursor_tuple_fraction', '1', true)`,
      [String(DAY_LIMIT_MS)],
    );
    const backend = { client, pid: rows[0]?.pid };
    await queryUntil(pool, backend, signal, `DECLARE found NO SCROLL CURSOR FOR ${sql}`, values);
    for (;;) {
      signal.throwIfAborted();
      const page = await queryUntil<R>(pool, backend, signal, `FETCH ${size} FROM found`);
      const more = page.rows.length > 0 ? await onRows(page.rows) : false;
      if (!more || page.rows.length < size) return;
    }
  });
}

/**
 * Hands over the different values that the events of a day have, some at a time. Answers how
 * many events there were.
 */
export async function readDayValues(
  pool: Pool,
  dayMs: number,
  signal: AbortSignal,
  onValues: (values: DayValue[]) => void,
): Promise<number> {
  const params = limitsOf(dayMs);
  const { rows } = await pool.query<{ n: string }>(
    'SELECT count(*) AS n FROM events e WHERE e.ts >= $1 AND e.ts < $2',
    params.values,
  );
  const events = toCount(rows[0]?.n);
  if (events === 0) return 0;
  const said = VALUE_FIELDS.map((field) => {
    const less = params.add(saysLessThan(field));
    return `(${params.add(field)}::text, ${fieldValueSql(field, params)}, ${less}::text[])`;
  });
  const sources = params.add(SOURCES_WITH_VALUES);
  const sql = `
    SELECT '${SOURCE_IP}' AS field, host(s.src_ip) AS value
      FROM (SELECT DISTINCT e.src_ip FROM events e
             WHERE ${OF_DAY} AND ${UNMARKED} AND e.src_ip IS NOT NULL) s
    UNION ALL
    SELECT DISTINCT v.field, v.value
      FROM events e CROSS JOIN LATERAL (VALUES ${said.join(', ')}) AS v(field, value, less)
     WHERE ${OF_DAY} AND e.source = ANY(${sources}) AND v.value <> '' AND ${canSay('v.less')}`;
  await readThrough<DayValue>(pool, signal, sql, params.values, VALUES_AT_ONCE, (values) => {
    onValues(values);
    return true;
  });
  return events;
}

/**
 * Hands over the events of a day that have one of the values, the newest first. `onEvents`
 * answers whether it wants more.
 */
export async function readEventsWith(
  pool: Pool,
  dayMs: number,
  values: readonly DayValue[],
  signal: AbortSignal,
  onEvents: (events: NormalizedEvent[]) => Promise<boolean>,
): Promise<void> {
  if (values.length === 0) return;
  const params = limitsOf(dayMs);
  const byField = new Map<string, string[]>();
  for (const { field, value } of values) {
    const those = byField.get(field) ?? [];
    those.push(value);
    byField.set(field, those);
  }
  const conditions = [...byField].map(([field, those]) => {
    const wanted = params.add(those);
    return field === SOURCE_IP
      ? `(${UNMARKED} AND e.src_ip = ANY(${wanted}::inet[]))`
      : `(e.source = ANY(${params.add(SOURCES_WITH_VALUES)})
          AND ${fieldValueSql(field, params)} = ANY(${wanted}::text[])
          AND ${canSay(`${params.add(saysLessThan(field))}::text[]`)})`;
  });
  const sql = `SELECT ${EVENT_COLUMNS} FROM events e
    WHERE ${OF_DAY} AND (${conditions.join(' OR ')}) ORDER BY e.ts DESC, e.id DESC`;
  await readThrough<EventRow>(pool, signal, sql, params.values, EVENTS_AT_ONCE, (rows) =>
    onEvents(rows.map(eventFromRow)),
  );
}

/** Writes in stored events of a day what was found in them, as in one that has just arrived. */
export async function markStoredEvents(
  pool: Pool,
  dayMs: number,
  events: ReadonlyArray<Pick<NormalizedEvent, 'id' | 'fields'>>,
): Promise<void> {
  if (events.length === 0) return;
  const marks = events.map(({ fields }) =>
    JSON.stringify(
      Object.fromEntries(
        Object.values(THREAT_FIELDS).flatMap((field) => {
          const value = fields[field];
          return value === undefined ? [] : [[field, value]];
        }),
      ),
    ),
  );
  await pool.query(
    `UPDATE events e SET fields = e.fields || m.said::jsonb
       FROM unnest($3::uuid[], $4::text[]) AS m(id, said)
      WHERE e.id = m.id AND e.ts >= $1 AND e.ts < $2`,
    [...limitsOf(dayMs).values, events.map(({ id }) => id), marks],
  );
}
