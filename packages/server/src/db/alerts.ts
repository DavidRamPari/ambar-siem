/**
 * Alert queries and triage for `GET/PATCH /api/alerts...` (ARCHITECTURE §7, §9). Lists
 * are newest first, or the most severe first and of those the newest (S54). When an alert counts
 * is in `alert-time.ts`.
 */
import {
  LEVELS,
  type Alert,
  type AlertHistogram,
  type AlertOrder,
  type AlertStatus,
  type Level,
  type Page,
  type Resolution,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { alertsIn } from './alert-time.js';
import { encodeCursor, type KeysetPosition } from './cursor.js';
import type { TimeRange } from './events-read.js';
import { ALERT_COLUMNS, alertFromRow, type AlertRow } from './rows.js';
import { levelWeightSql, SqlParams, toCount, whereClause } from './sql.js';
import { stepOf, toSeries, type SeriesRow, type Steps } from './time-series.js';

/** Which alerts. */
export interface AlertConditions extends TimeRange {
  status?: AlertStatus[] | undefined;
  level?: Level[] | undefined;
  ruleId?: string | undefined;
  /** Exact technique id. */
  technique?: string | undefined;
  /** Case-insensitive. */
  host?: string | undefined;
  /** Matches the alert's entities. */
  ip?: string | undefined;
  user?: string | undefined;
}

export interface AlertFilter extends AlertConditions {
  /** `recent` when it does not say. */
  sort?: AlertOrder | undefined;
  /** Of a list in the same order. */
  after?: KeysetPosition | undefined;
  limit: number;
}

/** What an alert has to be to be in the list, and when it is in it. */
function conditionsOf(filter: AlertConditions, params: SqlParams) {
  const { condition, at } = alertsIn(filter, params);
  const conditions = [condition];
  if (filter.status) conditions.push(`a.status = ANY(${params.add(filter.status)}::text[])`);
  if (filter.level) conditions.push(`a.level = ANY(${params.add(filter.level)}::text[])`);
  if (filter.ruleId) conditions.push(`a.rule_id = ${params.add(filter.ruleId)}`);
  if (filter.technique) {
    conditions.push(`a.techniques @> ARRAY[${params.add(filter.technique)}]::text[]`);
  }
  if (filter.host) conditions.push(`lower(a.host) = lower(${params.add(filter.host)})`);
  if (filter.ip) conditions.push(`a.entities -> 'ips' ? ${params.add(filter.ip)}`);
  if (filter.user) conditions.push(`a.entities -> 'users' ? ${params.add(filter.user)}`);
  return { conditions, at };
}

/** How many there are and when, over a list with the same conditions (S54). */
export async function alertHistogram(
  pool: Pool,
  filter: AlertConditions,
  steps: Steps,
): Promise<AlertHistogram> {
  const params = new SqlParams();
  const { conditions, at } = conditionsOf(filter, params);
  const { rows } = await pool.query<SeriesRow>(
    `SELECT ${stepOf(at, steps, params)} AS t, count(*) AS count FROM alerts a
     ${whereClause(conditions)} GROUP BY 1 ORDER BY 1`,
    params.values,
  );
  const overTime = toSeries(rows);
  return { alerts: overTime.reduce((sum, { count }) => sum + count, 0), overTime };
}

export async function listAlerts(pool: Pool, filter: AlertFilter): Promise<Page<Alert>> {
  const params = new SqlParams();
  const { conditions, at } = conditionsOf(filter, params);
  const severe = filter.sort === 'severity';
  const keys = [...(severe ? [levelWeightSql('a.level')] : []), at, 'a.id'];
  if (filter.after) {
    const { ts, id, weight: last = 0 } = filter.after;
    const after = [`${params.add(ts)}::timestamptz`, `${params.add(id)}::uuid`];
    if (severe) after.unshift(`${params.add(last)}::int`);
    conditions.push(`(${keys.join(', ')}) < (${after.join(', ')})`);
  }
  const order = keys.map((key) => `${key} DESC`).join(', ');
  const { rows } = await pool.query<AlertRow & { at: Date }>(
    `SELECT ${ALERT_COLUMNS}, ${at} AS at FROM alerts a ${whereClause(conditions)}
      ORDER BY ${order} LIMIT ${params.add(filter.limit + 1)}`,
    params.values,
  );
  const page = rows.slice(0, filter.limit);
  const items = page.map(alertFromRow);
  const [last, lastRow] = [items.at(-1), page.at(-1)];
  if (rows.length <= filter.limit || last === undefined || lastRow === undefined) {
    return { items, nextCursor: null };
  }
  const position = { ts: lastRow.at.toISOString(), id: last.id };
  return {
    items,
    nextCursor: encodeCursor(
      severe ? { ...position, weight: LEVELS.indexOf(last.level) + 1 } : position,
    ),
  };
}

export async function getAlert(pool: Pool, id: string): Promise<Alert | undefined> {
  const { rows } = await pool.query<AlertRow>(
    `SELECT ${ALERT_COLUMNS} FROM alerts a WHERE a.id = $1`,
    [id],
  );
  const row = rows[0];
  return row === undefined ? undefined : alertFromRow(row);
}

/**
 * Statuses an alert may move from, per target status (ARCHITECTURE §7, S3-09):
 * `new → acknowledged → closed`, closing straight from `new`, and reopening
 * (`closed → new`). Setting the current status again is allowed: it updates the note and the
 * resolution.
 */
export const ALLOWED_FROM: Readonly<Record<AlertStatus, readonly AlertStatus[]>> = {
  new: ['new', 'closed'],
  acknowledged: ['new', 'acknowledged'],
  closed: ['new', 'acknowledged', 'closed'],
};

export interface TriageChange {
  status: AlertStatus;
  /**
   * Required when closing (the request schema enforces it). In an alert that somebody works on
   * `undefined` keeps the one it has. A new one has none.
   */
  resolution?: Resolution | null | undefined;
  /** `undefined` keeps the note, `null` clears it. */
  note?: string | null | undefined;
  /** The note of the ones that have none, when `note` is not given. */
  noteIfNone?: string | undefined;
  /** The states that it changes, when they are not all the ones it can. */
  from?: readonly AlertStatus[] | undefined;
}

export type TriageResult =
  | { ok: true; alert: Alert }
  | { ok: false; reason: 'not-found' }
  | { ok: false; reason: 'conflict'; current: AlertStatus };

/** `UPDATE` for a triage change; `idCondition` selects the alerts (its values are in `params`). */
function triageUpdate(params: SqlParams, idCondition: string, change: TriageChange, now: Date) {
  const resolution =
    change.status === 'acknowledged' && change.resolution === undefined
      ? 'a.resolution'
      : params.add(change.status === 'new' ? null : (change.resolution ?? null));
  const from = change.from ?? ALLOWED_FROM[change.status];
  const noteSet =
    change.note !== undefined
      ? `, note = ${params.add(change.note)}::text`
      : change.noteIfNone !== undefined
        ? `, note = coalesce(a.note, ${params.add(change.noteIfNone)}::text)`
        : '';
  return {
    text: `UPDATE alerts a
              SET status = ${params.add(change.status)},
                  resolution = ${resolution}${noteSet},
                  updated_at = ${params.add(now)}
            WHERE ${idCondition} AND a.status = ANY(${params.add(from)}::text[])
        RETURNING ${ALERT_COLUMNS}`,
    values: params.values,
  };
}

/**
 * Apply a triage change to one alert; the transition check and the update are one statement.
 * Pass a transaction client to commit the change together with its audit row (S6).
 */
export async function triageAlert(
  pool: Pool | PoolClient,
  id: string,
  change: TriageChange,
  now: Date = new Date(),
): Promise<TriageResult> {
  const params = new SqlParams();
  const query = triageUpdate(params, `a.id = ${params.add(id)}`, change, now);
  const { rows } = await pool.query<AlertRow>(query.text, query.values);
  const row = rows[0];
  if (row) return { ok: true, alert: alertFromRow(row) };
  const current = await pool.query<{ status: AlertStatus }>(
    'SELECT status FROM alerts WHERE id = $1',
    [id],
  );
  const status = current.rows[0]?.status;
  return status === undefined
    ? { ok: false, reason: 'not-found' }
    : { ok: false, reason: 'conflict', current: status };
}

/**
 * Apply a triage change to many alerts. Unknown ids and alerts whose status does not
 * allow the transition are skipped; the updated alerts are returned.
 */
export async function triageAlerts(
  pool: Pool | PoolClient,
  ids: readonly string[],
  change: TriageChange,
  now: Date = new Date(),
): Promise<Alert[]> {
  const params = new SqlParams();
  // By id, as the alert sink takes them: in any other order each one could have an alert that
  // the other waits for, and PostgreSQL would end one of the two.
  const held = `WITH held AS MATERIALIZED (
    SELECT id FROM alerts WHERE id = ANY(${params.add(ids)}::uuid[]) ORDER BY id FOR NO KEY UPDATE
  )`;
  const query = triageUpdate(params, 'a.id IN (SELECT id FROM held)', change, now);
  const { rows } = await pool.query<AlertRow>(`${held} ${query.text}`, query.values);
  return rows.map(alertFromRow);
}

/** Number of alerts per rule id (the `matches` column of the rules list). */
export async function alertCountsByRule(pool: Pool): Promise<Map<string, number>> {
  const { rows } = await pool.query<{ rule_id: string; count: string }>(
    'SELECT rule_id, count(*) AS count FROM alerts GROUP BY rule_id',
  );
  return new Map(rows.map((row) => [row.rule_id, toCount(row.count)]));
}

/** Alerts per technique id (exact ids) in the range. */
export async function alertCountsByTechnique(
  pool: Pool,
  range: TimeRange,
): Promise<Map<string, number>> {
  const params = new SqlParams();
  const { rows } = await pool.query<{ technique: string; count: string }>(
    `SELECT t AS technique, count(*) AS count
       FROM alerts a, unnest(a.techniques) AS t
      WHERE ${alertsIn(range, params).condition}
      GROUP BY t`,
    params.values,
  );
  return new Map(rows.map((row) => [row.technique, toCount(row.count)]));
}
