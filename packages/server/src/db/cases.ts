/**
 * Cases as they are stored (S33, ARCHITECTURE §8.14). How many alerts a case has, which is the
 * highest and when the first was raised are not kept: each read asks its alerts, so they are
 * right whatever happened to one of them meanwhile.
 *
 * What changes a case takes the client of a transaction in which `lockCase` found it.
 */
import {
  CASE_TIMES_DAYS,
  DEFAULT_TENANT_ID,
  LEVELS,
  MAX_CASE_ALERTS,
  MAX_NAMED_ALERTS,
  MAX_NEAR_ALERTS,
  NEAR_HOURS,
  caseActionSchema,
  caseSchema,
  isSharedAccount,
  type Alert,
  type Case,
  type CaseAction,
  type CaseEntry,
  type CaseLink,
  type CasePerson,
  type CaseState,
  type CaseTimes,
  type CaseResolution,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { v7 as uuidv7 } from 'uuid';
import { z } from 'zod';
import { queueCaseEntry } from '../notify/queue.js';
import { SAYS, linkRow } from '../records/links.js';
import { ALERT_COLUMNS, alertFromRow, type AlertRow } from './rows.js';
import { levelWeightSql, SqlParams, toCount, whereClause } from './sql.js';

type Queryable = Pool | PoolClient;

const FROM = `
  FROM cases c
  LEFT JOIN accounts o ON o.tenant_id = c.tenant_id AND o.id = c.owner_id
  CROSS JOIN LATERAL (
    SELECT count(*)::int AS alerts,
           count(*) FILTER (WHERE a.status <> 'closed')::int AS open_alerts,
           max(${levelWeightSql('a.level')}) AS weight,
           min(a.created_at) AS first_alert_at
      FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id
     WHERE ca.tenant_id = c.tenant_id AND ca.case_id = c.id
  ) s`;
const COLUMNS = `c.id, c.number, c.title, c.opened_at, c.opened_by, c.closed_at, c.closed_by,
  c.resolution, c.summary, c.updated_at, o.id AS owner_id, o.username AS owner_username,
  o.name AS owner_name, s.alerts, s.open_alerts, s.weight, s.first_alert_at,
  (SELECT count(*)::int FROM action_runs r
    WHERE r.tenant_id = c.tenant_id AND r.case_id = c.id AND r.state = 'waiting') AS waiting_actions`;

interface CaseRow {
  id: string;
  number: number;
  title: string;
  opened_at: Date;
  opened_by: string;
  closed_at: Date | null;
  closed_by: string | null;
  resolution: string | null;
  summary: string | null;
  waiting_actions: number;
  updated_at: Date;
  owner_id: string | null;
  owner_username: string | null;
  owner_name: string | null;
  alerts: number;
  open_alerts: number;
  weight: number | null;
  first_alert_at: Date | null;
}

function caseFromRow(row: CaseRow): Case {
  return caseSchema.parse({
    id: row.id,
    number: row.number,
    title: row.title,
    state: row.closed_at === null ? 'open' : 'closed',
    level: row.weight === null ? null : LEVELS[row.weight - 1],
    owner:
      row.owner_id === null
        ? null
        : { id: row.owner_id, username: row.owner_username, name: row.owner_name },
    alerts: row.alerts,
    openAlerts: row.open_alerts,
    firstAlertAt: row.first_alert_at?.toISOString() ?? null,
    openedAt: row.opened_at.toISOString(),
    openedBy: row.opened_by,
    closedAt: row.closed_at?.toISOString() ?? null,
    closedBy: row.closed_by,
    resolution: row.resolution,
    summary: row.summary,
    waitingActions: row.waiting_actions,
    updatedAt: row.updated_at.toISOString(),
  });
}

export async function getCase(db: Queryable, id: string): Promise<Case | undefined> {
  const { rows } = await db.query<CaseRow>(
    `SELECT ${COLUMNS} ${FROM} WHERE c.tenant_id = $1 AND c.id = $2`,
    [DEFAULT_TENANT_ID, id],
  );
  return rows[0] && caseFromRow(rows[0]);
}

export interface CaseFilter {
  state?: readonly CaseState[] | undefined;
  /** Null: those that nobody has. */
  ownerId?: string | null | undefined;
  /** Words of the title, or the number of the case. */
  text?: string | undefined;
  /** Only those that were opened before this one. */
  before?: number | undefined;
  limit: number;
}

/** What `LIKE` takes for itself and what it is told to take as it is. */
const literally = (text: string) => text.replace(/[\\%_]/g, (letter) => `\\${letter}`);

/** The last to be opened go first. */
export async function listCases(
  pool: Pool,
  { state, ownerId, text, before, limit }: CaseFilter,
): Promise<{ items: Case[]; more: boolean }> {
  const params = new SqlParams();
  const conditions = [`c.tenant_id = ${params.add(DEFAULT_TENANT_ID)}`];
  if (state?.length === 1) {
    conditions.push(`c.closed_at IS ${state[0] === 'open' ? '' : 'NOT '}NULL`);
  }
  if (ownerId === null) conditions.push('c.owner_id IS NULL');
  else if (ownerId !== undefined) conditions.push(`c.owner_id = ${params.add(ownerId)}`);
  for (const word of text?.split(/\s+/) ?? []) {
    const inTitle = `lower(c.title) LIKE lower(${params.add(`%${literally(word)}%`)})`;
    const number = /^#?(\d{1,9})$/.exec(word)?.[1];
    conditions.push(
      number === undefined ? inTitle : `(${inTitle} OR c.number = ${params.add(Number(number))})`,
    );
  }
  if (before !== undefined) conditions.push(`c.number < ${params.add(before)}`);
  const { rows } = await pool.query<CaseRow>(
    `SELECT ${COLUMNS} ${FROM} ${whereClause(conditions)}
      ORDER BY c.number DESC LIMIT ${params.add(limit + 1)}`,
    params.values,
  );
  return { items: rows.slice(0, limit).map(caseFromRow), more: rows.length > limit };
}

/** The alerts of a case, the first to happen first. */
export async function alertsOfCase(db: Queryable, id: string): Promise<Alert[]> {
  const { rows } = await db.query<AlertRow>(
    `SELECT ${ALERT_COLUMNS}
       FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id
      WHERE ca.tenant_id = $1 AND ca.case_id = $2
      ORDER BY a.first_seen, a.id LIMIT $3`,
    [DEFAULT_TENANT_ID, id, MAX_CASE_ALERTS],
  );
  return rows.map(alertFromRow);
}

/** What an entry says besides its action: the key of the program that did it (S41). */
const withKeySchema = z.object({ key: z.string().min(1) });

/** What was done in a case, in the order in which it was. */
export async function entriesOfCase(db: Queryable, id: string): Promise<CaseEntry[]> {
  const { rows } = await db.query<{ id: string; at: Date; made_by: string; action: unknown }>(
    `SELECT id, at, made_by, action FROM case_entries
      WHERE tenant_id = $1 AND case_id = $2 ORDER BY seq`,
    [DEFAULT_TENANT_ID, id],
  );
  return rows.map(({ id, at, made_by: by, action }) => {
    const { key } = withKeySchema.safeParse(action).data ?? {};
    return {
      id,
      at: at.toISOString(),
      by,
      ...(key === undefined ? {} : { key }),
      action: caseActionSchema.safeParse(action).data ?? null,
    };
  });
}

/**
 * Whether somebody else did something in a case after one of its entries (S55). An entry that it
 * does not have is one that nobody has read.
 */
export async function doneSince(
  db: Queryable,
  caseId: string,
  entryId: string,
  { username, key }: { username: string; key: string | null },
): Promise<boolean> {
  const { rows } = await db.query(
    `SELECT 1 FROM case_entries e
      WHERE e.tenant_id = $1 AND e.case_id = $2
        AND e.seq > coalesce((SELECT r.seq FROM case_entries r
                               WHERE r.tenant_id = $1 AND r.case_id = $2 AND r.id = $3), 0)
        AND NOT (e.made_by = $4 AND e.action ->> 'key' IS NOT DISTINCT FROM $5::text)
      LIMIT 1`,
    [DEFAULT_TENANT_ID, caseId, entryId, username, key],
  );
  return rows.length > 0;
}

/** The case that an alert is in. */
export async function caseOfAlert(db: Queryable, alertId: string): Promise<CaseLink | null> {
  const { rows } = await db.query<{ id: string; number: number; title: string; closed: boolean }>(
    `SELECT c.id, c.number, c.title, c.closed_at IS NOT NULL AS closed
       FROM case_alerts ca JOIN cases c ON c.tenant_id = ca.tenant_id AND c.id = ca.case_id
      WHERE ca.tenant_id = $1 AND ca.alert_id = $2`,
    [DEFAULT_TENANT_ID, alertId],
  );
  return rows[0] ? linkFromRow(rows[0]) : null;
}

const linkFromRow = (row: { id: string; number: number; title: string; closed: boolean }) => ({
  id: row.id,
  number: row.number,
  title: row.title,
  state: row.closed ? ('closed' as const) : ('open' as const),
});

/** Who can have a case: the accounts that can work on it and are not disabled. */
export async function casePeople(db: Queryable): Promise<CasePerson[]> {
  const { rows } = await db.query<CasePerson>(
    `SELECT id, username, name FROM accounts
      WHERE tenant_id = $1 AND disabled_at IS NULL AND role IN ('analyst', 'admin')
      ORDER BY lower(coalesce(nullif(name, ''), username)), username`,
    [DEFAULT_TENANT_ID],
  );
  return rows;
}

// ---------------------------------------------------------------------------
// What is near
// ---------------------------------------------------------------------------

/**
 * SQL for "`a` names something that `alerts` name, not far from them in time". Accounts that
 * every machine has say nothing about who it was, so two alerts are not near for them.
 */
function nearTo(alerts: readonly Alert[], params: SqlParams): string {
  const lower = (names: readonly string[]) => [...new Set(names.map((name) => name.toLowerCase()))];
  const hosts = lower(alerts.flatMap(({ host, entities }) => [host ?? [], entities.hosts].flat()));
  const users = lower(
    alerts.flatMap(({ entities }) => entities.users).filter((name) => !isSharedAccount(name)),
  );
  const addresses = lower(alerts.flatMap(({ entities }) => entities.ips));
  const named = (kind: 'hosts' | 'users' | 'ips', names: string[]) =>
    `EXISTS (SELECT 1 FROM jsonb_array_elements_text(a.entities -> '${kind}') AS n(name)
              WHERE lower(n.name) = ANY(${params.add(names)}::text[]))`;
  const margin = NEAR_HOURS * 60 * 60 * 1000;
  const since = Math.min(...alerts.map(({ firstSeen }) => Date.parse(firstSeen))) - margin;
  const until = Math.max(...alerts.map(({ lastSeen }) => Date.parse(lastSeen))) + margin;
  return `a.last_seen >= ${params.add(new Date(since))} AND a.first_seen <= ${params.add(new Date(until))}
      AND (lower(a.host) = ANY(${params.add(hosts)}::text[]) OR ${named('hosts', hosts)}
           OR ${named('users', users)} OR ${named('ips', addresses)})`;
}

/**
 * Alerts of no case that are near some and are open, or were closed as an attack that was real:
 * whoever said so has not opened its case yet (S54). The highest go first.
 */
export async function alertsNear(db: Queryable, alerts: readonly Alert[]): Promise<Alert[]> {
  if (alerts.length === 0) return [];
  const params = new SqlParams();
  const { rows } = await db.query<AlertRow>(
    `SELECT ${ALERT_COLUMNS} FROM alerts a
      WHERE a.tenant_id = ${params.add(DEFAULT_TENANT_ID)}
        AND (a.status <> 'closed' OR a.resolution = 'true_positive')
        AND a.id <> ALL(${params.add(alerts.map(({ id }) => id))}::uuid[])
        AND ${nearTo(alerts, params)}
        AND NOT EXISTS (SELECT 1 FROM case_alerts ca
                         WHERE ca.tenant_id = a.tenant_id AND ca.alert_id = a.id)
      ORDER BY ${levelWeightSql('a.level')} DESC, a.last_seen DESC, a.id
      LIMIT ${params.add(MAX_NEAR_ALERTS)}`,
    params.values,
  );
  return rows.map(alertFromRow);
}

/** The open alerts of no case, of those that name something like `about`; the highest go first. */
export async function looseAlerts(db: Queryable, about: string | undefined): Promise<Alert[]> {
  const params = new SqlParams();
  const like = (column: string, text: string) => `strpos(lower(${column}), lower(${text})) > 0`;
  const naming = (text: string) =>
    [
      like(`coalesce(a.host, '')`, text),
      ...['hosts', 'users', 'ips'].map(
        (kind) =>
          `EXISTS (SELECT 1 FROM jsonb_array_elements_text(a.entities -> '${kind}') AS n(name)
                    WHERE ${like('n.name', text)})`,
      ),
    ].join(' OR ');
  const { rows } = await db.query<AlertRow>(
    `SELECT ${ALERT_COLUMNS} FROM alerts a
      WHERE a.tenant_id = ${params.add(DEFAULT_TENANT_ID)} AND a.status <> 'closed'
        ${about === undefined ? '' : `AND (${naming(params.add(about))})`}
        AND NOT EXISTS (SELECT 1 FROM case_alerts ca
                         WHERE ca.tenant_id = a.tenant_id AND ca.alert_id = a.id)
      ORDER BY ${levelWeightSql('a.level')} DESC, a.last_seen DESC, a.id
      LIMIT ${params.add(MAX_NEAR_ALERTS)}`,
    params.values,
  );
  return rows.map(alertFromRow);
}

/** Open cases with an alert that is near this one; the last to be opened go first. */
export async function casesNear(db: Queryable, alert: Alert): Promise<CaseLink[]> {
  const params = new SqlParams();
  const { rows } = await db.query<{ id: string; number: number; title: string; closed: boolean }>(
    `SELECT c.id, c.number, c.title, false AS closed FROM cases c
      WHERE c.tenant_id = ${params.add(DEFAULT_TENANT_ID)} AND c.closed_at IS NULL
        AND EXISTS (SELECT 1 FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id
                     WHERE ca.tenant_id = c.tenant_id AND ca.case_id = c.id
                       AND ${nearTo([alert], params)})
      ORDER BY c.number DESC LIMIT 5`,
    params.values,
  );
  return rows.map(linkFromRow);
}

// ---------------------------------------------------------------------------
// What changes a case
// ---------------------------------------------------------------------------

/** A row more in what was done, which whoever has to know is told (S34). */
export async function writeEntry(
  client: PoolClient,
  caseId: string,
  /** The user name of whoever did it, and the key when it was a program of theirs. */
  { username, key }: { username: string; key: string | null },
  action: CaseAction,
  now: Date,
): Promise<void> {
  const id = uuidv7();
  const { rows } = await client.query<{ says: string }>(
    `INSERT INTO case_entries AS r (tenant_id, id, case_id, at, made_by, action)
     VALUES ($1, $2, $3, $4, $5, $6)
     RETURNING ${SAYS.case} AS says`,
    [
      DEFAULT_TENANT_ID,
      id,
      caseId,
      now,
      username,
      JSON.stringify(key === null ? action : { ...action, key }),
    ],
  );
  linkRow(client, { kind: 'case', id, says: rows[0]?.says ?? '' });
  await queueCaseEntry(client, id, action, now);
  await client.query('UPDATE cases SET updated_at = $3 WHERE tenant_id = $1 AND id = $2', [
    DEFAULT_TENANT_ID,
    caseId,
    now,
  ]);
}

export interface NewCase {
  title: string;
  ownerId: string | null;
  by: string;
  now: Date;
}

/**
 * Waits for the turn to open a case: one at a time, so two that begin together do not get the
 * same number. Whoever wants the time of the case to be in the order of the numbers reads the
 * clock after this.
 */
export async function waitToOpenCase(client: PoolClient): Promise<void> {
  await client.query(`SELECT pg_advisory_xact_lock(hashtext('centinela.cases'))`);
}

/** A case without alerts yet, with the next number. */
export async function openCase(
  client: PoolClient,
  { title, ownerId, by, now }: NewCase,
): Promise<{ id: string; number: number }> {
  await waitToOpenCase(client);
  const { rows } = await client.query<{ id: string; number: number }>(
    `INSERT INTO cases (tenant_id, id, number, title, owner_id, opened_at, opened_by, updated_at)
     SELECT $1, $2, coalesce(max(number), 0) + 1, $3, $4, $5, $6, $5
       FROM cases WHERE tenant_id = $1
     RETURNING id, number`,
    [DEFAULT_TENANT_ID, uuidv7(), title, ownerId, now, by],
  );
  const row = rows[0];
  if (row === undefined) throw new Error('the case was not stored');
  return row;
}

/** The case, which nobody else changes until the transaction ends. */
export async function lockCase(client: PoolClient, id: string): Promise<Case | undefined> {
  const { rowCount } = await client.query(
    'SELECT 1 FROM cases WHERE tenant_id = $1 AND id = $2 FOR UPDATE',
    [DEFAULT_TENANT_ID, id],
  );
  return rowCount === 0 ? undefined : getCase(client, id);
}

/** Some alerts, for what is said of them afterwards. */
export interface MovedAlerts {
  ids: string[];
  /** As an entry of the case names them. */
  named: { count: number; first: { id: string; title: string }[] };
}

const moved = (rows: readonly { id: string; title: string }[]): MovedAlerts => ({
  ids: rows.map(({ id }) => id),
  named: { count: rows.length, first: rows.slice(0, MAX_NAMED_ALERTS) },
});

/**
 * Puts alerts in a case. Those that are in it already, or that do not exist, are left out;
 * `taken` are the numbers of the cases that have some of them, and then nothing is done.
 */
export async function addAlerts(
  client: PoolClient,
  caseId: string,
  ids: readonly string[],
  by: string,
  now: Date,
): Promise<{ taken: number[] } | MovedAlerts> {
  const { rows } = await client.query<{ id: string; title: string }>(
    `WITH added AS (
       INSERT INTO case_alerts (tenant_id, alert_id, case_id, added_at, added_by)
       SELECT $1, a.id, $2, $4, $5 FROM alerts a WHERE a.id = ANY($3::uuid[])
       ON CONFLICT (tenant_id, alert_id) DO NOTHING
       RETURNING alert_id
     )
     SELECT a.id, a.rule_title AS title FROM alerts a JOIN added ON added.alert_id = a.id
      ORDER BY ${levelWeightSql('a.level')} DESC, a.first_seen, a.id`,
    [DEFAULT_TENANT_ID, caseId, ids, now, by],
  );
  const others = await client.query<{ number: number }>(
    `SELECT DISTINCT c.number
       FROM case_alerts ca JOIN cases c ON c.tenant_id = ca.tenant_id AND c.id = ca.case_id
      WHERE ca.tenant_id = $1 AND ca.alert_id = ANY($2::uuid[]) AND ca.case_id <> $3
      ORDER BY c.number`,
    [DEFAULT_TENANT_ID, ids, caseId],
  );
  if (others.rows.length > 0) return { taken: others.rows.map(({ number }) => number) };
  return moved(rows);
}

/** Takes alerts out of a case; those that are not in it are left out. */
export async function removeAlerts(
  client: PoolClient,
  caseId: string,
  ids: readonly string[],
): Promise<MovedAlerts> {
  const { rows } = await client.query<{ id: string; title: string }>(
    `WITH removed AS (
       DELETE FROM case_alerts
        WHERE tenant_id = $1 AND case_id = $2 AND alert_id = ANY($3::uuid[])
        RETURNING alert_id
     )
     SELECT a.id, a.rule_title AS title FROM alerts a JOIN removed ON removed.alert_id = a.id
      ORDER BY ${levelWeightSql('a.level')} DESC, a.first_seen, a.id`,
    [DEFAULT_TENANT_ID, caseId, ids],
  );
  return moved(rows);
}

export async function writeCase(
  client: PoolClient,
  id: string,
  { title, ownerId }: { title: string; ownerId: string | null },
): Promise<void> {
  await client.query(
    'UPDATE cases SET title = $3, owner_id = $4 WHERE tenant_id = $1 AND id = $2',
    [DEFAULT_TENANT_ID, id, title, ownerId],
  );
}

/** Closes a case, or opens it again with `null`. */
export async function writeEnd(
  client: PoolClient,
  id: string,
  end: { at: Date; by: string; resolution: CaseResolution; summary: string } | null,
): Promise<void> {
  await client.query(
    `UPDATE cases SET closed_at = $3, closed_by = $4, resolution = $5, summary = $6
      WHERE tenant_id = $1 AND id = $2`,
    [DEFAULT_TENANT_ID, id, end?.at, end?.by, end?.resolution, end?.summary],
  );
}

// ---------------------------------------------------------------------------
// How long they take
// ---------------------------------------------------------------------------

/** What was opened twice or by mistake says nothing of how the team works (S54). */
const NOT_A_MISTAKE = "c.resolution IS DISTINCT FROM 'mistake'";

/**
 * Seconds from the first alert of a case until somebody opened it and until it was closed. A
 * case that began without alerts counts from when it was opened.
 */
export async function caseTimes(pool: Pool, now: Date = new Date()): Promise<CaseTimes> {
  const { rows } = await pool.query<{
    opened: number;
    closed: number;
    open: number;
    without_owner: number;
    to_open: number | null;
    to_close: number | null;
  }>(
    `SELECT count(*) FILTER (WHERE recent)::int AS opened,
            count(*) FILTER (WHERE recent AND closed_at IS NOT NULL)::int AS closed,
            count(*) FILTER (WHERE closed_at IS NULL)::int AS open,
            count(*) FILTER (WHERE closed_at IS NULL AND owner_id IS NULL)::int AS without_owner,
            percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM opened_at - since))
              FILTER (WHERE recent AND since < opened_at) AS to_open,
            percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM closed_at - since))
              FILTER (WHERE recent AND closed_at IS NOT NULL) AS to_close
       FROM (
         SELECT c.opened_at, c.closed_at, c.owner_id,
                c.opened_at >= $2::timestamptz - $3 * interval '1 day' AS recent,
                least(c.opened_at, s.first_alert_at) AS since
           ${FROM}
          WHERE c.tenant_id = $1 AND ${NOT_A_MISTAKE}
       ) counted`,
    [DEFAULT_TENANT_ID, now, CASE_TIMES_DAYS],
  );
  const row = rows[0];
  return {
    days: CASE_TIMES_DAYS,
    opened: row?.opened ?? 0,
    closed: row?.closed ?? 0,
    open: row?.open ?? 0,
    withoutOwner: row?.without_owner ?? 0,
    toOpen: row?.to_open ?? null,
    toClose: row?.to_close ?? null,
  };
}

// ---------------------------------------------------------------------------
// A week
// ---------------------------------------------------------------------------

/**
 * The cases that were open at some moment from `from` until `to`, the most severe first, and what
 * was opened and closed in that time (S35). The seconds are those that half of them took at most.
 */
export async function casesDuring(
  client: PoolClient,
  { from, to }: { from: Date; to: Date },
  limit: number,
): Promise<{
  items: Case[];
  total: number;
  opened: number;
  closed: number;
  toOpen: number | null;
  toClose: number | null;
}> {
  const during = `c.opened_at < $3 AND (c.closed_at IS NULL OR c.closed_at >= $2) AND ${NOT_A_MISTAKE}`;
  const values = [DEFAULT_TENANT_ID, from, to];
  const { rows } = await client.query<CaseRow>(
    `SELECT ${COLUMNS} ${FROM} WHERE c.tenant_id = $1 AND ${during}
      ORDER BY s.weight DESC NULLS LAST, c.number DESC LIMIT $4`,
    [...values, limit],
  );
  const counted = await client.query<{
    total: string;
    opened: string;
    closed: string;
    to_open: number | null;
    to_close: number | null;
  }>(
    `SELECT count(*) AS total,
            count(*) FILTER (WHERE opened) AS opened,
            count(*) FILTER (WHERE closed) AS closed,
            percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM opened_at - since))
              FILTER (WHERE opened AND since < opened_at) AS to_open,
            percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM closed_at - since))
              FILTER (WHERE closed) AS to_close
       FROM (
         SELECT c.opened_at, c.closed_at, least(c.opened_at, s.first_alert_at) AS since,
                c.opened_at >= $2 AS opened,
                c.closed_at >= $2 AND c.closed_at < $3 AS closed
           ${FROM}
          WHERE c.tenant_id = $1 AND ${during}
       ) counted`,
    values,
  );
  const row = counted.rows[0];
  return {
    items: rows.map(caseFromRow),
    total: toCount(row?.total),
    opened: toCount(row?.opened),
    closed: toCount(row?.closed),
    toOpen: row?.to_open ?? null,
    toClose: row?.to_close ?? null,
  };
}
