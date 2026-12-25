/**
 * Hosts, users and addresses with their points of risk (S28, ARCHITECTURE §7.2 and §8.11).
 *
 * The points are not kept anywhere: each read adds up the open alerts of the last thirty days
 * that name each one, so they do not depend on the order in which things arrived, and closing
 * an alert takes its points away at once. An alert is of the last thirty days by what it saw
 * last or by when it was raised, whichever is later. A rule counts once for each name, with the alert that
 * adds most: a rule that repeats itself says less than another one that agrees with it.
 */
import {
  DEFAULT_TENANT_ID,
  IMPORTANCES,
  LEVELS,
  MAX_ENTITY_ALERTS,
  RISK_AGES,
  RISK_DAYS,
  RISK_IMPORTANCE,
  RISK_POINTS,
  importanceSchema,
  isSharedAccount,
  riskLevel,
  type AddressFacts,
  type Alert,
  type EntitiesQuery,
  type Entity,
  type EntityKind,
  type EntityList,
  type Importance,
  type Level,
  type RiskReason,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { MAX_BROUGHT } from './entity-directory.js';
import { ALERT_COLUMNS, alertFromRow, type AlertRow } from './rows.js';
import { toCount } from './sql.js';

type Queryable = Pool | PoolClient;

/** What is known of an address without asking anybody. */
export type AddressReader = (address: string) => AddressFacts;

/** An entity is new for a week, once the inventory is a week old. */
const NEW = `interval '7 days'`;

/**
 * From when an alert `a` counts: the last that it saw, or when it was raised if that is later.
 * What an alert saw is dated by its log, and whoever writes a log decides its date: with that
 * alone, events dated a month ago raised an alert that added nothing, on the day that it came.
 * When it was raised is by the clock of the server.
 */
const COUNTED_FROM = 'greatest(a.last_seen, a.created_at)';

const pointsOfLevel = LEVELS.map((level) => `WHEN '${level}' THEN ${RISK_POINTS[level]}`).join(' ');
const shareOfAge = RISK_AGES.map(
  ({ days, share }) =>
    `WHEN ${COUNTED_FROM} >= $2::timestamptz - interval '${days} days' THEN ${share}`,
).join(' ');
const timesImportance = IMPORTANCES.map(
  (importance) => `WHEN '${importance}' THEN ${RISK_IMPORTANCE[importance]}`,
).join(' ');

/**
 * `$1` tenant, `$2` now. `named`: a row for each name in each open alert; `best`: one for each
 * name and rule; `total`: one for each name. `only` leaves the names that a CTE called `asked`
 * has.
 */
const risk = (only: '' | 'JOIN asked USING (kind, key)') => `
open AS (
  SELECT a.id, a.rule_id, a.rule_title, a.level, a.last_seen, a.host, a.entities,
         (CASE a.level ${pointsOfLevel} END * CASE ${shareOfAge} ELSE 0 END)::integer AS points
    FROM alerts a
   WHERE a.tenant_id = $1 AND a.status <> 'closed'
     AND ${COUNTED_FROM} >= $2::timestamptz - interval '${RISK_DAYS} days'
), names AS (
  SELECT 'host' AS kind, o.host AS name, o.id FROM open o WHERE o.host IS NOT NULL
  UNION ALL
  SELECT 'host', h.name, o.id
    FROM open o CROSS JOIN LATERAL jsonb_array_elements_text(o.entities -> 'hosts') AS h(name)
   WHERE h.name IS DISTINCT FROM o.host
  UNION ALL
  SELECT 'user', u.name, o.id
    FROM open o CROSS JOIN LATERAL jsonb_array_elements_text(o.entities -> 'users') AS u(name)
  UNION ALL
  SELECT 'address', i.name, o.id
    FROM open o CROSS JOIN LATERAL jsonb_array_elements_text(o.entities -> 'ips') AS i(name)
), named AS (
  SELECT kind, key, min(n.name) AS name, n.id
    FROM (SELECT kind, lower(name) AS key, name, id FROM names) n ${only}
   GROUP BY kind, key, n.id
), best AS (
  SELECT DISTINCT ON (n.kind, n.key, o.rule_id)
         n.kind, n.key, n.name, o.rule_id, o.rule_title, o.level, o.points,
         count(*) OVER same_rule AS alerts,
         max(o.last_seen) OVER same_rule AS last_seen
    FROM named n JOIN open o ON o.id = n.id
  WINDOW same_rule AS (PARTITION BY n.kind, n.key, o.rule_id)
   ORDER BY n.kind, n.key, o.rule_id, o.points DESC, o.last_seen DESC, o.id
), total AS (
  SELECT kind, key, min(name) AS name, sum(points)::integer AS points,
         sum(alerts)::integer AS alerts, max(last_seen) AS last_seen,
         (array_agg(rule_title ORDER BY points DESC, last_seen DESC, rule_id))[1] AS top_rule
    FROM best GROUP BY kind, key
), inventory AS (
  SELECT e.*,
         coalesce(e.known_since >= greatest($2::timestamptz - ${NEW}, start.at + ${NEW}), false)
           AS is_new
    FROM entities e CROSS JOIN (
      SELECT min(known_since) AS at FROM entities WHERE tenant_id = $1) start
   WHERE e.tenant_id = $1
)`;

const COLUMNS = `
  coalesce(e.name, t.name) AS name, coalesce(e.importance, 'normal') AS importance,
  e.owner, e.note, e.stated_at IS NOT NULL AS stated, e.known_since, e.last_seen,
  coalesce(e.is_new, false) AS is_new, coalesce(t.alerts, 0) AS alerts,
  t.last_seen AS last_alert, t.top_rule,
  round(coalesce(t.points, 0) * CASE coalesce(e.importance, 'normal') ${timesImportance} END)
    ::integer AS points`;

/**
 * The whole inventory and whoever has open alerts. An account that never got in may be a name
 * that somebody tried, so only those of the inventory are here.
 */
const LIST = `
WITH ${risk('')}, everyone AS (
  SELECT coalesce(e.kind, t.kind) AS kind, coalesce(e.key, t.key) AS key, ${COLUMNS}
    FROM total t FULL JOIN inventory e ON e.kind = t.kind AND e.key = t.key
   WHERE e.key IS NOT NULL OR t.kind <> 'user'
), wanted AS (
  SELECT * FROM everyone
   WHERE kind = $3 AND ($4 OR points > 0)
     AND ($5::text IS NULL OR strpos(key, lower($5)) > 0
          OR strpos(lower(concat_ws(' ', owner, note)), lower($5)) > 0)
)
SELECT counts.*, page.*
  FROM (SELECT (SELECT count(*) FROM wanted) AS total,
               count(*) FILTER (WHERE kind = 'host') AS hosts,
               count(*) FILTER (WHERE kind = 'user') AS users,
               count(*) FILTER (WHERE kind = 'address') AS addresses
          FROM everyone WHERE points > 0) counts
  LEFT JOIN LATERAL (
    SELECT * FROM wanted ORDER BY points DESC, key LIMIT $6 OFFSET $7) page ON true
 ORDER BY page.points DESC, page.key`;

const ASKED = `
asked AS (
  SELECT DISTINCT ON (kind, lower(name)) kind, lower(name) AS key, name AS asked, n
    FROM unnest($3::text[], $4::text[]) WITH ORDINALITY AS a(kind, name, n)
   ORDER BY kind, lower(name), n
)`;
const ONLY_ASKED = 'JOIN asked USING (kind, key)';

/** Those of a list of names, in its order, also the ones that nothing is known of. */
const FIND = `
WITH ${ASKED}, ${risk(ONLY_ASKED)}
SELECT a.kind, a.asked, ${COLUMNS}
  FROM asked a
  LEFT JOIN total t ON t.kind = a.kind AND t.key = a.key
  LEFT JOIN inventory e ON e.kind = a.kind AND e.key = a.key
 ORDER BY a.n`;

const REASONS = `
WITH ${ASKED}, ${risk(ONLY_ASKED)}
SELECT rule_id, rule_title, level, alerts, last_seen, points
  FROM best ORDER BY points DESC, last_seen DESC, rule_id`;

/** The alerts that are counted. */
const ALERTS = `
WITH ${ASKED}, ${risk(ONLY_ASKED)}
SELECT ${ALERT_COLUMNS} FROM alerts a JOIN named n ON n.id = a.id
 ORDER BY a.last_seen DESC, a.id DESC LIMIT $5`;

/** The host that brought so many names that no more are taken from it (`entity-directory.ts`). */
const FULL = `
SELECT seen_by FROM entities
 WHERE tenant_id = $1 AND known_since IS NOT NULL AND seen_by IS NOT NULL
 GROUP BY seen_by HAVING count(*) >= $2 ORDER BY count(*) DESC, seen_by LIMIT 1`;

interface EntityRow {
  kind: EntityKind;
  name: string | null;
  importance: Importance;
  owner: string | null;
  note: string | null;
  stated: boolean;
  known_since: Date | null;
  last_seen: Date | null;
  is_new: boolean;
  points: number;
  alerts: number;
  last_alert: Date | null;
  top_rule: string | null;
}

function toEntity(row: EntityRow, name: string, address: AddressReader): Entity {
  return {
    kind: row.kind,
    name,
    importance: row.importance,
    owner: row.owner,
    note: row.note,
    stated: row.stated,
    knownSince: row.known_since?.toISOString() ?? null,
    lastSeenAt: row.last_seen?.toISOString() ?? null,
    isNew: row.is_new,
    points: row.points,
    risk: riskLevel(row.points),
    openAlerts: row.alerts,
    lastAlertAt: row.last_alert?.toISOString() ?? null,
    topRule: row.top_rule,
    address: row.kind === 'address' ? address(name) : null,
  };
}

interface ListRow extends EntityRow {
  total: string;
  hosts: string;
  users: string;
  addresses: string;
}

export async function listEntities(
  db: Queryable,
  now: Date,
  { kind, q, show, offset, limit }: EntitiesQuery,
  address: AddressReader,
): Promise<Omit<EntityList, 'countries'>> {
  const params = [DEFAULT_TENANT_ID, now, kind, show === 'all', q || null, limit, offset];
  const { rows } = await db.query<ListRow>(LIST, params);
  const full = await db.query<{ seen_by: string }>(FULL, [DEFAULT_TENANT_ID, MAX_BROUGHT]);
  const [first] = rows;
  return {
    items: rows.flatMap((row) => (row.name === null ? [] : [toEntity(row, row.name, address)])),
    total: toCount(first?.total),
    atRisk: {
      host: toCount(first?.hosts),
      user: toCount(first?.users),
      address: toCount(first?.addresses),
    },
    full: full.rows[0]?.seen_by ?? null,
  };
}

export interface EntityName {
  kind: EntityKind;
  name: string;
}

/** Whoever an alert names, but for the accounts that every machine has (S28). */
export function namesOf({ host, entities }: Pick<Alert, 'host' | 'entities'>): EntityName[] {
  const hosts = host === null ? entities.hosts : [host, ...entities.hosts];
  return [
    ...hosts.map((name) => ({ kind: 'host' as const, name })),
    ...entities.users
      .filter((name) => !isSharedAccount(name))
      .map((name) => ({ kind: 'user' as const, name })),
    ...entities.ips.map((name) => ({ kind: 'address' as const, name })),
  ];
}

/** One for each name, in the same order; a name that is there twice, the first time. */
export async function findEntities(
  db: Queryable,
  now: Date,
  names: readonly EntityName[],
  address: AddressReader,
): Promise<Entity[]> {
  if (names.length === 0) return [];
  const { rows } = await db.query<EntityRow & { asked: string }>(FIND, [
    DEFAULT_TENANT_ID,
    now,
    names.map(({ kind }) => kind),
    names.map(({ name }) => name),
  ]);
  return rows.map((row) => toEntity(row, row.name ?? row.asked, address));
}

interface ReasonRow {
  rule_id: string;
  rule_title: string;
  level: Level;
  alerts: string;
  last_seen: Date;
  points: number;
}

/** What the points of one are made of, before its importance. */
export async function riskReasons(
  db: Queryable,
  now: Date,
  { kind, name }: EntityName,
): Promise<RiskReason[]> {
  const { rows } = await db.query<ReasonRow>(REASONS, [DEFAULT_TENANT_ID, now, [kind], [name]]);
  return rows.map((row) => ({
    ruleId: row.rule_id,
    ruleTitle: row.rule_title,
    level: row.level,
    alerts: toCount(row.alerts),
    lastSeen: row.last_seen.toISOString(),
    points: row.points,
  }));
}

/** The newest ones of the alerts that are counted for one. */
export async function alertsOfEntity(
  db: Queryable,
  now: Date,
  { kind, name }: EntityName,
  limit = MAX_ENTITY_ALERTS,
): Promise<Alert[]> {
  const params = [DEFAULT_TENANT_ID, now, [kind], [name], limit];
  const { rows } = await db.query<AlertRow>(ALERTS, params);
  return rows.map(alertFromRow);
}

// ---------------------------------------------------------------------------
// What an analyst says of them
// ---------------------------------------------------------------------------

export interface Statement {
  importance: Importance;
  owner: string | null;
  note: string | null;
}

const NOTHING_STATED: Statement = { importance: 'normal', owner: null, note: null };

const same = (a: Statement, b: Statement) =>
  a.importance === b.importance && a.owner === b.owner && a.note === b.note;

export const saysNothing = (statement: Statement): boolean => same(statement, NOTHING_STATED);

interface StatedRow {
  n: string;
  importance: string | null;
  owner: string | null;
  note: string | null;
}

/** What is said of each name, in the same order, and locked for whoever changes it. */
const READ_STATED = `
SELECT a.n, e.importance, e.owner, e.note
  FROM unnest($2::text[], $3::text[]) WITH ORDINALITY AS a(kind, name, n)
  JOIN entities e ON e.tenant_id = $1 AND e.kind = a.kind AND e.key = lower(a.name)
 ORDER BY e.kind, e.key
   FOR UPDATE OF e`;

/** Null: it has no row. */
export async function readStatements(
  client: PoolClient,
  names: readonly EntityName[],
): Promise<Array<Statement | null>> {
  const { rows } = await client.query<StatedRow>(READ_STATED, [
    DEFAULT_TENANT_ID,
    names.map(({ kind }) => kind),
    names.map(({ name }) => name),
  ]);
  const found: Array<Statement | null> = names.map(() => null);
  for (const { n, importance, owner, note } of rows) {
    found[Number(n) - 1] = { importance: importanceSchema.parse(importance), owner, note };
  }
  return found;
}

export async function countStated(client: Queryable): Promise<number> {
  const { rows } = await client.query<{ count: string }>(
    'SELECT count(*) AS count FROM entities WHERE tenant_id = $1 AND stated_at IS NOT NULL',
    [DEFAULT_TENANT_ID],
  );
  return toCount(rows[0]?.count);
}

const STATE = `
INSERT INTO entities
  (tenant_id, kind, key, name, importance, owner, note, stated_by, stated_at)
SELECT DISTINCT ON (s.kind, lower(s.name))
       $1, s.kind, lower(s.name), s.name, s.importance, s.owner, s.note, $3, $4
  FROM jsonb_to_recordset($2::jsonb)
       AS s(kind text, name text, importance text, owner text, note text)
 ORDER BY s.kind, lower(s.name)
ON CONFLICT (tenant_id, kind, key) DO UPDATE
   SET importance = excluded.importance, owner = excluded.owner, note = excluded.note,
       stated_by = excluded.stated_by, stated_at = excluded.stated_at`;

/** One that has nothing said of it is as if nobody had: only what was seen is left. */
const EMPTY = `
   AND importance = 'normal' AND owner IS NULL AND note IS NULL
   AND (kind, key) IN (SELECT s.kind, lower(s.name) FROM unnest($2::text[], $3::text[]) AS s(kind, name))`;
const UNSTATE = `
UPDATE entities SET stated_by = NULL, stated_at = NULL
 WHERE tenant_id = $1 AND known_since IS NOT NULL ${EMPTY}`;
const REMOVE = `
DELETE FROM entities WHERE tenant_id = $1 AND known_since IS NULL ${EMPTY}`;

export interface Stating {
  by: string;
  at: Date;
  /** A name with nothing said of it stays too: it is in the list that somebody brought. */
  keepEmpty?: boolean;
}

/** Say this of each one, instead of what was said. */
export async function stateEntities(
  client: PoolClient,
  entries: ReadonlyArray<EntityName & Statement>,
  { by, at, keepEmpty = false }: Stating,
): Promise<void> {
  if (entries.length === 0) return;
  await client.query(STATE, [DEFAULT_TENANT_ID, JSON.stringify(entries), by, at]);
  if (keepEmpty) return;
  const names = [entries.map(({ kind }) => kind), entries.map(({ name }) => name)];
  await client.query(UNSTATE, [DEFAULT_TENANT_ID, ...names]);
  await client.query(REMOVE, [DEFAULT_TENANT_ID, ...names]);
}

export interface InventoryEntry extends EntityName, Statement {
  knownSince: Date | null;
  lastSeen: Date | null;
}

const INVENTORY = `
SELECT kind, name, importance, owner, note, known_since, last_seen
  FROM entities WHERE tenant_id = $1 ORDER BY kind, key`;

interface InventoryRow {
  kind: EntityKind;
  name: string;
  importance: Importance;
  owner: string | null;
  note: string | null;
  known_since: Date | null;
  last_seen: Date | null;
}

/** All of it, for a file. */
export async function listInventory(db: Queryable): Promise<InventoryEntry[]> {
  const { rows } = await db.query<InventoryRow>(INVENTORY, [DEFAULT_TENANT_ID]);
  return rows.map(({ known_since, last_seen, ...row }) => ({
    ...row,
    knownSince: known_since,
    lastSeen: last_seen,
  }));
}

export { same as sameStatement };
