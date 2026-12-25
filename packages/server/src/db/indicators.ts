/**
 * Lists of threat indicators as they are stored (S27, ARCHITECTURE §8.12). A list goes in whole
 * or not at all, in one transaction, and only what changes in it is written: the lists that people
 * publish come out every day with nearly the same in them.
 */
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { setImmediate } from 'node:timers/promises';
import {
  DEFAULT_TENANT_ID,
  MAX_INDICATORS,
  MAX_INDICATOR_LISTS,
  indicatorKindSchema,
  indicatorSchema,
  type Indicator,
  type IndicatorKind,
  type IndicatorList,
  type IndicatorPage,
  type IndicatorsQuery,
  type LookBack,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { from as copyFrom, to as copyTo } from 'pg-copy-streams';
import { v7 as uuidv7 } from 'uuid';
import type { ListEntry } from '../indicators/read-list.js';
import type { IndicatorValue } from '../indicators/read-value.js';
import { readLines } from '../ingest/lines.js';
import { copyValue } from './events-write.js';
import { SqlParams, toCount, whereClause, withClient } from './sql.js';

type Queryable = Pool | PoolClient;

const KIND_COLUMNS: Readonly<Record<IndicatorKind, string>> = {
  address: 'addresses',
  domain: 'domains',
  file: 'files',
};

interface ListRow {
  id: string;
  name: string;
  origin: string | null;
  terms: string | null;
  enabled: boolean;
  days: number | null;
  good_until: Date | null;
  created_by: string;
  created_at: Date;
  brought_by: string;
  brought_at: Date;
  addresses: number;
  domains: number;
  files: number;
  expired: string;
  version: number;
  matches: string;
  last_match: Date | null;
  looked_version: number;
  look_state: 'running' | 'done' | 'too-many' | 'failed' | null;
  look_from: Date | null;
  look_to: Date | null;
  look_done: Date | null;
  look_events: string;
  look_found: string;
}

/** Until when a list is good; `l` is the list. */
const GOOD_UNTIL = `l.brought_at + l.days * interval '1 day'`;
/** Whether an indicator `i` of a list `l` is compared with what arrives at `now`. */
const inForce = (now: string): string => `l.enabled
   AND (i.expires_at IS NULL OR i.expires_at > ${now})
   AND (l.days IS NULL OR ${GOOD_UNTIL} > ${now})`;

const LISTS = `
SELECT l.*, ${GOOD_UNTIL} AS good_until,
       (SELECT count(*) FROM indicators i WHERE i.list_id = l.id AND i.expires_at <= $2) AS expired
  FROM indicator_lists l WHERE l.tenant_id = $1`;

function lookBackOf(row: ListRow): LookBack | null {
  const { look_from: from, look_to: to, look_done: done } = row;
  const waits = row.enabled && row.looked_version < row.version;
  if (from === null || to === null || done === null) {
    if (!waits) return null;
    const at = row.brought_at.toISOString();
    return { state: 'waiting', from: at, to: at, doneFrom: at, events: 0, found: 0 };
  }
  // One that ended waits again when the list changes; one that failed is tried again.
  const ended = row.look_state === 'done' || row.look_state === 'too-many';
  return {
    state: waits && ended ? 'waiting' : (row.look_state ?? 'waiting'),
    from: from.toISOString(),
    to: to.toISOString(),
    doneFrom: done.toISOString(),
    events: toCount(row.look_events),
    found: toCount(row.look_found),
  };
}

const fromRow = (row: ListRow): IndicatorList => ({
  id: row.id,
  name: row.name,
  origin: row.origin,
  terms: row.terms,
  enabled: row.enabled,
  days: row.days,
  goodUntil: row.good_until?.toISOString() ?? null,
  counts: {
    address: row.addresses,
    domain: row.domains,
    file: row.files,
    expired: toCount(row.expired),
  },
  createdBy: row.created_by,
  createdAt: row.created_at.toISOString(),
  broughtBy: row.brought_by,
  broughtAt: row.brought_at.toISOString(),
  matches: toCount(row.matches),
  lastMatchAt: row.last_match?.toISOString() ?? null,
  lookBack: lookBackOf(row),
});

export async function listIndicatorLists(db: Queryable, now: Date): Promise<IndicatorList[]> {
  const { rows } = await db.query<ListRow>(`${LISTS} ORDER BY lower(l.name)`, [
    DEFAULT_TENANT_ID,
    now,
  ]);
  return rows.map(fromRow);
}

export async function readIndicatorList(
  db: Queryable,
  id: string,
  now: Date,
): Promise<IndicatorList | undefined> {
  const { rows } = await db.query<ListRow>(`${LISTS} AND l.id = $3`, [DEFAULT_TENANT_ID, now, id]);
  return rows[0] && fromRow(rows[0]);
}

/** The same, and nobody else changes it until the transaction ends. */
export async function lockIndicatorList(
  client: PoolClient,
  id: string,
  now: Date,
): Promise<IndicatorList | undefined> {
  await client.query('SELECT 1 FROM indicator_lists WHERE id = $1 FOR UPDATE', [id]);
  return readIndicatorList(client, id, now);
}

export interface ListDraft {
  name: string;
  origin: string | null;
  terms: string | null;
  days: number | null;
}

const isNameTaken = (err: unknown): boolean =>
  err instanceof Error && 'constraint' in err && err.constraint === 'indicator_lists_name';

/** Makes a list with nothing in it; `taken` when another has its name, `full` without room. */
export async function createIndicatorList(
  client: PoolClient,
  { name, origin, terms, days }: ListDraft,
  by: string,
  at: Date,
): Promise<{ id: string } | 'taken' | 'full'> {
  const { rows } = await client.query<{ n: string }>(
    'SELECT count(*) AS n FROM indicator_lists WHERE tenant_id = $1',
    [DEFAULT_TENANT_ID],
  );
  if (toCount(rows[0]?.n) >= MAX_INDICATOR_LISTS) return 'full';
  const id = uuidv7();
  const { rowCount } = await client.query(
    `INSERT INTO indicator_lists
       (tenant_id, id, name, origin, terms, days, created_by, created_at, brought_by, brought_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $7, $8)
     ON CONFLICT (tenant_id, lower(name)) DO NOTHING`,
    [DEFAULT_TENANT_ID, id, name, origin, terms, days, by, at],
  );
  return rowCount === 0 ? 'taken' : { id };
}

/** Whether a list `l` was past its date at `now`, so that nothing was compared with it. */
const wasPast = (now: string): string =>
  `(l.days IS NOT NULL AND l.brought_at + l.days * interval '1 day' <= ${now})`;

/**
 * Changes what is said of a list. One that is turned on is looked for again among what is
 * stored: what arrived while it was off was not compared with it. The same for one that was past
 * its date and is good again with the days that it is given.
 */
export async function updateIndicatorList(
  client: PoolClient,
  id: string,
  { name, origin, terms, days, enabled }: ListDraft & { enabled: boolean },
  now: Date,
): Promise<'done' | 'taken'> {
  try {
    await client.query(
      `UPDATE indicator_lists l
          SET name = $2, origin = $3, terms = $4, days = $5, enabled = $6,
              looked_version = CASE
                WHEN $6 AND NOT l.enabled THEN 0
                WHEN ${wasPast('$7::timestamptz')}
                 AND ($5::integer IS NULL OR l.brought_at + $5::integer * interval '1 day' > $7)
                THEN 0
                ELSE l.looked_version END
        WHERE l.id = $1`,
      [id, name, origin, terms, days, enabled, now],
    );
    return 'done';
  } catch (err) {
    if (isNameTaken(err)) return 'taken';
    throw err;
  }
}

export async function deleteIndicatorList(client: PoolClient, id: string): Promise<void> {
  await client.query('DELETE FROM indicator_lists WHERE id = $1', [id]);
}

// ---------------------------------------------------------------------------
// What a list has
// ---------------------------------------------------------------------------

export interface Brought {
  found: Record<IndicatorKind, number>;
  added: number;
  removed: number;
}

/** Rows that travel in one piece. */
const ROWS_AT_ONCE = 1_000;

async function* copyRows(entries: AsyncIterable<ListEntry>): AsyncGenerator<string> {
  let rows: string[] = [];
  for await (const { kind, value, note, link, expiresAt } of entries) {
    const cells = [kind, value, note, link, expiresAt?.toISOString()];
    rows.push(`${cells.map(copyValue).join('\t')}\n`);
    if (rows.length < ROWS_AT_ONCE) continue;
    yield rows.join('');
    rows = [];
  }
  yield rows.join('');
}

/**
 * Puts in the list what a file has. With `replace` what the file does not have leaves. An
 * indicator that the list already had stays as it was brought, with what the file says of it.
 */
export async function bringIndicators(
  client: PoolClient,
  id: string,
  entries: AsyncIterable<ListEntry>,
  { mode, by, at }: { mode: 'replace' | 'add'; by: string; at: Date },
): Promise<Brought | 'full'> {
  await client.query(
    `CREATE TEMPORARY TABLE brought (kind text COLLATE "C", value text COLLATE "C", note text,
       link text, expires_at timestamptz) ON COMMIT DROP`,
  );
  await pipeline(
    Readable.from(copyRows(entries)),
    client.query(copyFrom('COPY brought FROM STDIN')),
  );
  // Without knowing how many there are PostgreSQL would join a million of them one by one.
  await client.query('ANALYZE brought');
  // What was past its date and is good again was compared with nothing meanwhile: the whole list,
  // or the indicators that had a date of their own and come with another one. They are not new,
  // so everything in the list is looked for again in what is stored, as when it is turned on.
  const { rows: versions } = await client.query<{ version: number }>(
    `UPDATE indicator_lists l
        SET version = l.version + 1, brought_by = $2, brought_at = $3,
            looked_version = CASE
              WHEN ${wasPast('$3::timestamptz')} OR EXISTS (
                SELECT 1 FROM indicators i JOIN brought b ON b.kind = i.kind AND b.value = i.value
                 WHERE i.list_id = l.id AND i.expires_at <= $3
                   AND (b.expires_at IS NULL OR b.expires_at > $3))
              THEN 0
              ELSE l.looked_version END
      WHERE l.id = $1 RETURNING l.version`,
    [id, by, at],
  );
  const { rows: put } = await client.query<{ added: string }>(
    `WITH put AS (
       INSERT INTO indicators AS i (list_id, kind, value, note, link, expires_at, added_in, added_at)
       SELECT DISTINCT ON (kind, value) $1::uuid, kind, value, note, link, expires_at, $2, $3::timestamptz
         FROM brought ORDER BY kind, value
       ON CONFLICT (list_id, kind, value) DO UPDATE
          SET note = excluded.note, link = excluded.link, expires_at = excluded.expires_at
        WHERE (i.note, i.link, i.expires_at)
              IS DISTINCT FROM (excluded.note, excluded.link, excluded.expires_at)
       RETURNING added_in = $2 AS added)
     SELECT count(*) FILTER (WHERE added) AS added FROM put`,
    [id, versions[0]?.version, at],
  );
  let removed = 0;
  if (mode === 'replace') {
    const { rowCount } = await client.query(
      `DELETE FROM indicators i WHERE i.list_id = $1
          AND NOT EXISTS (SELECT 1 FROM brought b WHERE b.kind = i.kind AND b.value = i.value)`,
      [id],
    );
    removed = rowCount ?? 0;
  }
  const { rows: kinds } = await client.query<{ kind: string; has: string; found: string }>(
    `SELECT kind, count(DISTINCT value) FILTER (WHERE own) AS has,
            count(DISTINCT value) FILTER (WHERE NOT own) AS found
       FROM (SELECT kind, value, true AS own FROM indicators WHERE list_id = $1
             UNION ALL SELECT kind, value, false FROM brought) every
      GROUP BY kind`,
    [id],
  );
  const has: Record<IndicatorKind, number> = { address: 0, domain: 0, file: 0 };
  const found: Record<IndicatorKind, number> = { address: 0, domain: 0, file: 0 };
  for (const row of kinds) {
    const kind = indicatorKindSchema.parse(row.kind);
    has[kind] = toCount(row.has);
    found[kind] = toCount(row.found);
  }
  await client.query(
    `UPDATE indicator_lists SET ${Object.values(KIND_COLUMNS)
      .map((column, i) => `${column} = $${i + 2}`)
      .join(', ')} WHERE id = $1`,
    [id, has.address, has.domain, has.file],
  );
  const { rows: all } = await client.query<{ n: string }>(
    'SELECT sum(addresses + domains + files) AS n FROM indicator_lists',
  );
  if (toCount(all[0]?.n) > MAX_INDICATORS) return 'full';
  return { found, added: toCount(put[0]?.added), removed };
}

interface IndicatorRow {
  kind: string;
  value: string;
  note: string | null;
  link: string | null;
  added_at: Date;
  expires_at: Date | null;
}

const toIndicator = (row: IndicatorRow): Indicator =>
  indicatorSchema.parse({
    kind: row.kind,
    value: row.value,
    note: row.note,
    link: row.link,
    addedAt: row.added_at.toISOString(),
    expiresAt: row.expires_at?.toISOString() ?? null,
  });

/** A page of what a list has, by name. `q` is how the value begins. */
export async function listIndicators(
  db: Queryable,
  id: string,
  { q, kind, offset, limit }: IndicatorsQuery,
): Promise<IndicatorPage> {
  const params = new SqlParams();
  const conditions = [`i.list_id = ${params.add(id)}`];
  if (kind !== undefined) conditions.push(`i.kind = ${params.add(kind)}`);
  if (q) {
    const begins = `${q.toLowerCase().replaceAll(/[\\%_]/g, '\\$&')}%`;
    conditions.push(`i.value LIKE ${params.add(begins)}`);
  }
  const where = whereClause(conditions);
  const { rows: counted } = await db.query<{ n: string }>(
    `SELECT count(*) AS n FROM indicators i ${where}`,
    params.values,
  );
  const page = `LIMIT ${params.add(limit)} OFFSET ${params.add(offset)}`;
  const { rows } = await db.query<IndicatorRow>(
    `SELECT i.kind, i.value, i.note, i.link, i.added_at, i.expires_at
       FROM indicators i ${where} ORDER BY i.kind, i.value ${page}`,
    params.values,
  );
  return { items: rows.map(toIndicator), total: toCount(counted[0]?.n) };
}

// ---------------------------------------------------------------------------
// Comparing them with the events
// ---------------------------------------------------------------------------

export interface FoundIndicator extends Indicator {
  listId: string;
  list: string;
}

/** Which of these values are in a list that is on, and good at `now`. */
export async function findIndicators(
  db: Queryable,
  values: readonly IndicatorValue[],
  now: Date,
): Promise<FoundIndicator[]> {
  if (values.length === 0) return [];
  const { rows } = await db.query<IndicatorRow & { list_id: string; list: string }>(
    `SELECT i.kind, i.value, i.note, i.link, i.added_at, i.expires_at, l.id AS list_id,
            l.name AS list
       FROM (SELECT DISTINCT * FROM unnest($2::text[], $3::text[]) AS a(kind, value)) a
       JOIN indicators i ON i.value = a.value AND i.kind = a.kind
       JOIN indicator_lists l ON l.id = i.list_id
      WHERE l.tenant_id = $1 AND ${inForce('$4::timestamptz')}
      ORDER BY i.kind, i.value, lower(l.name)`,
    [DEFAULT_TENANT_ID, values.map(({ kind }) => kind), values.map(({ value }) => value), now],
  );
  return rows.map((row) => ({ ...toIndicator(row), listId: row.list_id, list: row.list }));
}

/** What is new in a list and has not been looked for among the events that were stored. */
const PENDING = 'i.added_in > l.looked_version';

/**
 * Hands over every indicator that is good at `now`, in no order and possibly more than once.
 * With `pending` only those that wait to be looked for.
 */
export async function readIndicators(
  pool: Pool,
  now: Date,
  onIndicator: (indicator: IndicatorValue) => void,
  { pending = false }: { pending?: boolean } = {},
): Promise<void> {
  // `COPY` takes no parameters; the date comes from `toISOString`.
  const at = `'${now.toISOString()}'::timestamptz`;
  const sql = `COPY (SELECT i.kind, i.value FROM indicators i JOIN indicator_lists l ON l.id = i.list_id
    WHERE ${inForce(at)}${pending ? ` AND ${PENDING}` : ''}) TO STDOUT`;
  await withClient(pool, async (client) => {
    let rows = 0;
    // What a value can be has none of the marks that this format writes in another way.
    for await (const line of readLines(client.query(copyTo(sql)))) {
      const tab = line.indexOf('\t');
      const kind = indicatorKindSchema.parse(line.slice(0, tab));
      onIndicator({ kind, value: line.slice(tab + 1) });
      rows += 1;
      // As in `readList`: there can be millions, and the events do not wait for them.
      if (rows % ROWS_AT_ONCE === 0) await setImmediate();
    }
  });
}

/** How many there are to compare with, and what changes when any of the lists does. */
export async function readIndicatorsState(
  db: Queryable,
  now: Date,
): Promise<{ total: number; state: string }> {
  const { rows } = await db.query<{ total: string | null; state: string | null }>(
    `SELECT sum(addresses + domains + files) AS total,
            string_agg(id || ' ' || version, ',' ORDER BY id) AS state
       FROM indicator_lists l
      WHERE l.tenant_id = $1 AND l.enabled AND (l.days IS NULL OR ${GOOD_UNTIL} > $2)`,
    [DEFAULT_TENANT_ID, now],
  );
  return { total: toCount(rows[0]?.total), state: rows[0]?.state ?? '' };
}

/** Whether there is anything to compare the events with. */
export async function hasIndicators(db: Queryable, now: Date): Promise<boolean> {
  return (await readIndicatorsState(db, now)).total > 0;
}

export interface ListMatches {
  /** The name of the list, as the events have it. */
  list: string;
  times: number;
  last: string;
}

/** Adds to what each list has found among what arrived. */
export async function countIndicatorMatches(
  db: Queryable,
  matches: readonly ListMatches[],
): Promise<void> {
  if (matches.length === 0) return;
  await db.query(
    `UPDATE indicator_lists l
        SET matches = l.matches + m.times, last_match = greatest(l.last_match, m.last)
       FROM unnest($2::text[], $3::bigint[], $4::timestamptz[]) AS m(list, times, last)
      WHERE l.tenant_id = $1 AND l.name = m.list`,
    [
      DEFAULT_TENANT_ID,
      matches.map(({ list }) => list),
      matches.map(({ times }) => times),
      matches.map(({ last }) => last),
    ],
  );
}

// ---------------------------------------------------------------------------
// Looking for what is new among what is stored
// ---------------------------------------------------------------------------

export interface ListToLookFor {
  id: string;
  name: string;
  /** What it had when it began: what comes later waits for another look. */
  version: number;
}

/** The lists that are on, with something that has not been looked for. */
export async function listsToLookFor(db: Queryable, now: Date): Promise<ListToLookFor[]> {
  const { rows } = await db.query<ListToLookFor>(
    `SELECT l.id, l.name, l.version FROM indicator_lists l
      WHERE l.tenant_id = $1 AND l.enabled AND l.looked_version < l.version
        AND (l.days IS NULL OR ${GOOD_UNTIL} > $2) ORDER BY l.id`,
    [DEFAULT_TENANT_ID, now],
  );
  return rows;
}

export interface LookBackProgress {
  state: 'running' | 'done' | 'too-many' | 'failed';
  from: Date;
  to: Date;
  done: Date;
  events: number;
  /** How many events each list had, by its id. */
  found: ReadonlyMap<string, number>;
}

/** Writes how a look goes; what is over is not looked for again. */
export async function noteLookBack(
  db: Queryable,
  lists: readonly ListToLookFor[],
  { state, from, to, done, events, found }: LookBackProgress,
): Promise<void> {
  await db.query(
    `UPDATE indicator_lists l
        SET look_state = $4, look_from = $5, look_to = $6, look_done = $7, look_events = $8,
            look_found = m.found,
            looked_version = CASE WHEN $4 = 'running' THEN l.looked_version ELSE m.version END
       FROM unnest($1::uuid[], $2::integer[], $3::bigint[]) AS m(id, version, found)
      WHERE l.id = m.id`,
    [
      lists.map(({ id }) => id),
      lists.map(({ version }) => version),
      lists.map(({ id }) => found.get(id) ?? 0),
      state,
      from,
      to,
      done,
      events,
    ],
  );
}

/** A look that stopped halfway. It is asked for again within a minute. */
export async function failLookBacks(db: Queryable): Promise<void> {
  await db.query(
    `UPDATE indicator_lists SET look_state = 'failed' WHERE tenant_id = $1 AND look_state = 'running'`,
    [DEFAULT_TENANT_ID],
  );
}
