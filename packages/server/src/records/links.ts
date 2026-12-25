/**
 * The chain of what was done (S41, ARCHITECTURE §8.19): one link for each row of the audit log and
 * of what was done in the cases, in the order in which they were written.
 *
 * A link has a seal of its row and of the link before it. The key comes from SESSION_SECRET, which
 * is not in the database, so whoever can write in the database cannot make another one that fits:
 * a row that they change, take away or put in shows (`check.ts`).
 *
 * A row and its link are of the same transaction. The links come one after another, so each
 * transaction waits for the one before it; that is why they are written right before the commit.
 */
import { createHmac } from 'node:crypto';
import { DEFAULT_TENANT_ID } from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { leaveForTheEnd } from '../db/sql.js';
import { deriveKey } from '../security/seal.js';

/** `audit_log` and `case_entries`. */
export type RecordKind = 'audit' | 'case';

/**
 * What a row says, written by PostgreSQL: as the row is and not as it was given, so it is the same
 * text when it is sealed and when it is checked. `r` is the row.
 */
export const SAYS: Readonly<Record<RecordKind, string>> = {
  audit: `jsonb_build_array('audit', r.tenant_id, r.id, r.seq, extract(epoch FROM r.at),
    r.actor, r.action, r.target, r.ip, r.details)::text`,
  case: `jsonb_build_array('case', r.tenant_id, r.id, r.seq, extract(epoch FROM r.at),
    r.case_id, r.made_by, r.action)::text`,
};

/** A row that was just written and has no link yet. */
export interface NewRow {
  kind: RecordKind;
  id: string;
  /** `SAYS`. */
  says: string;
}

/** One link, which the next one is made from. */
export interface Link {
  link: number;
  seal: Buffer;
}
/** Where a chain begins. */
export const NO_LINKS: Link = { link: 0, seal: Buffer.alloc(32) };

export const recordKey = (sessionSecret: string): Buffer =>
  deriveKey(sessionSecret, 'ambar record links v1');

/** The seal of the link that comes after `before`. */
export function sealAfter(before: Link, key: Buffer, linkedAt: Date, says: string): Buffer {
  return createHmac('sha256', key)
    .update(before.seal)
    .update(`${before.link + 1}\n${linkedAt.toISOString()}\n${says}`, 'utf8')
    .digest();
}

const keys = new WeakMap<Pool, Buffer>();

/** Seal what is written through this pool. Without it, a transaction that writes a row fails. */
export function sealRecordsOf(pool: Pool, sessionSecret: string): void {
  keys.set(pool, recordKey(sessionSecret));
}

export function recordKeyOf(pool: Pool): Buffer {
  const key = keys.get(pool);
  if (key === undefined) throw new Error('sealRecordsOf() was not called for this pool');
  return key;
}

/** Give a row that was written in the transaction of `client` its link, right before the commit. */
export function linkRow(client: PoolClient, row: NewRow): void {
  leaveForTheEnd(client, linkRows, row);
}

async function linkRows(client: PoolClient, pool: Pool, rows: readonly NewRow[]): Promise<void> {
  const key = recordKeyOf(pool);
  await lockLinks(client);
  const head = await lastLink(client);
  if (head.link === 0) {
    // The first ones of all: whatever was written before this version goes in front of them.
    await linkWhatIsThere(client, key);
    return;
  }
  await append(client, key, head, rows, new Date());
}

/** Whoever writes a link has this until the transaction ends. */
export async function lockLinks(client: PoolClient): Promise<void> {
  await client.query(`SELECT pg_advisory_xact_lock(hashtextextended('ambar.record_links', 0))`);
}

export async function lastLink(db: Pool | PoolClient): Promise<Link> {
  const { rows } = await db.query<{ link: string; seal: Buffer }>(
    'SELECT link, seal FROM record_links WHERE tenant_id = $1 ORDER BY link DESC LIMIT 1',
    [DEFAULT_TENANT_ID],
  );
  return rows[0] === undefined ? NO_LINKS : { link: Number(rows[0].link), seal: rows[0].seal };
}

/** Whether a link that was there is there and is the same one. */
export async function hasLink(pool: Pool, { link, seal }: Link): Promise<boolean> {
  const { rowCount } = await pool.query(
    'SELECT FROM record_links WHERE tenant_id = $1 AND link = $2 AND seal = $3',
    [DEFAULT_TENANT_ID, link, seal],
  );
  return link === 0 || rowCount === 1;
}

async function append(
  client: PoolClient,
  key: Buffer,
  head: Link,
  rows: readonly NewRow[],
  now: Date,
): Promise<Link> {
  let last = head;
  const links = rows.map((row) => {
    last = { link: last.link + 1, seal: sealAfter(last, key, now, row.says) };
    return last;
  });
  await client.query(
    `INSERT INTO record_links (tenant_id, linked_at, link, kind, row_id, seal)
     SELECT $1, $2, * FROM unnest($3::bigint[], $4::text[], $5::uuid[], $6::bytea[])`,
    [
      DEFAULT_TENANT_ID,
      now,
      links.map(({ link }) => link),
      rows.map(({ kind }) => kind),
      rows.map(({ id }) => id),
      links.map(({ seal }) => seal),
    ],
  );
  return last;
}

/** Rows or links that are read at a time. */
const BATCH = 1_000;

export interface LinkRow {
  link: string;
  kind: RecordKind;
  row_id: string;
  linked_at: Date;
  seal: Buffer;
  /** What its row says now; null when the row is gone. */
  says: string | null;
  at: Date | number | null;
  by: string | null;
  /** Null for a row that is not of the audit log. */
  action: string | null;
  case_id: string | null;
}

/** The links that come after one, each with what its row says now. */
export const LINKS = `
  SELECT l.link, l.kind, l.row_id, l.linked_at, l.seal, r.*
    FROM record_links l
    LEFT JOIN LATERAL (
      SELECT ${SAYS.audit} AS says, r.at, r.actor AS by, r.action, NULL::uuid AS case_id
        FROM audit_log r
       WHERE l.kind = 'audit' AND r.id = l.row_id
      UNION ALL
      SELECT ${SAYS.case}, r.at, r.made_by, NULL, r.case_id
        FROM case_entries r
       WHERE l.kind = 'case' AND r.tenant_id = l.tenant_id AND r.id = l.row_id
    ) r ON true
   WHERE l.tenant_id = $1 AND l.link > $2
   ORDER BY l.link
   LIMIT ${BATCH}`;

/** The rows of both tables, from the first to the last. */
const EVERY_ROW = `
  SELECT 'audit' AS kind, r.id, ${SAYS.audit} AS says, r.at, r.seq
    FROM audit_log r WHERE r.tenant_id = $1
  UNION ALL
  SELECT 'case', r.id, ${SAYS.case}, r.at, r.seq
    FROM case_entries r WHERE r.tenant_id = $1
  ORDER BY at, kind, seq`;

async function linkWhatIsThere(client: PoolClient, key: Buffer): Promise<void> {
  await client.query(`DECLARE every_row NO SCROLL CURSOR FOR ${EVERY_ROW}`, [DEFAULT_TENANT_ID]);
  const now = new Date();
  let head = NO_LINKS;
  for (;;) {
    const { rows } = await client.query<NewRow>(`FETCH ${BATCH} FROM every_row`);
    if (rows.length === 0) break;
    head = await append(client, key, head, rows, now);
  }
  await client.query('CLOSE every_row');
}

/**
 * Seal every link again with another key: what fits the one before, or this one already, fits it
 * afterwards, and what does not fit goes on not fitting. Returns how many changed.
 */
export async function resealLinks(client: PoolClient, from: Buffer, to: Buffer): Promise<number> {
  await lockLinks(client);
  let stored = NO_LINKS;
  let sealed = NO_LINKS;
  let changed = 0;
  for (;;) {
    const { rows } = await client.query<LinkRow>(LINKS, [DEFAULT_TENANT_ID, stored.link]);
    if (rows.length === 0) return changed;
    const links: number[] = [];
    const seals: Buffer[] = [];
    for (const row of rows) {
      const link = Number(row.link);
      const { says, linked_at: at } = row;
      const fits =
        says !== null &&
        link === stored.link + 1 &&
        [from, to].some((key) => sealAfter(stored, key, at, says).equals(row.seal));
      const seal = fits ? sealAfter(sealed, to, at, says) : row.seal;
      if (!seal.equals(row.seal)) {
        links.push(link);
        seals.push(seal);
      }
      stored = { link, seal: row.seal };
      sealed = { link, seal };
    }
    await client.query(
      `UPDATE record_links l SET seal = n.seal
         FROM unnest($2::bigint[], $3::bytea[]) AS n(link, seal)
        WHERE l.tenant_id = $1 AND l.link = n.link`,
      [DEFAULT_TENANT_ID, links, seals],
    );
    changed += links.length;
  }
}

/** For the start: the rows of a version that did not have links get theirs before anything else. */
export async function linkOldRows(client: PoolClient, pool: Pool): Promise<void> {
  await lockLinks(client);
  if ((await lastLink(client)).link === 0) await linkWhatIsThere(client, recordKeyOf(pool));
}
