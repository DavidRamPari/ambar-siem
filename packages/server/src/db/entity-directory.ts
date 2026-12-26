/**
 * Notes in the inventory the hosts and the users that appear in what arrives (S28, ARCHITECTURE
 * §8.11): since when Centinela knows each one and when it last had something of it, by its own
 * clock. What it wrote is remembered, so a name costs nothing until an hour later.
 *
 * Whoever controls a host can make names up. One host brings `MAX_BROUGHT` at most, all of them
 * hold `MAX_NOTED`, and nothing that is noted is taken out to make room, so a flood of names
 * hides none of the real ones. A name that nobody said anything of is forgotten a year after it
 * was last seen.
 */
import { DEFAULT_TENANT_ID } from '@centinela/shared';
import type { Pool } from 'pg';
import type { EntityDirectory, SeenName } from '../pipeline/types.js';

/** Names that one host can bring to the inventory. */
export const MAX_BROUGHT = 5_000;
/** Names of all of them. */
export const MAX_NOTED = 50_000;
export const FORGET_AFTER_DAYS = 400;

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

const FORGET = `
DELETE FROM entities WHERE tenant_id = $1 AND stated_at IS NULL AND last_seen < $2`;

const KNOWN = `
SELECT kind, key, last_seen, seen_by FROM entities WHERE tenant_id = $1 AND known_since IS NOT NULL`;

/** `key` is what PostgreSQL makes of a name, which could be the same for two of them. */
const NOTE = `
INSERT INTO entities (tenant_id, kind, key, name, known_since, last_seen, seen_by)
SELECT DISTINCT ON (s.kind, lower(s.name)) $1, s.kind, lower(s.name), s.name, $2, $2, lower(s.by)
  FROM unnest($3::text[], $4::text[], $5::text[]) AS s(kind, name, by)
 ORDER BY s.kind, lower(s.name), s.name
ON CONFLICT (tenant_id, kind, key) DO UPDATE
   SET known_since = least(entities.known_since, excluded.known_since),
       last_seen = greatest(entities.last_seen, excluded.last_seen),
       seen_by = coalesce(entities.seen_by, excluded.seen_by)`;

interface KnownRow {
  kind: string;
  key: string;
  last_seen: Date;
  seen_by: string | null;
}

export interface EntityDirectoryOptions {
  /** Once for each host that has brought too many, and once when there is no more room. */
  onFull?: (host: string | null) => void;
  maxBrought?: number;
  maxNoted?: number;
}

interface Known {
  /** When each name was last written, by its kind and its key. */
  seen: Map<string, number>;
  /** How many names each host has brought. */
  brought: Map<string, number>;
  /** The day it was read. */
  readAt: number;
}

export function createEntityDirectory(
  pool: Pool,
  { onFull, maxBrought = MAX_BROUGHT, maxNoted = MAX_NOTED }: EntityDirectoryOptions = {},
): EntityDirectory {
  let known: Known | undefined;
  const told = new Set<string | null>();

  function tell(host: string | null): void {
    if (told.has(host)) return;
    told.add(host);
    onFull?.(host);
  }

  /** Read again once a day, which is also when what is too old is forgotten. */
  async function read(now: number): Promise<Known> {
    if (known !== undefined && now - known.readAt < DAY_MS) return known;
    await pool.query(FORGET, [DEFAULT_TENANT_ID, new Date(now - FORGET_AFTER_DAYS * DAY_MS)]);
    const { rows } = await pool.query<KnownRow>(KNOWN, [DEFAULT_TENANT_ID]);
    const seen = new Map<string, number>();
    const brought = new Map<string, number>();
    for (const { kind, key, last_seen, seen_by } of rows) {
      seen.set(`${kind} ${key}`, last_seen.getTime());
      if (seen_by !== null) brought.set(seen_by, (brought.get(seen_by) ?? 0) + 1);
    }
    known = { seen, brought, readAt: now };
    return known;
  }

  /** What there is to write of it: nothing within an hour, nor when there is no room. */
  function isDue({ seen, brought }: Known, { kind, name, by }: SeenName, now: number): boolean {
    const id = `${kind} ${name.toLowerCase()}`;
    const last = seen.get(id);
    if (last !== undefined) {
      if (now - last < HOUR_MS) return false;
      seen.set(id, now);
      return true;
    }
    const host = by.toLowerCase();
    const count = brought.get(host) ?? 0;
    if (seen.size >= maxNoted || count >= maxBrought) {
      tell(count >= maxBrought ? host : null);
      return false;
    }
    seen.set(id, now);
    brought.set(host, count + 1);
    return true;
  }

  return {
    async note(names, at) {
      const now = at.getTime();
      const state = await read(now);
      const due = [...names].filter((name) => isDue(state, name, now));
      if (due.length === 0) return;
      try {
        await pool.query(NOTE, [
          DEFAULT_TENANT_ID,
          at,
          due.map(({ kind }) => kind),
          due.map(({ name }) => name),
          due.map(({ by }) => by),
        ]);
      } catch (err) {
        // What was not written is not known: it is read again before the next one.
        known = undefined;
        throw err;
      }
    },
  };
}
