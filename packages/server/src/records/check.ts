/**
 * Whether what was done is still as it was written (S41, ARCHITECTURE §8.19): goes over the chain
 * from its first link and says which rows were changed, taken away or put in by somebody else than
 * Ámbar. What an administrator already took note of is not said again.
 */
import { DEFAULT_TENANT_ID, type RecordEntry } from '@centinela/shared';
import type { Pool } from 'pg';
import { z } from 'zod';
import { LINKS, NO_LINKS, recordKeyOf, sealAfter, type Link, type LinkRow } from './links.js';

/** The rows that have no link, the oldest first. */
const WITHOUT_LINK = `
  SELECT 'audit' AS kind, r.id AS row_id, r.at, r.actor AS by, r.action, NULL::uuid AS case_id
    FROM audit_log r
   WHERE r.tenant_id = $1
     AND NOT EXISTS (SELECT FROM record_links l
                      WHERE l.tenant_id = $1 AND l.kind = 'audit' AND l.row_id = r.id)
  UNION ALL
  SELECT 'case', r.id, r.at, r.made_by, NULL, r.case_id
    FROM case_entries r
   WHERE r.tenant_id = $1
     AND NOT EXISTS (SELECT FROM record_links l
                      WHERE l.tenant_id = $1 AND l.kind = 'case' AND l.row_id = r.id)
   ORDER BY at, row_id`;

type UnlinkedRow = Pick<LinkRow, 'row_id' | 'at' | 'by' | 'action' | 'case_id'>;

/** The first and the last of some links that go one after another. */
export type Range = [from: number, to: number];

/**
 * One thing that is not as it was written, with what it takes to know it again. `unchecked` is an
 * entry whose seal was made with a link that is not there: nobody can say whether it is as it was
 * written, so it is not taken for one that is.
 */
export type Found =
  | { what: 'changed' | 'unchecked'; link: number; entry: RecordEntry }
  | { what: 'missing'; links: Range; at: Date | null }
  | { what: 'added'; id: string; entry: RecordEntry };

export interface Looked {
  /** Links that are there. */
  entries: number;
  since: Date | null;
  last: Link;
  /** From the first on, how many do not fit; zero when the first one does. */
  wrongFromTheFirst: number;
  changed: number;
  found: Found[];
}

/**
 * What an administrator took note of, as it is in the details of `audit.accept`. `changed` has the
 * entries that cannot be checked too.
 */
const rangeSchema = z.tuple([z.int().positive(), z.int().positive()]);
const takenNoteSchema = z.object({
  changed: z.array(rangeSchema),
  missing: z.array(rangeSchema),
  added: z.array(z.uuid()),
});
export type TakenNote = z.infer<typeof takenNoteSchema>;

/** Goes over every link and every row, and compares. */
export async function lookAtRecords(pool: Pool): Promise<Looked> {
  const key = recordKeyOf(pool);
  const notes: TakenNote[] = [];
  const found: Found[] = [];
  let before = NO_LINKS;
  let entries = 0;
  let since: Date | null = null;
  let lastAt: Date | null = null;
  let wrongFromTheFirst = 0;
  let changed = 0;
  const missing = (from: number, to: number, at: Date | null) => {
    const last = found.at(-1);
    if (last?.what === 'missing' && last.links[1] === from - 1) last.links[1] = to;
    else found.push({ what: 'missing', links: [from, to], at });
  };

  for (;;) {
    const { rows } = await pool.query<LinkRow>(LINKS, [DEFAULT_TENANT_ID, before.link]);
    if (rows.length === 0) break;
    for (const row of rows) {
      const link = Number(row.link);
      since ??= row.linked_at;
      entries += 1;
      // Without the one before it there is nothing to compare its seal with.
      const follows = link === before.link + 1;
      if (!follows) missing(before.link + 1, link - 1, lastAt);
      if (row.says === null) {
        missing(link, link, row.linked_at);
      } else if (!follows) {
        // Its seal was made with the link before it. Taken for good, a hole in the chain was a
        // way to change the entry after it, or to make it the note that hides everything else.
        found.push({ what: 'unchecked', link, entry: entryOf(row) });
      } else if (!sealAfter(before, key, row.linked_at, row.says).equals(row.seal)) {
        if (wrongFromTheFirst === link - 1) wrongFromTheFirst = link;
        changed += 1;
        found.push({ what: 'changed', link, entry: entryOf(row) });
      } else if (row.action === 'audit.accept') {
        const note = takenNoteSchema.safeParse(detailsOf(row.says));
        if (note.success) notes.push(note.data);
      }
      before = { link, seal: row.seal };
      lastAt = row.linked_at;
    }
  }
  const { rows: added } = await pool.query<UnlinkedRow>(WITHOUT_LINK, [DEFAULT_TENANT_ID]);
  for (const row of added) found.push({ what: 'added', id: row.row_id, entry: entryOf(row) });
  return {
    entries,
    since,
    last: before,
    wrongFromTheFirst,
    changed,
    found: withoutNoted(found, notes),
  };
}

/** The details of a row of the audit log, which are the last that it says. */
function detailsOf(says: string): unknown {
  return (JSON.parse(says) as unknown[]).at(-1);
}

function entryOf({ at, by, action, case_id }: UnlinkedRow): RecordEntry {
  // Somebody can write `infinity` in the database, which is no time that can be said.
  const time = at instanceof Date && !Number.isNaN(at.getTime()) ? at.toISOString() : null;
  return { at: time, by, action, case: case_id };
}

function withoutNoted(found: readonly Found[], notes: readonly TakenNote[]): Found[] {
  const inside = (ranges: readonly Range[], [from, to]: Range) =>
    ranges.some(([first, last]) => first <= from && to <= last);
  const changed = notes.flatMap((note) => note.changed);
  const missing = notes.flatMap((note) => note.missing);
  const added = new Set(notes.flatMap((note) => note.added));
  return found.filter((one) => {
    if (one.what === 'missing') return !inside(missing, one.links);
    if (one.what === 'added') return !added.has(one.id);
    return !inside(changed, [one.link, one.link]);
  });
}

/** What was found, as it is written down when somebody takes note of it. */
export function noteOf(found: readonly Found[]): TakenNote {
  const note: TakenNote = { changed: [], missing: [], added: [] };
  for (const one of found) {
    if (one.what === 'added') note.added.push(one.id);
    else if (one.what === 'missing') note.missing.push(one.links);
    else {
      const last = note.changed.at(-1);
      if (last?.[1] === one.link - 1) last[1] = one.link;
      else note.changed.push([one.link, one.link]);
    }
  }
  return note;
}
