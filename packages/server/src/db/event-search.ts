/**
 * Which way a search goes to the events (S20-13, ARCHITECTURE §8.7).
 *
 * There are two. One reads the events from the newest and asks each whether it is one of
 * them, which is short when what was asked for is common. The other goes through the index
 * of words, which is short when it is rare. PostgreSQL chooses by how common it believes
 * each word to be, and all that it knows of a rare one is that it is not among the most
 * common of its day. With 28 million events it read them one by one for almost three
 * minutes, to find what the index gives in a tenth of a second. So the newest thousand are
 * looked at first, and what they say decides.
 */
import type { Outcome, Search, SourceType } from '@centinela/shared';
import type { KeysetPosition } from './cursor.js';
import type { Reader } from './search-reader.js';
import { askedInSearch, askedOfColumn, type Asked } from './search-sql.js';
import { SqlParams, toCount, whereClause } from './sql.js';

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

/** The same, for the events that come after a place of the list, newest first. */
export interface Sought extends EventConditions {
  after?: KeysetPosition | undefined;
}

/** `each`: from the newest, asking each event. `index`: those that the index of words gives. */
export type Way = 'each' | 'index';

function askedOf(sought: Sought): Asked[] {
  const asked: Asked[] = [];
  for (const name of ['source', 'host', 'action', 'outcome'] as const) {
    const value = sought[name];
    if (value) asked.push(askedOfColumn(name, value));
  }
  if (sought.search) asked.push(askedInSearch(sought.search));
  return asked;
}

const anIndexHelps = (sought: Sought): boolean =>
  askedOf(sought).some(({ indexed }) => indexed !== undefined);

/**
 * Where to look: the period, and a user and an address, which have an index each. PostgreSQL
 * does know how common those two are.
 */
function placeOf({ from, to, after, user, ip }: Sought, params: SqlParams): string[] {
  const conditions = [`e.ts >= ${params.add(from)}`, `e.ts <= ${params.add(to)}`];
  if (after) {
    conditions.push(
      `(e.ts, e.id) < (${params.add(after.ts)}::timestamptz, ${params.add(after.id)}::uuid)`,
    );
  }
  if (user) conditions.push(`e.user_name = ${params.add(user)}`);
  if (ip) conditions.push(`e.src_ip = ${params.add(ip)}::inet`);
  return conditions;
}

const exactOf = (sought: Sought, params: SqlParams): string[] =>
  askedOf(sought).map(({ exact }) => exact(params));

const indexedOf = (sought: Sought, params: SqlParams): string[] =>
  askedOf(sought).flatMap(({ indexed }) => indexed?.(params) ?? []);

/** The conditions that the events of a search meet, to join with `AND`. */
export const conditionsOf = (way: Way, sought: Sought, params: SqlParams): string[] => [
  ...placeOf(sought, params),
  ...(way === 'index' ? indexedOf(sought, params) : []),
  ...exactOf(sought, params),
];

/**
 * A statement for `columns` of the newest events that a search finds, `most` of them.
 *
 * By the index, the `OFFSET 0` keeps PostgreSQL from seeing the `LIMIT` when it plans how to
 * find them. It would go back to reading from the newest, sure to have enough very soon.
 */
export function newestSql(
  way: Way,
  columns: string,
  sought: Sought,
  params: SqlParams,
  most: number,
): string {
  const where = whereClause(conditionsOf(way, sought, params));
  const from =
    way === 'each' ? `events e ${where}` : `(SELECT * FROM events e ${where} OFFSET 0) e`;
  return `SELECT ${columns} FROM ${from} ORDER BY e.ts DESC, e.id DESC LIMIT ${params.add(most)}`;
}

/** The newest events of the period that are looked at first. */
export const LOOKED_AT_FIRST = 1000;
/**
 * The most that the part of the period to read grows by at a time, and the least. A few
 * events say little of how common something is, and there are ten times more of them by day
 * than by night, so a longer step could read many more than a page needs.
 */
const MOST_GROWTH = 8;
const LEAST_GROWTH = 1.5;
/** The shortest part. A thousand events can be of the same instant. */
const SHORTEST_MS = 60_000;

/** What the newest events of a period say of a search. */
interface Look {
  readonly events: number;
  /** Those of them that it finds. */
  readonly found: number;
  /** The times of the first and the last of them, in epoch milliseconds. */
  readonly oldest: number;
  readonly newest: number;
}

async function lookAtNewest(db: Reader, sought: Sought, most: number): Promise<Look> {
  const params = new SqlParams();
  const exact = exactOf(sought, params).join(' AND ');
  const { rows } = await db.query<{
    events: string;
    found: string;
    oldest: Date | null;
    newest: Date | null;
  }>(
    `SELECT count(*) AS events, count(*) FILTER (WHERE ${exact}) AS found,
            min(e.ts) AS oldest, max(e.ts) AS newest
       FROM (SELECT * FROM events e ${whereClause(placeOf(sought, params))}
              ORDER BY e.ts DESC, e.id DESC LIMIT ${params.add(most)}) AS e`,
    params.values,
  );
  const [row] = rows;
  return {
    events: toCount(row?.events),
    found: toCount(row?.found),
    oldest: row?.oldest?.getTime() ?? 0,
    newest: row?.newest?.getTime() ?? 0,
  };
}

/** What a statement read, and how many of the events that were wanted it had. */
export interface Part<T> {
  readonly found: number;
  readonly value: T;
}

/**
 * What `read` makes of the newest `wanted` events that a search finds, or of all of them when
 * there are fewer. If what was asked for is common, they are read from the newest. If not,
 * through the index, over a part of the period that grows back from its end until it has
 * them: a flood of them last week does not have to be read to show the ones of today. The
 * last statement gives the whole answer and those before it are left.
 */
export async function readNewest<T>(
  db: Reader,
  sought: Sought,
  wanted: number,
  read: (way: Way, part: Sought) => Promise<Part<T>>,
  lookAt: number = LOOKED_AT_FIRST,
): Promise<T> {
  if (!anIndexHelps(sought)) return (await read('each', sought)).value;
  const look = await lookAtNewest(db, sought, lookAt);
  if (look.events < lookAt || look.found >= wanted) return (await read('each', sought)).value;
  const start = sought.from.getTime();
  let length = Math.max(look.newest - look.oldest, SHORTEST_MS);
  let { found } = look;
  let growth = growthFor(found, wanted);
  for (;;) {
    length *= growth;
    const from = Math.max(start, look.newest - length);
    const part = await read('index', { ...sought, from: new Date(from) });
    if (part.found >= wanted || from === start) return part.value;
    growth = part.found > found ? growthFor(part.found, wanted) : MOST_GROWTH;
    found = part.found;
  }
}

/** How much longer the part has to be to have them all, and half as many to be sure. */
const growthFor = (found: number, wanted: number): number =>
  found === 0 ? MOST_GROWTH : Math.min(MOST_GROWTH, Math.max(LEAST_GROWTH, (1.5 * wanted) / found));

/** To see how common something is in a period, this many events in this many places of it. */
const EVENTS_OF_EACH = 50;
const PLACES = 20;

/**
 * The way to all the events of a search, to count them. Reading every event of the period
 * takes less than fetching three of every four, one by one, from what the index says.
 */
export async function wayToAll(db: Reader, sought: EventConditions): Promise<Way> {
  if (!anIndexHelps(sought)) return 'each';
  const params = new SqlParams();
  const exact = exactOf(sought, params).join(' AND ');
  const place = whereClause(placeOf(sought, params));
  const { rows } = await db.query<{ events: string; found: string }>(
    // The newest alone would not do: during an attack all of them can be of it.
    `WITH period AS (SELECT min(e.ts) AS since, max(e.ts) AS until FROM events e ${place})
     SELECT count(*) AS events, count(*) FILTER (WHERE ${exact}) AS found
       FROM period CROSS JOIN generate_series(1, ${PLACES}) AS n CROSS JOIN LATERAL (
         SELECT * FROM events e ${place}
            AND e.ts <= period.since + (period.until - period.since) * (n / ${PLACES}.0)
          ORDER BY e.ts DESC, e.id DESC LIMIT ${EVENTS_OF_EACH}) AS e`,
    params.values,
  );
  const [row] = rows;
  return 4 * toCount(row?.found) >= 3 * toCount(row?.events) ? 'each' : 'index';
}
