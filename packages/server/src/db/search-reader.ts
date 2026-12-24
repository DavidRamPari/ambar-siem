/**
 * How the searches of the dashboard read the database (S20, ARCHITECTURE §8.7). One that no
 * index helps reads every event of its period. So each has a deadline, a few run at the same
 * moment, and one nobody waits for any more is stopped: storing events uses the same
 * connections, and has to find one.
 */
import { performance } from 'node:perf_hooks';
import type { Pool, QueryResult, QueryResultRow } from 'pg';
import { isCancelled, queryUntil, withTransaction } from './sql.js';

/** What a search reads through: the pool itself, or a turn with its limits. */
export interface Reader {
  query<R extends QueryResultRow>(text: string, values?: unknown[]): Promise<QueryResult<R>>;
}

/** A search was given up because its time ran out. */
export class SearchTimeout extends Error {
  constructor(readonly ms: number) {
    super(`the search took longer than ${ms} ms`);
    this.name = 'SearchTimeout';
  }
}

/** There are already as many searches as may run, and as many as may wait. */
export class TooManySearches extends Error {
  constructor() {
    super('too many searches at the same moment');
    this.name = 'TooManySearches';
  }
}

/** Whoever asked for the search left before it ended. */
export class SearchAbandoned extends Error {
  constructor() {
    super('whoever asked for the search left');
    this.name = 'SearchAbandoned';
  }
}

export interface SearchLimits {
  /** The longest a search may take, with all of its statements. Nobody waits longer for a page. */
  readonly ms: number;
  /** Searches that run at the same moment. The pool has ten connections. */
  readonly atOnce: number;
  /** Searches that may wait for their turn. */
  readonly waiting: number;
}

export const SEARCH_LIMITS: SearchLimits = { ms: 20_000, atOnce: 4, waiting: 40 };

/** Runs `atOnce` pieces of work at the same moment; the others wait, first come first served. */
function createTurns(atOnce: number, waiting: number): <T>(work: () => Promise<T>) => Promise<T> {
  let running = 0;
  const queue: (() => void)[] = [];
  return async (work) => {
    if (running < atOnce) running += 1;
    else if (queue.length >= waiting) throw new TooManySearches();
    // Whoever ends hands its place over, so `running` does not change.
    else await new Promise<void>((resolve) => queue.push(resolve));
    try {
      return await work();
    } finally {
      const next = queue.shift();
      if (next) next();
      else running -= 1;
    }
  };
}

/** When a search has to end, on the clock of `performance`, and how long it had. */
interface Deadline {
  readonly at: number;
  readonly ms: number;
}

/** One statement of a search, stopped if `signal` says that nobody waits for it. */
async function readBy<R extends QueryResultRow>(
  pool: Pool,
  { at, ms }: Deadline,
  signal: AbortSignal | undefined,
  text: string,
  values: unknown[],
): Promise<QueryResult<R>> {
  if (signal?.aborted) throw new SearchAbandoned();
  const left = Math.ceil(at - performance.now());
  // To PostgreSQL, zero is no limit at all.
  if (left <= 0) throw new SearchTimeout(ms);
  try {
    return await withTransaction(pool, async (client) => {
      // The limit holds until the transaction ends, and the connection keeps its own.
      const { rows } = await client.query<{ pid: number }>(
        `SELECT pg_backend_pid() AS pid, set_config('statement_timeout', $1, true)`,
        [String(left)],
      );
      return queryUntil<R>(pool, { client, pid: rows[0]?.pid }, signal, text, values);
    });
  } catch (err) {
    if (signal?.aborted) throw new SearchAbandoned();
    if (isCancelled(err)) throw new SearchTimeout(ms);
    throw err;
  }
}

/** Runs one search, of a statement or of several, and gives what it makes of them. */
export type RunSearch = <T>(search: (db: Reader) => Promise<T>) => Promise<T>;

/**
 * Gives each request what to run its searches with; `signal` is aborted when its client
 * leaves. A search has one turn and one deadline for all of its statements.
 */
export function createSearches(
  pool: Pool,
  { ms, atOnce, waiting }: SearchLimits = SEARCH_LIMITS,
): (signal?: AbortSignal) => RunSearch {
  const inTurn = createTurns(atOnce, waiting);
  return (signal) => (search) =>
    inTurn(() => {
      const deadline = { at: performance.now() + ms, ms };
      return search({
        query: (text, values = []) => readBy(pool, deadline, signal, text, values),
      });
    });
}
