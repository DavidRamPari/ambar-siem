/**
 * How the searches of the dashboard read the database (S20, ARCHITECTURE §8.7). One that no
 * index helps reads every event of its period. So each statement has a deadline, a few run
 * at the same moment, and one nobody waits for any more is stopped: storing events uses the
 * same connections, and has to find one.
 */
import type { Pool, QueryResult, QueryResultRow } from 'pg';
import { withTransaction } from './sql.js';

/** What a search is read through: the pool itself, or a turn with its limits. */
export interface Reader {
  query<R extends QueryResultRow>(text: string, values?: unknown[]): Promise<QueryResult<R>>;
}

/** A statement was given up because its time ran out. */
export class StatementTimeout extends Error {
  constructor(readonly ms: number) {
    super(`the statement took longer than ${ms} ms`);
    this.name = 'StatementTimeout';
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
  /** The longest a statement may take. Nobody waits longer than this for a page. */
  readonly ms: number;
  /** Statements that run at the same moment. The pool has ten connections. */
  readonly atOnce: number;
  /** Statements that may wait for their turn. */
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

/** `query_canceled`: a statement was stopped, by its deadline or because it was asked for. */
const isCancelled = (err: unknown): boolean =>
  err instanceof Error && 'code' in err && err.code === '57014';

/** One statement with a deadline, stopped if `signal` says that nobody waits for it. */
async function readWithin<R extends QueryResultRow>(
  pool: Pool,
  ms: number,
  signal: AbortSignal | undefined,
  text: string,
  values: unknown[],
): Promise<QueryResult<R>> {
  if (signal?.aborted) throw new SearchAbandoned();
  try {
    return await withTransaction(pool, async (client) => {
      // The limit holds until the transaction ends, and the connection keeps its own.
      const { rows } = await client.query<{ pid: number }>(
        `SELECT pg_backend_pid() AS pid, set_config('statement_timeout', $1, true)`,
        [String(ms)],
      );
      let stopping: Promise<unknown> | undefined;
      const stop = () => {
        stopping = pool
          .query('SELECT pg_cancel_backend($1)', [rows[0]?.pid])
          // Without a connection to ask with, the deadline stops it.
          .catch(() => undefined);
      };
      if (signal?.aborted) throw new SearchAbandoned();
      signal?.addEventListener('abort', stop, { once: true });
      try {
        return await client.query<R>(text, values);
      } finally {
        signal?.removeEventListener('abort', stop);
        // Until it is known to have arrived, the cancellation could reach the statement of
        // whoever gets this connection next.
        await stopping;
      }
    });
  } catch (err) {
    if (signal?.aborted) throw new SearchAbandoned();
    if (isCancelled(err)) throw new StatementTimeout(ms);
    throw err;
  }
}

/** Gives each request a reader; `signal` is aborted when its client leaves. */
export type SearchReaders = (signal?: AbortSignal) => Reader;

export function createSearchReaders(
  pool: Pool,
  { ms, atOnce, waiting }: SearchLimits = SEARCH_LIMITS,
): SearchReaders {
  const inTurn = createTurns(atOnce, waiting);
  return (signal) => ({
    query: (text, values = []) => inTurn(() => readWithin(pool, ms, signal, text, values)),
  });
}
