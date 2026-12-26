/**
 * Small helpers for hand-written, parameterized SQL (D-002). Values always travel as
 * parameters; only fixed SQL fragments written in this folder are concatenated.
 */
import { LEVELS } from '@centinela/shared';
import type { Pool, PoolClient, QueryResult, QueryResultRow } from 'pg';

/** Collects positional parameters: `params.add(value)` returns its placeholder (`$n`). */
export class SqlParams {
  readonly values: unknown[] = [];

  add(value: unknown): string {
    this.values.push(value);
    return `$${this.values.length}`;
  }
}

/** `WHERE a AND b ...`, or an empty string without conditions. */
export function whereClause(conditions: readonly string[]): string {
  return conditions.length === 0 ? '' : `WHERE ${conditions.join(' AND ')}`;
}

/** The loss of a connection reaches the caller through the statement that finds it gone. */
const ignoreClientError = (): void => undefined;

/**
 * Run `fn` on one client of the pool.
 *
 * A client checked out of the pool has no listener for its `error` event, which pg emits
 * when the connection is lost, and Node ends the process on an `error` event nobody
 * listens for: PostgreSQL restarting in the middle of a transaction took the server down
 * with it (S16-R12). The helper listens for as long as it holds the client. Nothing is
 * hidden by that: the statement in progress, or the next one, rejects, a transaction died
 * with its connection, and the pool discards a client it can no longer query.
 */
export async function withClient<T>(
  pool: Pool,
  fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  client.on('error', ignoreClientError);
  try {
    return await fn(client);
  } finally {
    client.off('error', ignoreClientError);
    client.release();
  }
}

/** What a transaction does last, with everything that was left for it. */
export type LastWork<T> = (client: PoolClient, pool: Pool, left: readonly T[]) => Promise<void>;

/** What each transaction in progress has left for its end. */
const endings = new WeakMap<PoolClient, Map<LastWork<unknown>, unknown[]>>();

/**
 * Leave something for the end of the transaction of `client`, where `work` gets all of it at once,
 * right before the commit. It is for work that takes a lock that many transactions need: with
 * nothing after it, none of them waits for more than a commit, and no two of them for each other.
 */
export function leaveForTheEnd<T>(client: PoolClient, work: LastWork<T>, item: T): void {
  const ending = endings.get(client);
  if (ending === undefined) throw new Error('this can only be done inside withTransaction');
  const last = work as LastWork<unknown>;
  const left = ending.get(last);
  if (left === undefined) ending.set(last, [item]);
  else left.push(item);
}

/** Run `fn` inside a transaction on one client; roll back and rethrow on error. */
export function withTransaction<T>(pool: Pool, fn: (client: PoolClient) => Promise<T>): Promise<T> {
  return withClient(pool, async (client) => {
    const ending = new Map<LastWork<unknown>, unknown[]>();
    endings.set(client, ending);
    try {
      await client.query('BEGIN');
      const result = await fn(client);
      for (const [work, left] of ending) await work(client, pool, left);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw err;
    } finally {
      endings.delete(client);
    }
  });
}

/** PostgreSQL stopped a statement: its time ran out or somebody asked for it. */
export const isCancelled = (err: unknown): boolean =>
  err instanceof Error && 'code' in err && err.code === '57014';

/**
 * Run a statement on `client`, whose process in PostgreSQL is `pid`, and stop it there when
 * `signal` is aborted. It rejects then as any other that is stopped (`isCancelled`), and with
 * the reason of `signal` when it was aborted before.
 */
export async function queryUntil<R extends QueryResultRow>(
  pool: Pool,
  { client, pid }: { client: PoolClient; pid: number | undefined },
  signal: AbortSignal | undefined,
  text: string,
  values?: unknown[],
): Promise<QueryResult<R>> {
  signal?.throwIfAborted();
  let stopping: Promise<unknown> | undefined;
  const stop = () => {
    stopping = pool
      .query('SELECT pg_cancel_backend($1)', [pid])
      // Without a connection to ask with, the statement ends by itself or by its deadline.
      .catch(() => undefined);
  };
  signal?.addEventListener('abort', stop, { once: true });
  try {
    return await client.query<R>(text, values);
  } finally {
    signal?.removeEventListener('abort', stop);
    // Until it is known to have arrived, the cancellation could reach the statement of
    // whoever gets this connection next.
    await stopping;
  }
}

/** `count(*)` arrives as a string (bigint); counts here always fit in a JS number. */
export function toCount(value: string | number | null | undefined): number {
  return value === null || value === undefined ? 0 : Number(value);
}

/** Where a level is among the others, from 1: a level is stored as its name (ARCHITECTURE §7). */
export const levelWeightSql = (column: string): string =>
  `CASE ${column} ${LEVELS.map((level, i) => `WHEN '${level}' THEN ${i + 1}`).join(' ')} END`;
