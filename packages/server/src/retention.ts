/**
 * Keeps the days `events` is divided into while the server runs (S19, ARCHITECTURE §8.5):
 * makes the tables of the next days before they begin and removes the days past the
 * retention. It reads the wall clock and is outside the detection engine.
 *
 * Nothing is removed before the first interval has passed since the start. The log says at
 * the start which days would go, so whoever wrote 9 where 90 was meant can stop the server
 * in time: a removed day does not come back.
 */
import type { Pool } from 'pg';
import {
  dayName,
  daysToRemove,
  DAYS_AHEAD,
  ensureEventDays,
  isLockTimeout,
  readEventDays,
  removeEventDay,
  removeOldStrays,
  type RemovedDay,
  type RetentionPolicy,
} from './db/event-days.js';
import type { Logger } from './logger.js';

/** Between two runs, and between the start and the first one. */
export const RETENTION_INTERVAL_MS = 10 * 60_000;

/** What a search locks of each day it reads: its table and its eight indexes. */
const LOCKS_PER_DAY = 9;

export interface RetentionRunner {
  /** Make the days that are missing and remove those that are due; returns the days removed. */
  runOnce(): Promise<RemovedDay[]>;
  /** Make today's table, say what the policy will remove, and run every interval. */
  start(): void;
  /** No more runs; settles once the one in progress has finished with its day. */
  stop(): Promise<void>;
}

export interface RetentionOptions {
  pool: Pool;
  policy: RetentionPolicy;
  log: Pick<Logger, 'info' | 'warn' | 'error'>;
  now?: () => Date;
  intervalMs?: number;
}

/**
 * PostgreSQL's lock table is made for a few relations per connection, and a search with no
 * range reads every day with its indexes. Returns the `max_locks_per_transaction` with
 * which every connection of the pool can do so at once, or null when it is enough already.
 */
export async function locksToRaise(pool: Pool, days: number): Promise<number | null> {
  const { rows } = await pool.query<{ per_transaction: number; transactions: number }>(
    `SELECT current_setting('max_locks_per_transaction')::int AS per_transaction,
            current_setting('max_connections')::int +
            current_setting('max_prepared_transactions')::int AS transactions`,
  );
  const [settings] = rows;
  if (settings === undefined) return null;
  const needed = (pool.options.max * (days + 1) * LOCKS_PER_DAY) / settings.transactions;
  return needed <= settings.per_transaction ? null : 2 ** Math.ceil(Math.log2(needed));
}

export function createRetentionRunner(options: RetentionOptions): RetentionRunner {
  const { pool, policy, log } = options;
  const now = options.now ?? (() => new Date());
  const intervalMs = options.intervalMs ?? RETENTION_INTERVAL_MS;
  let timer: NodeJS.Timeout | undefined;
  let running: Promise<RemovedDay[]> | undefined;
  let starting: Promise<void> | undefined;
  let stopped = false;
  /** The days that always stay took more than the limit in the last run. */
  let overLimit = false;

  async function run(): Promise<RemovedDay[]> {
    const at = now();
    await ensureEventDays(pool, at);
    const removed: RemovedDay[] = [];
    for (const removal of daysToRemove(await readEventDays(pool), policy, at)) {
      if (stopped) return removed;
      const day = await removeEventDay(pool, removal, at);
      if (day === null) continue;
      removed.push(day);
      log.info(day, 'a day of events was removed');
    }
    if (policy.days !== null) {
      const events = await removeOldStrays(pool, policy.days, at);
      if (events > 0) log.info({ events }, 'events past the retention were removed');
    }
    if (policy.maxBytes !== null) {
      const bytes = (await readEventDays(pool)).reduce((sum, day) => sum + day.bytes, 0);
      if (bytes > policy.maxBytes && !overLimit) {
        log.warn(
          { bytes, limit: policy.maxBytes },
          'the last two days of events, which are never removed, take more than EVENT_RETENTION_GB',
        );
      }
      overLimit = bytes > policy.maxBytes;
    }
    return removed;
  }

  // One run at a time: removing a large first backlog can take longer than the interval.
  const runOnce = (): Promise<RemovedDay[]> => {
    running ??= run().finally(() => {
      running = undefined;
    });
    return running;
  };

  function report(err: unknown): void {
    if (isLockTimeout(err)) {
      log.info('the days of events are in use by a long search; the next run tries again');
    } else log.error({ err }, 'keeping the days of events failed; the next run tries again');
  }

  async function begin(): Promise<void> {
    const at = now();
    await ensureEventDays(pool, at);
    const days = await readEventDays(pool);
    const due = daysToRemove(days, policy, at).map((removal) => removal.day);
    const [oldest] = due;
    const newest = due.at(-1);
    if (oldest !== undefined && newest !== undefined) {
      log.warn(
        {
          days: due.length,
          from: dayName(oldest.startMs),
          to: dayName(newest.startMs),
          bytes: due.reduce((sum, day) => sum + day.bytes, 0),
          minutes: Math.round(intervalMs / 60_000),
        },
        'days of events past the retention will be removed; stop the server to keep them',
      );
    }
    const kept = Math.max(days.length, policy.days === null ? 0 : policy.days + 1 + DAYS_AHEAD);
    const locks = await locksToRaise(pool, kept);
    if (locks !== null) {
      log.warn(
        { days: kept, max_locks_per_transaction: locks },
        "searches over every day can exhaust PostgreSQL's lock table; raise max_locks_per_transaction",
      );
    }
  }

  return {
    runOnce,
    start() {
      if (timer !== undefined) return;
      starting = begin().catch(report);
      timer = setInterval(() => {
        runOnce().catch(report);
      }, intervalMs);
      timer.unref();
    },
    async stop() {
      stopped = true;
      clearInterval(timer);
      await starting;
      await running?.catch(() => undefined);
    },
  };
}
