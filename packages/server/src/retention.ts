/**
 * Keeps the days `events` is divided into while the server runs (S19, ARCHITECTURE §8.5):
 * makes the tables of the next days before they begin, rebuilds the indexes of the ones that
 * ended (S20b), counts their events (S53) and removes the days past the retention. It reads the wall clock and is
 * outside the detection engine.
 *
 * A removed day does not come back, so two things go slowly. Nothing is removed before the
 * first interval has passed since the start, and the log says at the start which days would
 * go: whoever wrote 9 where 90 was meant can stop the server in time. And when all the
 * history is past the retention at once, because the server was stopped for that long or its
 * clock jumped, it stays until the server has had some days in a row.
 *
 * With an archive (S22, §8.8) nothing leaves before a file has it, and the days that somebody
 * brought back from there leave when their time is over, whatever the policy says.
 */
import type { Pool } from 'pg';
import type { EventArchive } from './archive/index.js';
import { countDay, daysToCount } from './db/day-counts.js';
import {
  dayName,
  DAYS_AHEAD,
  daysToRebuild,
  ensureEventDays,
  isLockFailure,
  planRemovals,
  readEventDays,
  rebuildEventDay,
  removeEventDay,
  removeOldStrays,
  SETTLED_DAYS,
  startOfDayNamed,
  type EventDay,
  type Removal,
  type RemovedDay,
  type RetentionPolicy,
} from './db/event-days.js';
import type { Logger } from './logger.js';

/** Between two runs, and between the start and the first one. */
export const RETENTION_INTERVAL_MS = 10 * 60_000;

/** Days counted in a run (S53). Months of them, after an upgrade, take some hours and no pause. */
const COUNTED_PER_RUN = 10;

/** What a search locks of each day it reads: its table and its five indexes. */
const LOCKS_PER_DAY = 6;

export interface RetentionRunner {
  /** Make the days that are missing and remove those that are due; returns the days removed. */
  runOnce(): Promise<RemovedDay[]>;
  /** Make today's table, say what the policy will remove, and run every interval. */
  start(): void;
  /** No more runs. It waits for a day being removed, and gives up one being rebuilt. */
  stop(): Promise<void>;
}

export interface RetentionOptions {
  pool: Pool;
  policy: RetentionPolicy;
  archive: EventArchive;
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

/** Removals for the log: how many days, the first and the last, and their disk. */
function span(removals: readonly Removal[]) {
  const name = (removal: Removal | undefined) =>
    removal === undefined ? null : dayName(removal.day.startMs);
  return {
    days: removals.length,
    from: name(removals[0]),
    to: name(removals.at(-1)),
    bytes: removals.reduce((sum, { day }) => sum + day.bytes, 0),
  };
}

export function createRetentionRunner(options: RetentionOptions): RetentionRunner {
  const { pool, policy, archive, log } = options;
  const now = options.now ?? (() => new Date());
  const intervalMs = options.intervalMs ?? RETENTION_INTERVAL_MS;
  let timer: NodeJS.Timeout | undefined;
  let running: Promise<RemovedDay[]> | undefined;
  let starting: Promise<void> | undefined;
  const stopping = new AbortController();
  /** The days that always stay took more than the limit in the last run. */
  let overLimit = false;
  /** The last run left the whole history alone, and the log says so already. */
  let waiting = false;
  /** The `max_locks_per_transaction` that the log has asked for. */
  let locksAsked = 0;

  /**
   * The days that the policy is about, and those that somebody brought back from the archive
   * and whose time is over. The rest of these stay, and so does one that is on its way.
   */
  async function readDays(at: Date): Promise<{ days: EventDay[]; over: EventDay[] }> {
    const all = await readEventDays(pool);
    const asked = new Map(
      (await archive.askedDays()).map(({ day, until }) => [startOfDayNamed(day), until]),
    );
    return {
      days: all.filter(({ startMs }) => !asked.has(startMs)),
      over: all.filter(({ startMs }) => {
        const until = asked.get(startMs) ?? null;
        return until !== null && until <= at;
      }),
    };
  }

  /** What there is to remove, and a warning the first time the history has to wait. */
  async function plan(at: Date): Promise<{ due: Removal[]; waits: boolean }> {
    const { days, over } = await readDays(at);
    const { due, waiting: left } = planRemovals(days, policy, at);
    const waits = left.length > 0;
    if (waits && !waiting) {
      log.warn(
        { ...span(left), runsForDays: SETTLED_DAYS },
        'every day before today is past the retention: the server was stopped for longer, or its clock is wrong; they stay until it has run for some days in a row',
      );
    }
    waiting = waits;
    const back = over.map((day): Removal => ({ day, reason: 'restored' }));
    return { due: [...due, ...back], waits };
  }

  /** Says when the lock table is small for searches over this many days. */
  async function checkLocks(days: number): Promise<void> {
    const locks = await locksToRaise(pool, days);
    if (locks === null || locks <= locksAsked) return;
    locksAsked = locks;
    log.warn(
      { days, max_locks_per_transaction: locks },
      "searches over every day can exhaust PostgreSQL's lock table; raise max_locks_per_transaction",
    );
  }

  /** Remove a day, once the archive has it if there is one; null when it stays. */
  const remove = (removal: Removal, at: Date): Promise<RemovedDay | null> =>
    archive.dir === null
      ? removeEventDay(pool, removal, at)
      : archive.removeDay(removal, at, stopping.signal);
  const removeStrays = (days: number, at: Date): Promise<number> =>
    archive.dir === null
      ? removeOldStrays(pool, days, at)
      : archive.removeStrays(days, at, stopping.signal);

  async function rebuild(startMs: number): Promise<void> {
    try {
      const rebuilt = await rebuildEventDay(pool, startMs, stopping.signal);
      if (rebuilt) log.info(rebuilt, 'the indexes of a day that ended were rebuilt');
    } catch (err) {
      // The next start does it.
      if (!stopping.signal.aborted) throw err;
    }
  }

  async function run(): Promise<RemovedDay[]> {
    const at = now();
    await ensureEventDays(pool, at);
    const removed: RemovedDay[] = [];
    const { due, waits } = await plan(at);
    for (const removal of due) {
      if (stopping.signal.aborted) return removed;
      const day = await remove(removal, at);
      if (day === null) continue;
      removed.push(day);
      log.info(day, 'a day of events was removed');
    }
    if (policy.days !== null && !waits) {
      const events = await removeStrays(policy.days, at);
      if (events > 0) log.info({ events }, 'events past the retention were removed');
    }
    if (policy.maxBytes !== null) {
      const { days } = await readDays(at);
      const bytes = days.reduce((sum, day) => sum + day.bytes, 0);
      if (bytes > policy.maxBytes && !overLimit) {
        log.warn(
          { bytes, limit: policy.maxBytes },
          'the last two days of events, which are never removed, take more than EVENT_RETENTION_GB',
        );
      }
      overLimit = bytes > policy.maxBytes;
    }
    // One in each run, so an installation with months of events does not work for hours.
    const [ended] = stopping.signal.aborted ? [] : await daysToRebuild(pool, at);
    if (ended !== undefined) await rebuild(ended);
    // Those that wait because the last attempt found no database, for example.
    archive.resume();
    // Months can come back from the archive at once.
    await checkLocks((await readEventDays(pool)).length);
    for (const startMs of (await daysToCount(pool, at)).slice(0, COUNTED_PER_RUN)) {
      if (stopping.signal.aborted) return removed;
      const counted = await countDay(pool, startMs, at);
      if (counted) log.info(counted, 'the events of a day that ended were counted');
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
    if (isLockFailure(err)) {
      log.info('the days of events are in use by a long search; the next run tries again');
    } else log.error({ err }, 'keeping the days of events failed; the next run tries again');
  }

  async function begin(): Promise<void> {
    const at = now();
    await ensureEventDays(pool, at);
    const { due } = await plan(at);
    if (due.length > 0) {
      log.warn(
        { ...span(due), minutes: Math.round(intervalMs / 60_000) },
        'days of events past the retention will be removed; stop the server to keep them',
      );
    }
    const { length: days } = await readEventDays(pool);
    await checkLocks(Math.max(days, policy.days === null ? 0 : policy.days + 1 + DAYS_AHEAD));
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
      stopping.abort();
      clearInterval(timer);
      await starting;
      await running?.catch(() => undefined);
    },
  };
}
