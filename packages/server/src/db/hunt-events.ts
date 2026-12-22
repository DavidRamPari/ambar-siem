/**
 * The stored events that a rule could match, in the order they happened (S21, ARCHITECTURE
 * §5.7). PostgreSQL leaves out those that cannot matter, by what the rule needs an event to
 * say, and the engine decides about the rest.
 */
import type { NormalizedEvent } from '@centinela/shared';
import type { Pool } from 'pg';
import type { Wanted } from '../detection/hunt.js';
import { DAY_MS, startOfDay } from './event-days.js';
import { EVENT_COLUMNS, eventFromRow, type EventRow } from './rows.js';
import { wantedCondition } from './search-sql.js';
import { queryUntil, SqlParams, withTransaction } from './sql.js';

/** Events taken at a time. Between two of these the server attends to everything else. */
export const PAGE = 200;
/** The longest PostgreSQL may take to find and sort the events of a day. */
const DAY_LIMIT_MS = 5 * 60 * 1000;

export interface HuntedPeriod {
  /** Epoch milliseconds, both included. */
  readonly fromMs: number;
  readonly toMs: number;
}

/**
 * Hands over the events of the period that `wanted` lets in, oldest first and some at a time.
 * `onDay` is told when a day is over, and when it ended. Each day is read on its own, so the
 * table of one is not held while another is looked at. Rejects when `signal` is aborted.
 */
export async function readWanted(
  pool: Pool,
  wanted: readonly Wanted[],
  { fromMs, toMs }: HuntedPeriod,
  signal: AbortSignal,
  onEvents: (events: NormalizedEvent[]) => Promise<void> | void,
  onDay: (endMs: number) => Promise<void> | void,
): Promise<void> {
  for (let day = startOfDay(fromMs); day <= toMs; day += DAY_MS) {
    signal.throwIfAborted();
    const end = Math.min(toMs + 1, day + DAY_MS);
    await withTransaction(pool, async (client) => {
      const { rows } = await client.query<{ pid: number }>(
        `SELECT pg_backend_pid() AS pid, set_config('statement_timeout', $1, true),
                set_config('cursor_tuple_fraction', '1', true)`,
        [String(DAY_LIMIT_MS)],
      );
      const params = new SqlParams();
      const conditions = [
        `e.ts >= ${params.add(new Date(Math.max(fromMs, day)))}`,
        `e.ts < ${params.add(new Date(end))}`,
        `(${wanted.map((rule) => wantedCondition(rule, params)).join(' OR ')})`,
      ];
      const backend = { client, pid: rows[0]?.pid };
      // Those of one instant in the order of `compareOrderKeys`, as when they arrived.
      const declare = `DECLARE wanted NO SCROLL CURSOR FOR SELECT ${EVENT_COLUMNS} FROM events e
          WHERE ${conditions.join(' AND ')}
          ORDER BY e.ts, e.host COLLATE "C", e.source COLLATE "C", e.id`;
      await queryUntil(pool, backend, signal, declare, params.values);
      for (;;) {
        signal.throwIfAborted();
        const page = await queryUntil<EventRow>(pool, backend, signal, `FETCH ${PAGE} FROM wanted`);
        if (page.rows.length > 0) await onEvents(page.rows.map(eventFromRow));
        if (page.rows.length < PAGE) return;
      }
    });
    await onDay(end);
  }
}
