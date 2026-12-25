/**
 * The events that some alerts keep (S35, ARCHITECTURE §7.5), as evidence of a case. They stay
 * in the server when the day they are from leaves it (§8.5).
 */
import type { ArchivedEvent } from '@centinela/shared';
import { AFTER_ALERT_MS, BEFORE_ALERT_MS } from './events-read.js';
import { archivedEventFromRow, EVENT_COLUMNS, type EventRow } from './rows.js';
import type { Reader } from './search-reader.js';

/** Where an event is, and which rules raised the alerts that have it. */
export interface KeptEvent {
  readonly id: string;
  readonly ts: Date;
  readonly rules: readonly string[];
}

/**
 * Every event of these alerts, the first to happen first, and how many of them the server has
 * no more. The id of an event does not say its day: with the times of its alerts PostgreSQL
 * looks for each one in a few days, and `LIMIT` keeps it from reading them whole.
 */
export async function eventsKeptBy(
  db: Reader,
  alertIds: readonly string[],
): Promise<{ kept: KeptEvent[]; missing: number }> {
  const { rows } = await db.query<{ id: string; ts: Date | null; rules: string[] }>(
    `WITH linked AS (
       SELECT ae.event_id AS id, array_agg(DISTINCT a.rule_id) AS rules,
              min(a.first_seen) - $2 * interval '1 millisecond' AS since,
              max(a.last_seen) + $3 * interval '1 millisecond' AS until
         FROM alert_events ae JOIN alerts a ON a.id = ae.alert_id
        WHERE a.id = ANY($1::uuid[])
        GROUP BY ae.event_id
     )
     SELECT l.id, l.rules, found.ts
       FROM linked l
       LEFT JOIN LATERAL (
         SELECT e.ts FROM events e
          WHERE e.id = l.id AND e.ts >= l.since AND e.ts <= l.until
          LIMIT 1
       ) found ON true
      ORDER BY found.ts, l.id`,
    [alertIds, BEFORE_ALERT_MS, AFTER_ALERT_MS],
  );
  const kept = rows.flatMap(({ id, ts, rules }) => (ts === null ? [] : { id, ts, rules }));
  return { kept, missing: rows.length - kept.length };
}

/** Some of those events, whole and in the same order. */
export async function readKept(db: Reader, kept: readonly KeptEvent[]): Promise<ArchivedEvent[]> {
  const [first, last] = [kept[0], kept.at(-1)];
  if (first === undefined || last === undefined) return [];
  const { rows } = await db.query<EventRow & { stream_id: string | null }>(
    `SELECT ${EVENT_COLUMNS}, e.stream_id FROM events e
      WHERE e.id = ANY($1::uuid[]) AND e.ts >= $2 AND e.ts <= $3
      ORDER BY e.ts, e.id`,
    // PostgreSQL counts in microseconds and a date here in milliseconds.
    [kept.map(({ id }) => id), first.ts, new Date(last.ts.getTime() + 1)],
  );
  return rows.map(archivedEventFromRow);
}
