/** The last hunt of each rule and what it found (`hunts`, ARCHITECTURE §5.7). */
import {
  bucketSchema,
  huntStateSchema,
  type Hunt,
  type HuntState,
  type NormalizedEvent,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { z } from 'zod';
import { eventsAt } from './events-read.js';
import { toCount } from './sql.js';
import type { Steps } from './time-series.js';

/** A match as it is stored. Its last event is read where it is, as long as it is there. */
const storedMatchSchema = z.object({
  t: z.iso.datetime(),
  /** Its last event. */
  eventId: z.uuid(),
  /** When that one happened, if it is not at `t`: what matched is the silence after it. */
  silentSince: z.iso.datetime().optional(),
  /** How many events it is. */
  events: z.number().int(),
});
export type StoredMatch = z.infer<typeof storedMatchSchema>;

interface HuntRow {
  from_ts: Date;
  to_ts: Date;
  state: string;
  done_to: Date;
  events: string;
  matches: string;
  alerts: string;
  left_out: string;
  first_match: Date | null;
  last_match: Date | null;
  bucket: string;
  utc_offset: number;
  counted: unknown;
  found: unknown;
  started_by: string;
  started_at: Date;
  ended_at: Date | null;
}

const countedSchema = z.record(z.string().regex(/^-?\d+$/), z.number().int());

const fromRow = (
  row: HuntRow,
  found: readonly StoredMatch[],
  events: ReadonlyMap<string, NormalizedEvent>,
): Hunt => ({
  from: row.from_ts.toISOString(),
  to: row.to_ts.toISOString(),
  state: huntStateSchema.parse(row.state),
  doneTo: row.done_to.toISOString(),
  events: toCount(row.events),
  matches: toCount(row.matches),
  alerts: toCount(row.alerts),
  leftOut: toCount(row.left_out),
  firstMatch: row.first_match?.toISOString() ?? null,
  lastMatch: row.last_match?.toISOString() ?? null,
  bucket: bucketSchema.parse(row.bucket),
  utcOffset: row.utc_offset,
  overTime: Object.entries(countedSchema.parse(row.counted))
    .map(([seconds, count]) => [Number(seconds) * 1000, count] as const)
    .sort(([a], [b]) => a - b)
    .map(([ms, count]) => ({ t: new Date(ms).toISOString(), count })),
  found: found.map(({ t, silentSince = null, events: of, eventId }) => ({
    t,
    silentSince,
    events: of,
    event: events.get(eventId) ?? null,
  })),
  startedBy: row.started_by,
  startedAt: row.started_at.toISOString(),
  endedAt: row.ended_at?.toISOString() ?? null,
});

/** The last hunt of a rule; null when it has had none. */
export async function readHunt(pool: Pool, ruleId: string): Promise<Hunt | null> {
  const { rows } = await pool.query<HuntRow>('SELECT * FROM hunts WHERE rule_id = $1', [ruleId]);
  const [row] = rows;
  if (row === undefined) return null;
  const found = z.array(storedMatchSchema).parse(row.found);
  const places = found.map(({ t, silentSince = t, eventId }) => ({ t: silentSince, eventId }));
  const events = await eventsAt(pool, places);
  return fromRow(row, found, new Map(events.map((event) => [event.id, event])));
}

export interface NewHunt {
  ruleId: string;
  from: Date;
  to: Date;
  /** How its matches are counted over time. */
  steps: Steps;
  startedBy: string;
}

/** Of a rule that says something else now, or that is no more. One that is running ends unseen. */
export async function forgetHunt(client: PoolClient, ruleId: string): Promise<void> {
  await client.query('DELETE FROM hunts WHERE rule_id = $1', [ruleId]);
}

/** Writes a hunt down as running, in the place of the last one of its rule. */
export async function writeNewHunt(
  client: PoolClient,
  { ruleId, from, to, steps, startedBy }: NewHunt,
): Promise<void> {
  await forgetHunt(client, ruleId);
  await client.query(
    `INSERT INTO hunts (rule_id, from_ts, to_ts, done_to, bucket, utc_offset, state, started_by,
                        started_at)
     VALUES ($1, $2, $3, $2, $4, $5, 'running', $6, now())`,
    [ruleId, from, to, steps.bucket, steps.utcOffset, startedBy],
  );
}

/** What a hunt knows so far. */
export interface HuntProgress {
  doneTo: Date;
  events: number;
  matches: number;
  alerts: number;
  /** Matches that are not among those because an exception leaves them out. */
  leftOut: number;
  firstMatch: string | null;
  lastMatch: string | null;
  /** Matches by the start of their step, in epoch milliseconds. */
  counted: ReadonlyMap<number, number>;
  /** The newest first. */
  found: readonly StoredMatch[];
}

/** Writes down how far a hunt is, and that it ended when `state` says so. */
export async function writeHunt(
  db: Pool | PoolClient,
  ruleId: string,
  progress: HuntProgress,
  state: HuntState,
): Promise<void> {
  const counted = [...progress.counted].map(([ms, count]) => [String(ms / 1000), count]);
  await db.query(
    `UPDATE hunts SET done_to = $2, events = $3, matches = $4, alerts = $5, first_match = $6,
            last_match = $7, counted = $8, found = $9, state = $10::text, left_out = $11,
            ended_at = CASE WHEN $10::text <> 'running' THEN now() END
      WHERE rule_id = $1`,
    [
      ruleId,
      progress.doneTo,
      progress.events,
      progress.matches,
      progress.alerts,
      progress.firstMatch,
      progress.lastMatch,
      JSON.stringify(Object.fromEntries(counted)),
      JSON.stringify(progress.found),
      state,
      progress.leftOut,
    ],
  );
}

/** Ends the hunts that say they are running; how many there were. */
export async function endHunts(pool: Pool): Promise<number> {
  const { rowCount } = await pool.query(
    `UPDATE hunts SET state = 'stopped', ended_at = now() WHERE state = 'running'`,
  );
  return rowCount ?? 0;
}
