/**
 * PostgreSQL `EventStore` (ARCHITECTURE §2.3, §8). Events are written with one `COPY` per
 * chunk of at most 1,000 (S20b): the rows travel as text after the statement, so no SQL is
 * built from event content, and PostgreSQL reads them without the arrays and the plan that
 * an `INSERT` of as many needs.
 *
 * When PostgreSQL refuses the data of a chunk (a value an index cannot hold, text jsonb
 * does not take), the events it refuses are found and returned and the others are stored
 * (S16-R09): one event the database can never store must not fail its batch, which every
 * shipper would then send again without end. The chunk is stored again in one transaction,
 * as a group behind a savepoint; a group PostgreSQL refuses is rolled back and stored as
 * two halves, and so on down to the events it refuses on their own. Any other error (a
 * lost connection, a deadlock, a full disk) rolls the transaction back and is thrown, so
 * a chunk is stored without its refused events or not at all.
 */
import { pipeline } from 'node:stream/promises';
import type { NormalizedEvent } from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { from as copyFrom } from 'pg-copy-streams';
import { isTransientWriteError } from '../pipeline/orchestrator.js';
import type { EventStore, RefusedEvent } from '../pipeline/types.js';
import { daysBefore, forgetCounts, type EventDays } from './event-days.js';
import { packFields } from './event-fields.js';
import { timesStored } from './events-stored.js';
import { withClient, withTransaction } from './sql.js';

/** Events per `COPY` (ARCHITECTURE §12: at most one statement per 1,000). */
export const COPY_CHUNK_SIZE = 1000;

/** The statement that rows of `copyRow` follow, into `events` or a table like it. */
export const copyInto = (table: string): string => `COPY ${table} (
  id, ts, ingested_at, source, host, category, action, outcome, user_name, src_ip, src_port,
  message, fields, fields_absent, fields_version, stream_id
) FROM STDIN`;
const COPY_EVENTS = copyInto('events');

/** What means something to `COPY` in its text format, and how it is written as itself. */
const ESCAPED: Readonly<Record<string, string>> = {
  '\\': '\\\\',
  '\t': '\\t',
  '\n': '\\n',
  '\r': '\\r',
};

/** A value of a row in the text format; `\N` is null. */
export function copyValue(value: string | number | null | undefined): string {
  if (value === null || value === undefined) return '\\N';
  if (typeof value === 'number') return String(value);
  return value.replaceAll(/[\\\t\n\r]/g, (mark) => ESCAPED[mark] ?? mark);
}

/** The row of an event, in the order of `copyInto`: a tab between values, a line each. */
export function copyRow(event: NormalizedEvent, streamId: string | null): string {
  // Each value once (§8.6). The names of `absent` are the rules' own, so an array of them
  // needs no quotes.
  const { fields, absent, version } = packFields(event);
  const values = [
    event.id,
    event.ts,
    event.ingestedAt,
    event.source,
    event.host,
    event.category,
    event.action,
    event.outcome,
    event.user,
    event.srcIp,
    event.srcPort,
    event.message,
    JSON.stringify(fields),
    absent === null ? null : `{${absent.join(',')}}`,
    version,
    streamId,
  ];
  return `${values.map(copyValue).join('\t')}\n`;
}

/** Stores all of the events or, when it throws, none. */
async function copyEvents(
  client: PoolClient,
  events: readonly NormalizedEvent[],
  streamId: string | null,
): Promise<void> {
  const rows = events.map((event) => copyRow(event, streamId)).join('');
  await pipeline([rows], client.query(copyFrom(COPY_EVENTS)));
}

/**
 * A refused group of at most this many events is stored one event at a time instead of
 * in halves. Halving finds one refused event among a thousand in about twenty statements;
 * at the bottom it only adds statements, and a chunk in which every event is refused
 * would take two per event instead of little more than one.
 */
export const SMALL_GROUP = 8;

/** The parts a refused group is stored as: halves, or single events for a small one. */
export function splitGroup<T>(group: readonly T[]): T[][] {
  if (group.length <= SMALL_GROUP) return group.map((event) => [event]);
  const half = Math.ceil(group.length / 2);
  return [group.slice(0, half), group.slice(half)];
}

/**
 * Store a group inside the caller's transaction, behind a savepoint. When PostgreSQL
 * refuses its data the group is undone and its parts are stored instead; a single event
 * it refuses is added to `refused`. Any other error is thrown with the savepoint open:
 * the caller rolls the whole transaction back.
 *
 * The work grows with the number of refused events, never with its square: one refused
 * event among 1,000 takes 23 statements, and 1,000 refused events take 1,255, each of which
 * stores nothing (`test/db/events-write.test.ts`). The transaction covers
 * one chunk and holds no lock another insert waits for.
 */
async function storeGroup(
  client: PoolClient,
  group: readonly NormalizedEvent[],
  streamId: string | null,
  refused: RefusedEvent[],
): Promise<void> {
  await client.query('SAVEPOINT events_group');
  try {
    await copyEvents(client, group, streamId);
  } catch (err) {
    if (isTransientWriteError(err)) throw err;
    // `ROLLBACK TO` undoes the group and keeps the savepoint; `RELEASE` ends it.
    await client.query('ROLLBACK TO SAVEPOINT events_group; RELEASE SAVEPOINT events_group');
    const [only] = group;
    if (group.length === 1 && only !== undefined) refused.push({ id: only.id, error: err });
    else for (const part of splitGroup(group)) await storeGroup(client, part, streamId, refused);
    return;
  }
  await client.query('RELEASE SAVEPOINT events_group');
}

/**
 * Store events inside the caller's transaction (S17): a connector's position commits with
 * them, or neither does. Returns the events PostgreSQL refuses, which are not stored, as
 * `insertMany` does; any other error is thrown and the caller rolls back.
 */
export async function insertEventsInTransaction(
  client: PoolClient,
  events: readonly NormalizedEvent[],
  streamId: string | null,
): Promise<RefusedEvent[]> {
  const refused: RefusedEvent[] = [];
  for (let start = 0; start < events.length; start += COPY_CHUNK_SIZE) {
    await storeGroup(client, events.slice(start, start + COPY_CHUNK_SIZE), streamId, refused);
  }
  await forgetCounts(client, daysBefore(events, Date.now()));
  return refused;
}

/** `days` makes the tables of the days the events belong to, before they are stored (§8.5). */
export function createEventStore(pool?: Pool, days?: EventDays): EventStore {
  return {
    ...(pool && { timesStored: (events, before) => timesStored(pool, events, before) }),
    async insertMany(events, meta) {
      if (events.length === 0) return;
      if (!pool) throw new Error('event store: no database pool configured');
      await days?.ensureFor(events);
      const streamId = meta?.streamId ?? null;
      const refused: RefusedEvent[] = [];
      for (let start = 0; start < events.length; start += COPY_CHUNK_SIZE) {
        const chunk = events.slice(start, start + COPY_CHUNK_SIZE);
        // A day that ended is counted, and gets another count with these (§8.23).
        const ended = daysBefore(chunk, Date.now());
        try {
          // The fast path: one statement, which stores the chunk or nothing.
          if (ended.length === 0) {
            await withClient(pool, (client) => copyEvents(client, chunk, streamId));
          } else {
            await withTransaction(pool, async (client) => {
              await copyEvents(client, chunk, streamId);
              await forgetCounts(client, ended);
            });
          }
        } catch (err) {
          if (isTransientWriteError(err)) throw err;
          await withTransaction(pool, async (client) => {
            for (const part of splitGroup(chunk)) await storeGroup(client, part, streamId, refused);
            await forgetCounts(client, ended);
          });
        }
      }
      return refused.length === 0 ? undefined : refused;
    },
  };
}
