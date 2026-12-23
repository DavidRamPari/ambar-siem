/**
 * The stored start of a Linux process, by what Sysmon names it with (S15b, ARCHITECTURE
 * §4.7): for the child of a service that started before the server did.
 */
import type { Pool } from 'pg';
import type { ProcessKey, ProcessStartReader } from '../pipeline/parent-command-lines.js';
import { fieldValueSql } from './event-field-sql.js';
import { EVENT_COLUMNS, eventFromRow, type EventRow } from './rows.js';
import { allOf, EVENT_WORDS, wordsOf } from './search-sql.js';
import { SqlParams, withTransaction } from './sql.js';

/** What a lookup may take. Events wait for it to be stored, so it is better to go without. */
const LOOKUP_LIMIT_MS = 2000;

const distinct = (values: readonly string[]) => [...new Set(values)];
const nameOf = ({ source, host, guid, pid }: ProcessKey) =>
  JSON.stringify([source, host, guid, pid]);

/**
 * Finds them by the words of the GUIDs, which `events_words` has for every event that says
 * one: the process's own events and those of its children. Of a process that was stored
 * twice, once by each of two shippers, the longest command line counts: rsyslog cuts them.
 */
export function createProcessStartReader(
  pool: Pool,
  limitMs: number = LOOKUP_LIMIT_MS,
): ProcessStartReader {
  return async (wanted) => {
    const guids = distinct(wanted.map(({ guid }) => guid));
    const anyGuid = guids.flatMap((guid) => {
      const words = wordsOf([guid], { start: false, end: false });
      return words.length === 0 ? [] : `(${allOf(words)})`;
    });
    if (anyGuid.length === 0) return [];
    const params = new SqlParams();
    const anyOf = (values: readonly string[]) => `ANY (${params.add(distinct(values))}::text[])`;
    const statement = `SELECT ${EVENT_COLUMNS} FROM events e
      WHERE ${EVENT_WORDS} @@ to_tsquery('simple', ${params.add(anyGuid.join(' | '))})
        AND e.action = 'process_start'
        AND e.source = ${anyOf(wanted.map(({ source }) => source))}
        AND e.host = ${anyOf(wanted.map(({ host }) => host))}
        AND ${fieldValueSql('ProcessGuid', params)} = ${anyOf(guids)}
        AND ${fieldValueSql('ProcessId', params)} = ${anyOf(wanted.map(({ pid }) => pid))}
      LIMIT 1000`;
    const { rows } = await withTransaction(pool, async (client) => {
      await client.query(`SELECT set_config('statement_timeout', $1, true)`, [String(limitMs)]);
      return client.query<EventRow>(statement, params.values);
    });
    const names = new Set(wanted.map(nameOf));
    const found = new Map<string, ProcessKey & { commandLine: string }>();
    for (const { source, host, fields } of rows.map(eventFromRow)) {
      const { ProcessGuid: guid, ProcessId: pid, CommandLine: commandLine } = fields;
      if (typeof guid !== 'string' || pid === undefined || typeof commandLine !== 'string')
        continue;
      const start = { source, host, guid, pid: String(pid), commandLine };
      const name = nameOf(start);
      // The statement also gives the id of one of them with the GUID of another.
      if (!names.has(name)) continue;
      if ((found.get(name)?.commandLine.length ?? -1) < commandLine.length) found.set(name, start);
    }
    return [...found.values()];
  };
}
