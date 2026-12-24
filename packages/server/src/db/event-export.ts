/**
 * Events as a file (S20, ARCHITECTURE §9): CSV for a spreadsheet, or one JSON object per
 * line, with every field, for another program. They are read page by page and written as
 * they come, so a large file never sits in memory.
 */
import {
  MAX_EXPORTED_EVENTS,
  type EventExportFormat,
  type NormalizedEvent,
} from '@centinela/shared';
import type { KeysetPosition } from './cursor.js';
import { listEvents, type EventConditions, type EventFilter } from './events-read.js';
import type { RunSearch } from './search-reader.js';

const PAGE = 1000;

export const EXPORT_TYPES: Readonly<Record<EventExportFormat, string>> = {
  csv: 'text/csv; charset=utf-8',
  ndjson: 'application/x-ndjson; charset=utf-8',
};

const CSV_COLUMNS: readonly (readonly [
  name: string,
  of: (event: NormalizedEvent) => string | number | undefined,
])[] = [
  ['time', (event) => event.ts],
  ['host', (event) => event.host],
  ['source', (event) => event.source],
  ['category', (event) => event.category],
  ['action', (event) => event.action],
  ['outcome', (event) => event.outcome],
  ['user', (event) => event.user],
  ['source_ip', (event) => event.srcIp],
  ['source_port', (event) => event.srcPort],
  ['message', (event) => event.message],
];

/**
 * Where a spreadsheet that does not divide the cells by commas begins one inside a value: in
 * the languages that write decimals with a comma Excel divides them by `;`, takes a quote in
 * the middle of a cell for a character and ends the row at a line break, and a file opened
 * as text can be divided by tabs. A formula there is as much a formula as at the start.
 */
const BEGINS_ELSEWHERE = /([;\t\r\n])(?=[=+\-@])/g;

/**
 * A cell of a CSV file. A spreadsheet runs a cell that begins with one of these as a
 * formula, and whoever writes a log chooses what it says, so it gets an apostrophe in
 * front, which a spreadsheet reads as "this is text" (OWASP, CSV injection).
 */
export function csvCell(value: string | number | undefined): string {
  if (value === undefined) return '';
  if (typeof value === 'number') return String(value);
  const text = (/^[=+\-@\t\r\n]/.test(value) ? `'${value}` : value).replace(
    BEGINS_ELSEWHERE,
    "$1'",
  );
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

/** The mark that makes Excel read a file as UTF-8, and the names of the columns. */
const CSV_HEAD = `\ufeff${CSV_COLUMNS.map(([name]) => name).join(',')}\r\n`;

const csvLine = (event: NormalizedEvent): string =>
  `${CSV_COLUMNS.map(([, of]) => csvCell(of(event))).join(',')}\r\n`;
const jsonLine = (event: NormalizedEvent): string => `${JSON.stringify(event)}\n`;

/**
 * The file, in pieces, newest event first. Each page is a search of its own, so whoever
 * takes a file slowly does not keep a turn, nor run out of time.
 */
export async function* exportEvents(
  run: RunSearch,
  conditions: EventConditions,
  format: EventExportFormat,
  most: number = MAX_EXPORTED_EVENTS,
): AsyncGenerator<string> {
  const line = format === 'csv' ? csvLine : jsonLine;
  if (format === 'csv') yield CSV_HEAD;
  let after: KeysetPosition | undefined;
  for (let left = most; left > 0;) {
    const from: EventFilter = { ...conditions, after, limit: Math.min(PAGE, left) };
    const page = await run((db) => listEvents(db, from));
    if (page.items.length > 0) yield page.items.map(line).join('');
    left -= page.items.length;
    const last = page.items[page.items.length - 1];
    if (page.nextCursor === null || last === undefined) return;
    after = { ts: last.ts, id: last.id };
  }
}
