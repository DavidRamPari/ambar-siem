/**
 * Reads a list of indicators line by line (S27, ARCHITECTURE §5.13), in the ways in which they
 * are published:
 *
 * - one for each line, alone or followed by a comment: `203.0.113.0/24 ; SBL1234`;
 * - a `hosts` file: `0.0.0.0 evil.example`;
 * - CSV with a row of titles, also when it is written as a comment;
 * - an object of JSON in each line.
 *
 * A list is written by somebody else, so nothing in it is trusted: a line has a limit, a value is
 * one of the kinds or it is left out, and what is left out is counted and told.
 */
import { setImmediate } from 'node:timers/promises';
import {
  MAX_INDICATOR_EXAMPLES,
  isStorable,
  type IndicatorProblem,
  type IndicatorProblemCode,
} from '@centinela/shared';
import { readLines } from '../ingest/lines.js';
import { readIndicator, type IndicatorValue } from './read-value.js';

export interface ListEntry extends IndicatorValue {
  readonly note: string | null;
  readonly link: string | null;
  readonly expiresAt: Date | null;
}

/** Longer than any real one; what a line has past it is not read. */
export const MAX_LIST_LINE = 16_384;
export const MAX_INDICATOR_NOTE = 300;
const MAX_LINK = 500;

type Column = 'value' | 'note' | 'link' | 'expires';

/** What the titles of the lists that people publish are called, and in Spanish. */
const TITLES: ReadonlyMap<string, Column> = new Map(
  (
    [
      [
        'value',
        'indicator indicador ioc ioc_value value valor ip ip_address ipv4 ipv6 address direccion ' +
          'dst_ip dest_ip src_ip cidr network red domain dominio host hostname fqdn hash file_hash ' +
          'md5 sha1 sha256 md5_hash sha1_hash sha256_hash url',
      ],
      [
        'note',
        'note nota description descripcion comment comentario malware malware_printable signature ' +
          'family familia threat threat_type amenaza sblid tags',
      ],
      ['link', 'link enlace reference referencia urlhaus_link'],
      ['expires', 'expires expires_at expiration valid_until vence'],
    ] as const
  ).flatMap(([column, names]) => names.split(' ').map((name) => [name, column] as const)),
);

const titleOf = (cell: string): Column | undefined =>
  TITLES.get(
    cell
      .trim()
      .toLowerCase()
      .normalize('NFD')
      .replace(/\p{Mn}/gu, '')
      .replaceAll(/[\s-]+/g, '_'),
  );

/** The cells of a line, with what is between quotes as it is. */
export function cellsOf(line: string, separator: string): string[] {
  const cells: string[] = [];
  let cell = '';
  let quoted = false;
  for (let at = 0; at < line.length; at += 1) {
    const char = line.charAt(at);
    if (quoted) {
      if (char !== '"') cell += char;
      else if (line.charAt(at + 1) === '"') {
        cell += '"';
        at += 1;
      } else quoted = false;
    } else if (char === '"' && cell.trim() === '') {
      cell = '';
      quoted = true;
    } else if (char === separator) {
      cells.push(cell.trim());
      cell = '';
    } else cell += char;
  }
  cells.push(cell.trim());
  return cells;
}

/** The text that a list says of something, to store it: one line, with an end. */
function noteOf(text: string | undefined): string | null {
  const note = (text ?? '').replaceAll(/\s+/g, ' ').trim();
  if (note === '' || !isStorable(note)) return null;
  return note.length > MAX_INDICATOR_NOTE ? `${note.slice(0, MAX_INDICATOR_NOTE - 1)}…` : note;
}

/**
 * A link is shown to whoever looks at the alert, so it can only be one of the web, and one whose
 * site is where it seems: `https://ambar.example@evil.example/` goes to the second.
 */
function linkOf(text: string | undefined): string | null {
  const link = (text ?? '').trim();
  if (link === '' || link.length > MAX_LINK || !/^https?:\/\//i.test(link)) return null;
  const parsed = URL.parse(link);
  if (parsed === null || parsed.username !== '' || parsed.password !== '') return null;
  return isStorable(parsed.href) ? parsed.href : null;
}

/** What a list writes where there is no date. */
const NO_DATE = /^(?:|-+|0|never|none|null|nil|n\/?a|nunca|no|sin fecha)$/i;

/** When an entry ends; null when the list says that it does not, undefined when nobody knows. */
function dateOf(text: string | undefined): Date | null | undefined {
  const written = (text ?? '').trim();
  if (NO_DATE.test(written)) return null;
  if (!/^\d{4}-\d{2}-\d{2}/.test(written)) return undefined;
  // Without a zone it is taken as UTC, which is how the lists write it.
  const zoned = /(?:z|[+-]\d{2}:?\d{2})$/i.test(written.slice(10));
  const ms = Date.parse(
    zoned ? written : `${written.replace(' ', 'T')}${written.length > 10 ? 'Z' : ''}`,
  );
  return Number.isNaN(ms) ? undefined : new Date(ms);
}

const cut = (text: string): string => (text.length > 80 ? `${text.slice(0, 79)}…` : text);

/** What somebody writes in front of a name so that it leads nowhere. */
const NOWHERE = /^(?:0\.0\.0\.0|127\.0\.0\.1|::1?)\s+(\S+)/;
const COMMENT = /^(?:#|;|\/\/|!)/;
/** What a line is about, and what divides it from what is said of it. */
const FIRST_WORD = /^"?([^\s,;|"]+)"?[\s,;|]*/;

type Said = Record<Exclude<Column, 'value'>, string | undefined> & { values: string[] };

export class ListReader {
  #line = 0;
  /** Whether something of the list was read already: titles go before it. */
  #begun = false;
  /** What each cell is, once there was a row of titles, and what divides them. */
  #titles: { columns: ReadonlyArray<Column | undefined>; separator: string } | undefined;
  readonly #problems = new Map<IndicatorProblemCode, IndicatorProblem>();

  constructor(private readonly now: Date) {}

  /** What a line has; nothing for a comment, a title, or what cannot be used. */
  read(raw: string): ListEntry[] {
    this.#line += 1;
    const line = (this.#line === 1 ? raw.replace(/^\ufeff/, '') : raw)
      .slice(0, MAX_LIST_LINE)
      .trim();
    if (line === '') return [];
    if (!this.#begun && this.#titles === undefined) {
      if (this.#readTitles(line.replace(COMMENT, ''))) return [];
    }
    if (COMMENT.test(line)) return [];
    const said = this.#said(line);
    if (said === undefined) return [];
    const note = noteOf(said.note);
    const link = linkOf(said.link);
    const date = dateOf(said.expires);
    const expiresAt = date ?? null;
    const entries = said.values.flatMap((written): ListEntry[] => {
      const read = readIndicator(written);
      if ('problem' in read) return this.#leaveOut(read.problem, written);
      if (expiresAt !== null && expiresAt <= this.now) return this.#leaveOut('expired', written);
      this.#begun = true;
      return [{ ...read, note, link, expiresAt }];
    });
    // It goes in all the same: one that stays too long is better than one that is not looked for.
    if (date === undefined && entries.length > 0) this.#note('bad-date', said.expires ?? '');
    return entries;
  }

  /** What could not be used, or not all of it, the most common first. */
  problems(): IndicatorProblem[] {
    return [...this.#problems.values()].sort((a, b) => b.lines - a.lines);
  }

  #leaveOut(code: IndicatorProblemCode, written: string): [] {
    this.#note(code, written);
    return [];
  }

  #note(code: IndicatorProblemCode, written: string): void {
    const problem = this.#problems.get(code) ?? { code, lines: 0, examples: [] };
    problem.lines += 1;
    if (problem.examples.length < MAX_INDICATOR_EXAMPLES) {
      problem.examples.push({ line: this.#line, value: cut(written.trim()) });
    }
    this.#problems.set(code, problem);
  }

  /** Whether the line is a row of titles, one of which is of what the list has. */
  #readTitles(line: string): boolean {
    for (const separator of [',', ';', '\t', '|']) {
      const columns = cellsOf(line, separator).map(titleOf);
      // A row of one title is a list with a name on top, and is as good without it.
      if (!columns.includes('value')) continue;
      if (columns.length > 1) this.#titles = { columns, separator };
      return true;
    }
    return false;
  }

  /** The parts of a line; undefined when it is about the list and not of something in it. */
  #said(line: string): Said | undefined {
    if (line.startsWith('{')) return this.#saidByJson(line);
    if (this.#titles !== undefined) {
      const { columns, separator } = this.#titles;
      const cells = cellsOf(line, separator);
      return saidBy(cells.map((cell, i) => [columns[i], cell]));
    }
    const name = NOWHERE.exec(line)?.[1];
    if (name !== undefined)
      return { values: [name], note: undefined, link: undefined, expires: undefined };
    const first = FIRST_WORD.exec(line);
    const note = first === null ? undefined : line.slice(first[0].length).replace(COMMENT, '');
    return { values: [first?.[1] ?? line], note, link: undefined, expires: undefined };
  }

  #saidByJson(line: string): Said | undefined {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      this.#leaveOut('unknown', line);
      return undefined;
    }
    const cells = Object.entries(parsed as Record<string, unknown>).map(
      ([name, value]): [Column | undefined, string] => [
        titleOf(name),
        typeof value === 'string' ? value : '',
      ],
    );
    const said = saidBy(cells);
    // The last line of some lists says how many there are.
    return said.values.length === 0 ? undefined : said;
  }
}

/** Lines read before anything else that waits in the server has its turn: some 5 ms of them. */
export const LINES_AT_ONCE = 400;

/**
 * What a file has, as it arrives. Lines that are already here do not let anything else run
 * between them, and a list can have a million: the events and the dashboard cannot wait for it.
 */
export async function* readList(
  chunks: AsyncIterable<Buffer | string>,
  reader: ListReader,
): AsyncGenerator<ListEntry> {
  let lines = 0;
  for await (const line of readLines(chunks, MAX_LIST_LINE)) {
    yield* reader.read(line);
    lines += 1;
    if (lines % LINES_AT_ONCE === 0) await setImmediate();
  }
}

/** The first text of each column, and every value. */
function saidBy(cells: ReadonlyArray<readonly [Column | undefined, string]>): Said {
  const of = (wanted: Column) =>
    cells.flatMap(([column, cell]) => (column === wanted && cell !== '' ? [cell] : []));
  return {
    values: of('value'),
    note: of('note')[0],
    link: of('link')[0],
    expires: of('expires')[0],
  };
}
