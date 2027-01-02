/**
 * The inventory as a CSV file (S28, ARCHITECTURE §9): the list of machines and people that an
 * organization already keeps in a spreadsheet. Its first row has the titles, in English or in
 * Spanish and in any order; other columns are left alone. A column that is not there changes
 * nothing, and an empty cell of one that is there clears what was said.
 */
import {
  MAX_ENTITY_NAME_LENGTH,
  MAX_ENTITY_NOTE_LENGTH,
  MAX_ENTITY_OWNER_LENGTH,
  isSharedAccount,
  isStorable,
  type EntityKind,
  type Importance,
  type InventoryProblem,
} from '@centinela/shared';
import type { InventoryEntry } from '../db/entities.js';
import { csvCell } from '../db/event-export.js';
import { normalizeIp } from '../parsers/common.js';

export interface InventoryRow {
  kind: EntityKind;
  name: string;
  importance?: Importance;
  owner?: string | null;
  note?: string | null;
}

export interface InventoryFile {
  rows: InventoryRow[];
  problems: InventoryProblem[];
}

type Problem = InventoryProblem['code'];

/** What a title says that its column has. `host`, `user` and `address` also say of what kind. */
type Column = 'kind' | 'name' | EntityKind | 'importance' | 'owner' | 'note';

const words = <T>(entries: ReadonlyArray<readonly [T, string]>): ReadonlyMap<string, T> =>
  new Map(entries.flatMap(([value, all]) => all.split(' ').map((word) => [word, value] as const)));

const TITLES = words<Column>([
  ['kind', 'kind type tipo clase'],
  ['name', 'name nombre'],
  ['host', 'host hostname computer equipo servidor'],
  ['user', 'user username usuario'],
  ['address', 'address ip direccion'],
  ['importance', 'importance importancia criticality criticidad'],
  ['owner', 'owner responsable'],
  ['note', 'note notes nota notas'],
]);
const KINDS = words<EntityKind>([
  ['host', 'host computer server equipo servidor'],
  ['user', 'user person usuario persona'],
  ['address', 'address ip direccion'],
]);
const IMPORTANCE = words<Importance>([
  ['low', 'low baja bajo'],
  ['normal', 'normal medium media medio'],
  ['high', 'high alta alto'],
  ['critical', 'critical critica critico'],
]);

/** Lower case and without accents, as the words above are written. */
const plain = (text: string): string =>
  text
    .trim()
    .toLowerCase()
    .normalize('NFD')
    .replace(/\p{Mn}/gu, '');

interface Row {
  line: number;
  cells: string[];
}

/** Whichever of them comes first in the row of titles divides the cells. */
const separatorOf = (text: string): string =>
  /[,;\t]/.exec(text.split('\n', 1)[0] ?? '')?.[0] ?? ',';

/** RFC 4180, with any of the separators. Undefined where a quote is never closed. */
function readRows(text: string, separator: string): { rows: Row[]; unclosed: number | undefined } {
  const rows: Row[] = [];
  let line = 1;
  let row: Row = { line, cells: [] };
  let cell = '';
  /**
   * Whether the cell has only spaces so far, which is where a quote begins a quoted one. It is
   * kept as the cell grows: looking at the whole cell at each quote took four minutes for two
   * million characters of `a"`, in which the server did nothing else.
   */
  let blank = true;
  let at = 0;
  const endCell = () => {
    row.cells.push(cell);
    cell = '';
    blank = true;
  };
  const endRow = () => {
    endCell();
    if (row.cells.some((value) => value.trim() !== '')) rows.push(row);
    row = { line, cells: [] };
  };
  while (at < text.length) {
    const char = text.charAt(at);
    if (char === '"' && blank) {
      const began = line;
      cell = '';
      for (at += 1; ; at += 1) {
        if (at >= text.length) return { rows, unclosed: began };
        const inside = text.charAt(at);
        if (inside === '"' && text.charAt(at + 1) !== '"') break;
        if (inside === '"') at += 1;
        if (inside === '\n') line += 1;
        cell += inside;
        blank &&= inside.trim() === '';
      }
      at += 1;
      continue;
    }
    at += 1;
    if (char === separator) endCell();
    else if (char === '\n') {
      line += 1;
      endRow();
    } else if (char !== '\r') {
      cell += char;
      blank &&= char.trim() === '';
    }
  }
  endRow();
  return { rows, unclosed: undefined };
}

/**
 * What a cell said before Centinela wrote it in a file: an apostrophe goes in front of what a
 * spreadsheet would run as a formula (`csvCell`, `db/event-export.ts`).
 */
const asWritten = (cell: string): string =>
  cell.replace(/^'(?=[=+\-@\t\r\n])/, '').replace(/([;\t\r\n])'(?=[=+\-@])/g, '$1');

const cut = (text: string): string => (text.length > 80 ? `${text.slice(0, 79)}…` : text);

export function readInventory(text: string): InventoryFile {
  const problems: InventoryProblem[] = [];
  const body = text.replace(/^\ufeff/, '').replace(/\r\n?/g, '\n');
  const { rows, unclosed } = readRows(body, separatorOf(body));
  if (unclosed !== undefined) {
    return { rows: [], problems: [{ line: unclosed, code: 'quote', value: '' }] };
  }
  const [titles, ...entries] = rows;
  const columns = (titles?.cells ?? []).map((title) => TITLES.get(plain(title)));
  const place = (...wanted: Column[]) =>
    columns.findIndex((column) => column !== undefined && wanted.includes(column));
  const at = {
    name: place('name', 'host', 'user', 'address'),
    kind: place('kind'),
    importance: place('importance'),
    owner: place('owner'),
    note: place('note'),
  };
  const named = columns[at.name];
  if (named === undefined || (named === 'name' && at.kind === -1)) {
    const value = cut((titles?.cells ?? []).join(', '));
    return { rows: [], problems: [{ line: titles?.line ?? 1, code: 'no-titles', value }] };
  }

  const found: InventoryRow[] = [];
  const seen = new Set<string>();
  for (const { line, cells } of entries) {
    const cellOf = (index: number) => asWritten((cells[index] ?? '').trim()).trim();
    const wrong = (code: Problem, value: string) =>
      problems.push({ line, code, value: cut(value) });

    const kind = named === 'name' ? KINDS.get(plain(cellOf(at.kind))) : (named as EntityKind);
    const written = cellOf(at.name);
    const name = kind === 'address' ? normalizeIp(written) : written;
    const importance = plain(cellOf(at.importance));
    const chosen = importance === '' ? 'normal' : IMPORTANCE.get(importance);
    const owner = cellOf(at.owner);
    const note = cellOf(at.note);

    if (written === '') wrong('no-name', '');
    else if (kind === undefined) wrong('kind', cellOf(at.kind));
    else if (name === undefined) wrong('address', written);
    else if (name.length > MAX_ENTITY_NAME_LENGTH) wrong('long', name);
    else if (kind === 'user' && isSharedAccount(name)) {
      // The inventory has some that are called like those (S82, S91), and the file that it gives
      // has their rows. One that says nothing of its account asks for nothing, and goes by.
      if (chosen !== 'normal' || owner !== '' || note !== '') wrong('shared', name);
    } else if (at.importance !== -1 && chosen === undefined) {
      wrong('importance', cellOf(at.importance));
    } else if (owner.length > MAX_ENTITY_OWNER_LENGTH) wrong('long', owner);
    else if (note.length > MAX_ENTITY_NOTE_LENGTH) wrong('long', note);
    else if (![name, owner, note].every(isStorable)) wrong('character', name);
    else if (seen.has(`${kind} ${name.toLowerCase()}`)) wrong('repeated', name);
    else {
      seen.add(`${kind} ${name.toLowerCase()}`);
      found.push({
        kind,
        name,
        ...(at.importance !== -1 && chosen !== undefined && { importance: chosen }),
        ...(at.owner !== -1 && { owner: owner === '' ? null : owner }),
        ...(at.note !== -1 && { note: note === '' ? null : note }),
      });
    }
  }
  return { rows: found, problems };
}

const FILE_TITLES = ['kind', 'name', 'importance', 'owner', 'note', 'known_since', 'last_seen'];

/** The inventory as a file that `readInventory` takes back, with when each one was seen. */
export function inventoryFile(entries: readonly InventoryEntry[]): string {
  const rows = entries.map(({ kind, name, importance, owner, note, knownSince, lastSeen }) =>
    [
      kind,
      name,
      importance,
      owner ?? undefined,
      note ?? undefined,
      knownSince?.toISOString(),
      lastSeen?.toISOString(),
    ].map(csvCell),
  );
  // The mark at the start makes Excel read it as UTF-8.
  return `\ufeff${[FILE_TITLES, ...rows].map((cells) => `${cells.join(',')}\r\n`).join('')}`;
}
