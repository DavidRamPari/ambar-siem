/**
 * The view rules match against (ARCHITECTURE §3.1, §5.3, §5.6): `fields` by name, plus the line
 * for keyword searches (`lineOf`). Values are cut to 32,767 characters before matching and their
 * string and lower-cased forms are computed once per event and field.
 *
 * Field names are found without regard to ASCII case, so a rule's `CommandLine` matches an
 * event key `commandline`: shippers rename keys. A key with the rule's exact spelling
 * wins; otherwise, of the keys that differ only by ASCII case, the one that sorts first, so
 * capitals before small letters. Not the first in the event's own order: PostgreSQL gives
 * the keys back in another one, and the same event would say one thing when it arrives and
 * another when it is read. Only A to Z fold: `İ` or the Kelvin sign never stand for `i` or `k`.
 * A field that the event does not have under that name may be one that its log calls otherwise
 * (`mapping.ts`).
 *
 * Field names used by rules get a numeric slot at compile time, so the per-event caches
 * are plain arrays. `memo` holds the results of shared predicates (identical selections
 * and detection items across rules are evaluated once per event, see `sigma/compile.ts`).
 */
import {
  MAX_MESSAGE_LENGTH,
  WEB_LOG_SOURCES,
  type FieldValue,
  type LogSource,
  type SourceType,
} from '@centinela/shared';
import { MAX_FIELD_LENGTH } from '../parsers/common.js';
import {
  mappingOf,
  requestAddress,
  type FieldMapping,
  type FieldReader,
  type Reading,
} from './mapping.js';
import type { LiteralIndex } from './sigma/literal-index.js';

/** Longest field value the matchers look at: all that is stored of it (ARCHITECTURE §5.6). */
export const MAX_MATCH_LENGTH = MAX_FIELD_LENGTH;

export interface MatchableEvent {
  readonly message: string;
  readonly fields: Readonly<Record<string, FieldValue>>;
  /** With its logsources, what the rules may call its fields. */
  readonly source?: SourceType;
  readonly logsources?: readonly LogSource[];
}

/** Sigma's string form of a value: numbers in decimal, booleans as `true`/`false`. */
export function valueText(value: string | number | boolean): string {
  const text = typeof value === 'string' ? value : String(value);
  return text.length > MAX_MATCH_LENGTH ? text.slice(0, MAX_MATCH_LENGTH) : text;
}

/** The sources whose line is always the JSON of an event, as a shipper or a server writes it. */
const JSON_LINES: ReadonlySet<SourceType> = new Set([
  'windows_event',
  'sysmon',
  'm365_audit',
  'caddy_access',
]);
const BEGINS_AS_JSON = /^\s*\{/;
const BACKSLASH = 92;
const LETTER_U = 117;

/** What JSON writes after a backslash for one character, by the code of what it writes. */
const SHORT_ESCAPES: ReadonlyMap<number, string> = new Map([
  [34, '"'],
  [BACKSLASH, '\\'],
  [47, '/'],
  [98, '\b'],
  [102, '\f'],
  [110, '\n'],
  [114, '\r'],
  [116, '\t'],
]);

/** The value of a hexadecimal digit, or -1. */
function hexOf(code: number): number {
  if (code >= 48 && code <= 57) return code - 48;
  const lower = code | 32;
  return lower >= 97 && lower <= 102 ? lower - 87 : -1;
}

/** The character that `\uXXXX` stands for when its four digits begin at `at`, or undefined. */
function numbered(line: string, at: number): string | undefined {
  let code = 0;
  for (let i = at; i < at + 4; i += 1) {
    const digit = i < line.length ? hexOf(line.charCodeAt(i)) : -1;
    if (digit === -1) return undefined;
    code = code * 16 + digit;
  }
  return String.fromCharCode(code);
}

/**
 * A line of JSON as it says things, and not as JSON writes them: `\"` is a quote, `\\` one
 * backslash and `\u003c` a `<`. Each escape is read once, from the left, so a backslash that is
 * escaped does not begin another one. What is not an escape of JSON stays as it is.
 */
export function withoutJsonEscapes(line: string): string {
  let at = line.indexOf('\\');
  if (at === -1) return line;
  let said = '';
  let from = 0;
  while (at !== -1) {
    const next = line.charCodeAt(at + 1);
    const read = next === LETTER_U ? numbered(line, at + 2) : SHORT_ESCAPES.get(next);
    if (read === undefined) {
      at = line.indexOf('\\', at + 1);
      continue;
    }
    said += line.slice(from, at) + read;
    from = at + (next === LETTER_U ? 6 : 2);
    at = line.indexOf('\\', from);
  }
  return said + line.slice(from);
}

/**
 * The line of an event as it says things, when the line is JSON. A shipper writes an event of
 * Windows as JSON, and Caddy and Traefik write their requests so: a quote is `\"` there, a
 * backslash is two, a letter that is not of English is `\u00f1`, and Traefik writes `<`, `>` and
 * `&` by their numbers. A word that has one of those was never in the line as it was written, so a
 * script in an address raised an alert through nginx and none through Traefik.
 *
 * Traefik can write text too, and its text begins like JSON when it trusts what somebody says of
 * their address. So of its lines the one that came stays first, and what was in it is still found.
 *
 * The journal has the program apart from what it said, and a line of syslog has it in front. Two
 * rules look for both in the line, so what comes from the journal reads as rsyslog writes it (S76).
 */
function lineAsSaid({ message, source, fields }: MatchableEvent): string {
  if (source === undefined) return message;
  if (source === 'journald') return `${whoSaid(fields)}${message}`;
  if (JSON_LINES.has(source)) return withoutJsonEscapes(message);
  if (source !== 'traefik_access' || !BEGINS_AS_JSON.test(message)) return message;
  const said = withoutJsonEscapes(message);
  return said === message ? message : `${message}\n${said}`;
}

/** `sudo[4011]: `, and nothing for an event of Sysmon, whose process is another thing. */
function whoSaid(fields: MatchableEvent['fields']): string {
  const { 'process.name': program, 'process.pid': pid, 'event.code': code } = fields;
  if (typeof program !== 'string' || typeof code === 'string') return '';
  return typeof pid === 'number' ? `${program}[${pid}]: ` : `${program}: `;
}

const OF_REQUESTS: ReadonlySet<SourceType> = new Set(WEB_LOG_SOURCES);

/** What a request asked for as the server reads it, when it was written otherwise (S75). */
const addressAsRead = ({ source, fields }: MatchableEvent): readonly string[] =>
  source !== undefined && OF_REQUESTS.has(source)
    ? (requestAddress((name) => fields[name])?.wholes.slice(1) ?? [])
    : [];

/** What a word is looked for in, for a rule that names no field. */
export interface LineParts {
  /** The line as it says things (`lineAsSaid`). */
  readonly line: string;
  /**
   * The line as the log has it, when that is another text: one of JSON has its escapes, and an
   * entry of the journal does not begin with its program. Null when it is the same.
   */
  readonly stored: string | null;
  /** What was asked for as the web server reads it. The log has it written in another way. */
  readonly read: readonly string[];
  /** What the fields say, each thing once, when only the beginning of the line is kept. */
  readonly said: readonly string[];
}

const NOTHING: readonly string[] = [];
/** Two fields for whoever searches and for the page. No log has them, and `read` says the same. */
const NOT_OF_THE_LOG: ReadonlySet<string> = new Set(['url.decoded', 'url.query_decoded']);

/**
 * What an event says in no field that a rule names: its line, and what was asked for as the web
 * server reads it. When only the beginning of the line is kept, also what the fields say. In the
 * log of a web server the address comes first and the user agent last, and whoever writes the
 * first decides what is past the cut (S70).
 */
function linePartsOf(event: MatchableEvent): LineParts {
  const { message, fields } = event;
  const [line, read] = [lineAsSaid(event), addressAsRead(event)];
  const stored = line === message ? null : message;
  if (message.length < MAX_MESSAGE_LENGTH) return { line, stored, read, said: NOTHING };
  // By name: PostgreSQL gives the fields back in an order of its own.
  const said = Object.keys(fields)
    .filter((name) => !NOT_OF_THE_LOG.has(name))
    .sort()
    .map((name) => fields[name])
    .filter((value) => typeof value === 'string');
  return { line, stored, read, said: [...new Set(said)] };
}

function lineOf(event: MatchableEvent): string {
  const { line, read, said } = linePartsOf(event);
  return read.length === 0 && said.length === 0 ? line : [line, ...read, ...said].join('\n');
}

let slots = new Map<string, number>();
const NO_LITERALS: ReadonlySet<number> = new Set();

/** `text` with A to Z lower-cased and every other character kept. */
export function asciiLower(text: string): string {
  // Native lower-casing agrees with ASCII folding on pure ASCII text, and is fast.
  if (!/[^\p{ASCII}]/u.test(text)) return text.toLowerCase();
  return text.replace(/[A-Z]+/g, (run) => run.toLowerCase());
}

/** Equal when the only differences are A to Z against a to z. */
export function asciiEqualIgnoringCase(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    const x = a.charCodeAt(i);
    const y = b.charCodeAt(i);
    if (x === y) continue;
    const lower = x | 32;
    if (lower !== (y | 32) || lower < 97 || lower > 122) return false;
  }
  return true;
}

/** The slot of a field name (allocated on first use; rule field names are few). */
export function fieldSlot(name: string): number {
  let slot = slots.get(name);
  if (slot === undefined) {
    slot = slots.size;
    slots.set(name, slot);
  }
  return slot;
}

/**
 * Slots that are given apart: what `run` compiles gives none to the names of the rules that are
 * kept, and can only be used in another `run` of the same ones. For the rules that somebody is
 * still writing, of which each letter could be another name (S30).
 */
export function slotsApart(): <T>(run: () => T) => T {
  const own = new Map(slots);
  return (run) => {
    const kept = slots;
    slots = own;
    try {
      return run();
    } finally {
      slots = kept;
    }
  };
}

/** Memo states: not computed yet, true, false. */
export const MEMO_UNKNOWN = 0;
export const MEMO_TRUE = 1;
export const MEMO_FALSE = 2;

/** One of the values of a field, for a view of the event that has only that one. */
interface OneValue {
  readonly field: string;
  readonly value: FieldValue;
}

export class EventView {
  readonly event: MatchableEvent;
  /** Results of shared predicates for this event; null disables memoization. */
  readonly memo: Int8Array | null;
  /** Per slot: string form, `null` when absent or null, `undefined` when not computed. */
  private readonly texts: Array<string | null | undefined> = [];
  private readonly lowers: Array<string | null | undefined> = [];
  private messageCache: string | undefined;
  private lowerMessageCache: string | undefined;
  /** Per slot + 1 (`message` is slot -1): ids of the indexed literals the value matches. */
  private literalSets: Array<ReadonlySet<number> | undefined> = [];
  private literalIndex: LiteralIndex | null = null;
  /** The event's keys, read on the first miss. */
  private keys: readonly string[] | undefined;
  /** Null for the events of most sources: their fields have the names that the rules use. */
  private readonly mapping: FieldMapping | null;
  /** Whether some of its fields have other names for the rules, and so may have several values. */
  readonly mapped: boolean;
  private readonly one: OneValue | null;
  /** Per slot: what `several()` and `each()` give, `undefined` when not computed. */
  private severals: Array<readonly FieldValue[] | null | undefined> | undefined;
  private split: Array<readonly EventView[] | undefined> | undefined;

  /**
   * `memo` is the number of memo slots, or an array to use, cleared by the caller (the
   * engine clears one array per event instead of allocating one: S13-15). `one` is for `each`.
   */
  constructor(event: MatchableEvent, memo: number | Int8Array = 0, one: OneValue | null = null) {
    this.event = event;
    this.one = one;
    this.memo = typeof memo === 'number' ? (memo > 0 ? new Int8Array(memo) : null) : memo;
    this.mapping = mappingOf(event);
    this.mapped = this.mapping !== null;
  }

  /** The field's value, the first when it has several; `undefined` when the event has none. */
  value(field: string): FieldValue | undefined {
    const read = this.readerOf(field);
    return read === undefined ? this.own(field) : read((name) => this.own(name))?.values[0];
  }

  /**
   * What the event says in a field that its log calls otherwise; null for one that it does not
   * have, and for any that is not one of those.
   */
  reading(field: string): Reading | null {
    return this.readerOf(field)?.((name) => this.own(name)) ?? null;
  }

  /**
   * How a field that the log calls otherwise is read. Then one that the event has under the name
   * of the rule does not count: no log writes it, so somebody found how to write in this one.
   */
  private readerOf(field: string): FieldReader | undefined {
    if (this.mapping === null || this.isOne(field)) return undefined;
    return this.mapping.get(asciiLower(field));
  }

  /** The values of a field that has several, and null for any other field, which is most of them. */
  several(slot: number, field: string): readonly FieldValue[] | null {
    if (this.mapping === null) return null;
    const severals = (this.severals ??= []);
    let values = severals[slot];
    if (values === undefined) {
      const read = this.reading(field)?.values;
      values = read === undefined || read.length < 2 ? null : read;
      severals[slot] = values;
    }
    return values;
  }

  /**
   * The event once for each value of a field that has several, and null for any other field. What
   * a rule asks for has to hold for one of the values, all of it for the same one.
   */
  each(slot: number, field: string): readonly EventView[] | null {
    const values = this.several(slot, field);
    if (values === null) return null;
    const views = (this.split ??= []);
    return (views[slot] ??= values.map((value) => new EventView(this.event, 0, { field, value })));
  }

  /** The field's value under that very name, but for the case of its letters. */
  private own(field: string): FieldValue | undefined {
    if (this.one !== null && this.isOne(field)) return this.one.value;
    const { fields } = this.event;
    if (Object.hasOwn(fields, field)) return fields[field];
    const key = this.keyFor(field);
    return key === undefined ? undefined : fields[key];
  }

  /** Whether it is the field that this view has one of the values of. */
  private isOne(field: string): boolean {
    return this.one !== null && asciiEqualIgnoringCase(this.one.field, field);
  }

  /**
   * The event's key for `field` without regard to ASCII case, if it has one: the first in
   * code-unit order when it has several. Most misses are fields the event does not have;
   * comparing lengths first keeps them cheap.
   */
  private keyFor(field: string): string | undefined {
    this.keys ??= Object.keys(this.event.fields);
    let found: string | undefined;
    for (const key of this.keys) {
      if (asciiEqualIgnoringCase(key, field) && (found === undefined || key < found)) found = key;
    }
    return found;
  }

  /** Present and not null. */
  has(field: string): boolean {
    const value = this.value(field);
    return value !== undefined && value !== null;
  }

  /** String form, truncated; `undefined` when the field is absent or null. */
  text(field: string): string | undefined {
    return this.textAt(fieldSlot(field), field);
  }

  /** Lower-cased string form, cached. */
  lower(field: string): string | undefined {
    return this.lowerAt(fieldSlot(field), field);
  }

  /** `text()` with the slot already known (compiled matchers). */
  textAt(slot: number, field: string): string | undefined {
    let text = this.texts[slot];
    if (text === undefined) {
      const value = this.value(field);
      text = value === undefined || value === null ? null : valueText(value);
      this.texts[slot] = text;
    }
    return text ?? undefined;
  }

  /** `lower()` with the slot already known (compiled matchers). */
  lowerAt(slot: number, field: string): string | undefined {
    let lower = this.lowers[slot];
    if (lower === undefined) {
      lower = this.textAt(slot, field)?.toLowerCase() ?? null;
      this.lowers[slot] = lower;
    }
    return lower ?? undefined;
  }

  /**
   * Ids of the literals of `index` that the lower-cased field value (or `message`, for
   * slot -1) matches; one scan per field and event. Empty when the field is absent.
   */
  literals(index: LiteralIndex, slot: number, field: string | null): ReadonlySet<number> {
    // The index of the rules that were added has those of the repository too (`addRules`).
    if (this.literalIndex?.has(index) !== true) {
      this.literalIndex = index;
      this.literalSets = [];
    }
    let found = this.literalSets[slot + 1];
    if (found === undefined) {
      const value = field === null ? this.lowerMessage : this.lowerAt(slot, field);
      found = value === undefined ? NO_LITERALS : index.match(slot, value);
      this.literalSets[slot + 1] = found;
    }
    return found;
  }

  /** The parts of `message`, to say in which one a word is. */
  lineParts(): LineParts {
    return linePartsOf(this.event);
  }

  /** The event for a rule that would look only in this part of its line. */
  withLine(text: string): EventView {
    const view = new EventView(this.event);
    view.messageCache = text;
    return view;
  }

  /** Where a keyword is looked for (`lineOf`). */
  get message(): string {
    this.messageCache ??= lineOf(this.event);
    return this.messageCache;
  }

  get lowerMessage(): string {
    this.lowerMessageCache ??= this.message.toLowerCase();
    return this.lowerMessageCache;
  }
}
