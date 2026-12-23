/**
 * The search language (S20, ARCHITECTURE §8.7): what a person types, as a tree. The server
 * turns the tree into SQL (`packages/server/src/db/search-sql.ts`); the dashboard can parse
 * the same text to point at a mistake before asking.
 *
 *   failed user:root                       both
 *   user:(root or admin) not host:web-*    a list, an exclusion and a wildcard
 *   "authentication failure"               text with spaces
 *   sc-status>=500 ip:10.20.0.0/16         a number and a network
 *   user:*                                 events that have a user
 *
 * Logs are full of colons, parentheses and dashes, so what is not clearly a field is text:
 * `http://…`, `C:\…`, `10:22:33`, `pam_unix(sshd:auth)` and `<script>` need no quotes.
 */
import { z } from 'zod';

/** What a text has to look like: pieces as they are written, and wildcards between them. */
export type Pattern = readonly (string | Wildcard)[];
/** `?` is any one character, `*` any number of them, none included. */
export type Wildcard = { readonly any: 'one' | 'many' };

export type Comparison = '<' | '<=' | '>' | '>=';

export type FieldTest =
  /** The whole value looks like the pattern; case does not count. */
  | { readonly kind: 'like'; readonly pattern: Pattern }
  /** `field:*`: the event has the field. */
  | { readonly kind: 'present' }
  | { readonly kind: 'compare'; readonly op: Comparison; readonly number: number }
  /** An address, or a network with its prefix length. */
  | { readonly kind: 'network'; readonly address: string; readonly bits: number };

export type Search =
  | { readonly kind: 'everything' }
  | { readonly kind: 'and' | 'or'; readonly parts: readonly Search[] }
  | { readonly kind: 'not'; readonly part: Search }
  /** Text anywhere the event says something, from where a word begins. */
  | { readonly kind: 'text'; readonly pattern: Pattern }
  | { readonly kind: 'field'; readonly field: string; readonly test: FieldTest };

export const SEARCH_ERRORS = {
  too_long: 'the search is too long',
  too_complex: 'the search has too many parts',
  bad_character: 'no log can hold this character',
  unclosed_quote: 'this quote is never closed',
  unclosed_parenthesis: 'this parenthesis is never closed',
  unexpected_parenthesis: 'this parenthesis closes nothing',
  missing_term: 'something is missing here',
  missing_value: 'the value goes right after the colon; put text with a colon in quotes',
  missing_operator: 'write "or" between the values of a list',
} as const;
export type SearchErrorCode = keyof typeof SEARCH_ERRORS;

export interface SearchError {
  readonly code: SearchErrorCode;
  /** Where in the text, counted in UTF-16 units from zero. */
  readonly position: number;
}

export type ParsedSearch =
  | { readonly ok: true; readonly search: Search }
  | { readonly ok: false; readonly error: SearchError };

export const MAX_SEARCH_LENGTH = 1000;
/** Words and values in one search. */
export const MAX_SEARCH_TERMS = 64;
/** Parentheses and `not` inside one another. */
const MAX_DEPTH = 32;

const SPACE = /\s*/y;
const OPERATOR = /(and|or|not)(?=[\s()]|$)/iy;
const NAME = /[A-Za-z_@][\w.@-]*/y;
const NUMBER = String.raw`(-?\d{1,15}(?:\.\d{1,6})?)(?=[\s)]|$)`;
/** After a name, with or without spaces: `>= 500`. */
const COMPARISON = new RegExp(String.raw`\s*([<>]=?)\s*${NUMBER}`, 'y');
/** At the start of a value: `sc-status:>=500`. */
const COMPARED_VALUE = new RegExp(String.raw`([<>]=?)${NUMBER}`, 'y');
/** `2001:db8::1`, `fe80::1/64`, `00:1a:2b:3c:4d:5e`: two colons and nothing but digits. */
const ADDRESS_LIKE = /^(?=[^:]*:[^:]*:)[0-9A-Fa-f:.]+(?:\/\d{1,3})?$/;

const MANY: Wildcard = { any: 'many' };
const ONE: Wildcard = { any: 'one' };

/** What PostgreSQL cannot hold: the null character and half of a surrogate pair. */
const BAD_CHARACTER =
  // eslint-disable-next-line no-control-regex -- the null character is what is looked for
  /\u0000|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

/** Whether a text can be stored as it is. */
export const isStorable = (text: string): boolean => !BAD_CHARACTER.test(text);

const network = z.union([z.ipv4(), z.ipv6()]);

class SyntaxProblem extends Error {
  constructor(readonly at: SearchError) {
    super(SEARCH_ERRORS[at.code]);
  }
}

/** Joins texts that touch, and wildcards that say the same. */
function pattern(pieces: readonly (string | Wildcard)[]): Pattern {
  const joined: (string | Wildcard)[] = [];
  for (const piece of pieces) {
    const last = joined[joined.length - 1];
    if (typeof piece === 'string' && typeof last === 'string') {
      joined[joined.length - 1] = last + piece;
    } else if (piece !== '' && !(piece === MANY && last === MANY)) {
      joined.push(piece);
    }
  }
  return joined;
}

/** A piece of the text with a meaning of its own, which the dashboard draws in a colour. */
export interface SearchMark {
  readonly kind: 'field' | 'operator';
  readonly start: number;
  readonly end: number;
}

interface Word {
  readonly pattern: Pattern;
  /** The word as it is written, when no part of it is in quotes. */
  readonly bare: string | undefined;
}

class Parser {
  /** The marks found so far, by where they begin: an operator can be looked at twice. */
  readonly marks = new Map<number, SearchMark>();
  /** What has to hold at once, as it is written, unless an `or` joins it. */
  readonly parts: string[] = [];
  joinedByOr = false;

  private at = 0;
  private terms = 0;
  private depth = 0;

  constructor(private readonly text: string) {}

  parse(): Search {
    this.skipSpace();
    if (this.ended()) return { kind: 'everything' };
    const search = this.or(undefined);
    if (!this.ended()) throw this.problem('unexpected_parenthesis', this.at);
    return search;
  }

  private problem(code: SearchErrorCode, position: number): SyntaxProblem {
    return new SyntaxProblem({ code, position });
  }

  private ended(): boolean {
    return this.at >= this.text.length;
  }

  /** The match of a sticky expression here, moving past it. */
  private take(expression: RegExp): RegExpExecArray | null {
    expression.lastIndex = this.at;
    const match = expression.exec(this.text);
    if (match) this.at += match[0].length;
    return match;
  }

  private isAt(expression: RegExp): boolean {
    expression.lastIndex = this.at;
    return expression.test(this.text);
  }

  private skipSpace(): void {
    this.take(SPACE);
  }

  private takeOperator(name: 'and' | 'or' | 'not'): boolean {
    const start = this.at;
    this.skipSpace();
    const from = this.at;
    if (this.take(OPERATOR)?.[1]?.toLowerCase() === name) {
      this.mark('operator', from, this.at);
      return true;
    }
    this.at = start;
    return false;
  }

  private mark(kind: SearchMark['kind'], start: number, end: number): void {
    this.marks.set(start, { kind, start, end });
  }

  /** `field` is the one a list in parentheses belongs to: `user:(root or admin)`. */
  private or(field: string | undefined): Search {
    const parts = [this.and(field)];
    while (this.takeOperator('or')) parts.push(this.and(field));
    if (this.depth === 0 && parts.length > 1) this.joinedByOr = true;
    const [first] = parts;
    return parts.length === 1 && first ? first : { kind: 'or', parts };
  }

  private and(field: string | undefined): Search {
    const parts = [this.part(field)];
    for (;;) {
      if (this.takeOperator('and')) {
        parts.push(this.part(field));
        continue;
      }
      this.skipSpace();
      if (this.ended() || this.text[this.at] === ')') break;
      const next = this.at;
      if (this.takeOperator('or')) {
        this.at = next;
        break;
      }
      // Words side by side must all be there. A field has one value, so in a list that
      // could never be what was meant.
      if (field !== undefined) throw this.problem('missing_operator', next);
      parts.push(this.part(field));
    }
    const [first] = parts;
    return parts.length === 1 && first ? first : { kind: 'and', parts };
  }

  private part(field: string | undefined): Search {
    this.skipSpace();
    const start = this.at;
    const search = this.not(field);
    if (this.depth === 0) this.parts.push(this.text.slice(start, this.at));
    return search;
  }

  private not(field: string | undefined): Search {
    this.skipSpace();
    const start = this.at;
    if (!this.takeOperator('not')) return this.term(field);
    return this.deeper(start, () => ({ kind: 'not', part: this.not(field) }));
  }

  private deeper(start: number, parse: () => Search): Search {
    this.depth += 1;
    if (this.depth > MAX_DEPTH) throw this.problem('too_complex', start);
    const search = parse();
    this.depth -= 1;
    return search;
  }

  private term(field: string | undefined): Search {
    const start = this.at;
    if (this.ended() || this.text[start] === ')' || this.isAt(OPERATOR)) {
      throw this.problem('missing_term', start);
    }
    if (this.text[start] === '(') return this.group(field);
    this.terms += 1;
    if (this.terms > MAX_SEARCH_TERMS) throw this.problem('too_complex', start);
    if (field !== undefined) return { kind: 'field', field, test: this.value() };
    return this.fieldTerm() ?? this.freeText(start);
  }

  private group(field: string | undefined): Search {
    const opening = this.at;
    this.at += 1;
    const search = this.deeper(opening, () => this.or(field));
    this.skipSpace();
    if (this.text[this.at] !== ')') throw this.problem('unclosed_parenthesis', opening);
    this.at += 1;
    return search;
  }

  /** `name:value`, `name:(…)` or `name>5`; undefined, without moving, when it is text. */
  private fieldTerm(): Search | undefined {
    const start = this.at;
    const name = this.name();
    const end = this.at;
    if (name !== undefined) {
      const compared = this.take(COMPARISON);
      if (compared) {
        this.mark('field', start, end);
        return { kind: 'field', field: name, test: comparison(compared) };
      }
      if (this.text[this.at] === ':' && !this.isText(start, name)) {
        this.mark('field', start, end);
        this.at += 1;
        const next = this.text[this.at];
        if (next === '(') return this.group(name);
        if (next === undefined || next === ')' || /\s/.test(next)) {
          throw this.problem('missing_value', this.at - 1);
        }
        return { kind: 'field', field: name, test: this.value() };
      }
    }
    this.at = start;
    return undefined;
  }

  /** The name a field would have here; in quotes when it has a space or another mark. */
  private name(): string | undefined {
    if (this.text[this.at] !== '"') return this.take(NAME)?.[0];
    const name = this.quoted();
    return this.text[this.at] === ':' ? name : undefined;
  }

  /** Whether `name:` begins an address of the web, a path of Windows or an IPv6 or MAC address. */
  private isText(start: number, name: string): boolean {
    const after = this.text.slice(this.at + 1, this.at + 3);
    if (after === '//') return true;
    if (name.length === 1 && /^[\\/]/.test(after)) return true;
    const word = /^[^\s()"]*/.exec(this.text.slice(start))?.[0] ?? '';
    return ADDRESS_LIKE.test(word);
  }

  private value(): FieldTest {
    const compared = this.take(COMPARED_VALUE);
    if (compared) return comparison(compared);
    const word = this.word();
    if (word.pattern.length === 1 && word.pattern[0] === MANY) return { kind: 'present' };
    return networkOf(word.bare) ?? { kind: 'like', pattern: word.pattern };
  }

  private freeText(start: number): Search {
    const { pattern: wanted } = this.word();
    if (wanted.length === 0) throw this.problem('missing_term', start);
    if (wanted.every((piece) => typeof piece !== 'string')) return { kind: 'everything' };
    return { kind: 'text', pattern: wanted };
  }

  /** Up to a space or a parenthesis that this word did not open: `pam_unix(sshd:auth)`. */
  private word(): Word {
    const pieces: (string | Wildcard)[] = [];
    const start = this.at;
    let quotes = false;
    let open = 0;
    while (!this.ended()) {
      const character = this.text[this.at] ?? '';
      if (character === '"') {
        quotes = true;
        pieces.push(this.quoted());
        continue;
      }
      if (/\s/.test(character) || (character === ')' && open === 0)) break;
      if (character === '(') open += 1;
      if (character === ')') open -= 1;
      pieces.push(character === '*' ? MANY : character === '?' ? ONE : character);
      this.at += 1;
    }
    return {
      pattern: pattern(pieces),
      bare: quotes ? undefined : this.text.slice(start, this.at),
    };
  }

  /** Text between quotes, as it is; two quotes together are one. */
  private quoted(): string {
    const opening = this.at;
    let text = '';
    this.at += 1;
    for (;;) {
      const end = this.text.indexOf('"', this.at);
      if (end === -1) throw this.problem('unclosed_quote', opening);
      text += this.text.slice(this.at, end);
      this.at = end + 1;
      if (this.text[this.at] !== '"') return text;
      text += '"';
      this.at += 1;
    }
  }
}

function comparison(match: RegExpExecArray): FieldTest {
  return { kind: 'compare', op: match[1] as Comparison, number: Number(match[2]) };
}

/** `10.20.0.5`, `10.20.0.0/16`, `2001:db8::/32`: an address is a network of one. */
function networkOf(text: string | undefined): FieldTest | undefined {
  const [, address, length] = /^([^/]+)(?:\/(\d{1,3}))?$/.exec(text ?? '') ?? [];
  if (address === undefined || !network.safeParse(address).success) return undefined;
  const whole = address.includes(':') ? 128 : 32;
  const bits = length === undefined ? whole : Number(length);
  return bits <= whole ? { kind: 'network', address, bits } : undefined;
}

/** Reads the text; the parser keeps what it found up to a mistake. */
function read(text: string): { parsed: ParsedSearch; parser: Parser } {
  const parser = new Parser(text);
  const wrong = (error: SearchError) => ({ parsed: { ok: false, error } as const, parser });
  if (text.length > MAX_SEARCH_LENGTH) {
    return wrong({ code: 'too_long', position: MAX_SEARCH_LENGTH });
  }
  const bad = text.search(BAD_CHARACTER);
  if (bad !== -1) return wrong({ code: 'bad_character', position: bad });
  try {
    return { parsed: { ok: true, search: parser.parse() }, parser };
  } catch (err) {
    if (err instanceof SyntaxProblem) return wrong(err.at);
    throw err;
  }
}

export function parseSearch(text: string): ParsedSearch {
  return read(text).parsed;
}

/** The fields and the operators of a search, in order; up to the mistake when it has one. */
export function searchMarks(text: string): SearchMark[] {
  return [...read(text).parser.marks.values()].sort((a, b) => a.start - b.start);
}

/** A search for the events whose `field` is exactly `value`, as a person would write it. */
export function searchTerm(field: string, value: string | number | boolean): string {
  const quote = (text: string) => `"${text.replaceAll('"', '""')}"`;
  const text = String(value);
  NAME.lastIndex = 0;
  const name = NAME.exec(field)?.[0] === field ? field : quote(field);
  // Without quotes `10.0.0.0/8` would be every address of the network.
  const plain = /^[\w.@/\\-]+$/.test(text) && !(text.includes('/') && networkOf(text));
  return `${name}:${plain ? text : quote(text)}`;
}

/** What a search does with a value: asks for it, or leaves it out. */
export type ValueUse = 'kept' | 'left_out';

/** A search that clicks on values change. */
export interface SearchEditor {
  useOf(field: string, value: string | number | boolean): ValueUse | undefined;
  /** The text once the value is used so, or no longer used when it already was. */
  toggle(field: string, value: string | number | boolean, use: ValueUse): string;
}

/** Two searches with the same key find the same; the case of a value does not count. */
const keyOf = (search: Search): string =>
  JSON.stringify(search, (name, value: unknown) =>
    name === 'pattern' ? JSON.stringify(value).toLowerCase() : value,
  );

/**
 * The search as something that a click on a value narrows. A text with a mistake was never
 * searched for, so it counts as none.
 */
export function editSearch(text: string): SearchEditor {
  const { parsed, parser } = read(text);
  const whole = parsed.ok ? text.trim() : '';
  const parts = !parsed.ok ? [] : parser.joinedByOr ? [`(${whole})`] : parser.parts;
  const key = (part: string): string => {
    const again = parseSearch(part);
    return again.ok ? keyOf(again.search) : '';
  };
  const keys = parts.map(key);
  const written = (field: string, value: string | number | boolean) => {
    const kept = searchTerm(field, value);
    return { kept, left_out: `not ${kept}` };
  };
  const useOf: SearchEditor['useOf'] = (field, value) => {
    const ways = written(field, value);
    if (keys.includes(key(ways.kept))) return 'kept';
    return keys.includes(key(ways.left_out)) ? 'left_out' : undefined;
  };
  return {
    useOf,
    toggle: (field, value, use) => {
      const ways = written(field, value);
      const before = useOf(field, value);
      const [start] = parts;
      // As the person wrote it, when there is nothing to take away.
      if (before === undefined) {
        return [parser.joinedByOr ? (start ?? '') : whole, ways[use]].filter(Boolean).join(' ');
      }
      const own = [key(ways.kept), key(ways.left_out)];
      const rest = parts.filter((_, index) => !own.includes(keys[index] ?? ''));
      return [...rest, ...(before === use ? [] : [ways[use]])].join(' ');
    },
  };
}
