/**
 * The search language in SQL (S20, ARCHITECTURE §8.7). What a person types always travels in
 * parameters; the text of the statement comes from this folder.
 *
 * A search becomes two conditions. The exact one is what was asked for. The other is what an
 * index can answer: the words that an event must have, or the field with its value, and it
 * holds for every event the exact one holds for. An event is never missed because of an
 * index, and a search that no index can help with (`*katz*`, `sc-bytes>5000`) reads the
 * events of its period. `event-search.ts` says which of the two a statement begins with.
 */
import type { Comparison, FieldTest, Pattern, Search } from '@centinela/shared';
import type { Wanted } from '../detection/hunt.js';
import type { Said } from '../detection/sigma/modifiers.js';
import type { PatternToken } from '../detection/sigma/pattern.js';
import { fieldValueSql, originsOf, storedNames } from './event-field-sql.js';
import { sourcesFor } from './logsources.js';
import type { SqlParams } from './sql.js';
import { INSIDE_WORD } from './word-marks.js';

/** The expression of the `events_words` index: every word an event says (migration 012). */
export const EVENT_WORDS = `event_words(e.source, e.host, e.category, e.action, e.outcome,
      e.user_name, e.src_ip, e.src_port, e.message, e.fields)`;

// ---- the words an index knows ----------------------------------------------------------

/** A word of the index, or the beginning of one. */
export interface IndexWord {
  readonly text: string;
  readonly whole: boolean;
}

/** Of a longer run, this much is among the words of an event (migration 040). */
const LONGEST_WORD = 200;
/**
 * What PostgreSQL's parser reads as a number and parts from the letters after it: `1e5abc`. In
 * an event of ASCII alone it is one word (migration 012), so the number is how it begins.
 */
const SCIENTIFIC = /^\d+e\d+(?=\D)/i;

/**
 * Whether PostgreSQL surely takes a character for part of a word, and gives its lower case
 * back to it: ASCII letters and digits, and the letters of most languages.
 */
function isPlain(character: string): boolean {
  if (/[A-Za-z0-9]/.test(character)) return true;
  const lower = character.toLowerCase();
  return (
    /^\p{L}$/u.test(character) &&
    character.length === 1 &&
    character.toUpperCase().toLowerCase() === lower
  );
}

/**
 * The words that a text needs to have to look like the pattern. `loose.start` and
 * `loose.end` say that the text may go on, without a space, before or after what the pattern
 * says. A piece of a word at a loose end, or next to a wildcard, is good only for its beginning.
 */
export function wordsOf(
  pattern: Pattern,
  loose: { readonly start: boolean; readonly end: boolean },
): IndexWord[] {
  const words = new Map<string, IndexWord>();
  const add = (text: string, whole: boolean) => words.set(`${whole} ${text}`, { text, whole });
  pattern.forEach((piece, index) => {
    if (typeof piece !== 'string') return;
    const opens = index === 0 && !loose.start;
    const closes = index === pattern.length - 1 && !loose.end;
    // Anything beyond ASCII may be part of a word; `isPlain` says of which it is sure.
    for (const run of piece.matchAll(/[A-Za-z0-9\u0080-\uffff]+/g)) {
      if (run.index === 0 && !opens) continue;
      const characters = Array.from(run[0]);
      const unsure = characters.findIndex((character) => !isPlain(character));
      const sure = unsure === -1 ? run[0] : characters.slice(0, unsure).join('');
      if (sure === '') continue;
      const ends = run.index + run[0].length < piece.length || closes;
      const text = sure.slice(0, LONGEST_WORD);
      const number = SCIENTIFIC.exec(text)?.[0];
      if (number !== undefined) add(number, false);
      else add(text, ends && text.length === run[0].length);
    }
  });
  return [...words.values()];
}

/** All of these words, as the text of a `tsquery`. */
export const allOf = (words: readonly IndexWord[]): string =>
  // Letters and digits only, so there is nothing to escape inside the quotes.
  words.map(({ text, whole }) => `'${text}'${whole ? '' : ':*'}`).join(' & ');

// ---- what a text looks like ------------------------------------------------------------

/** A `LIKE` pattern: `%` and `_` are its wildcards, and a backslash makes them plain. */
function likePattern(pattern: Pattern): string {
  return pattern
    .map((piece) =>
      typeof piece === 'string'
        ? piece.replaceAll(/[\\%_]/g, '\\$&')
        : piece.any === 'many'
          ? '%'
          : '_',
    )
    .join('');
}

/**
 * Where a word begins: at the start, or after what is not part of one. An accent written
 * apart from its letter, as macOS does in the names of files, is part of the word for the
 * index, and so is a character that takes no room, like a zero-width space. PostgreSQL's
 * class of letters leaves them out, and `INSIDE_WORD` has them.
 */
export const WORD_START = `(?:^|[^[:alnum:]${INSIDE_WORD}])`;

/** The pattern as a regular expression of PostgreSQL, from where a word begins. */
function fromWordStart(pattern: Pattern): string {
  const pieces = pattern.map((piece) =>
    typeof piece === 'string'
      ? // Before an ASCII mark a backslash takes any meaning from it.
        piece.replaceAll(/[!-/:-@[-`{-~]/g, '\\$&')
      : piece.any === 'many'
        ? '.*'
        : '.',
  );
  return WORD_START + pieces.join('');
}

/**
 * Names of `fields` that say how Ámbar classified the event and not what the log said. A
 * word is not looked for in them; `action:`, `category:` and `outcome:` are.
 */
const CLASSIFICATION = "'{event.action,event.category,event.outcome}'";

/** Text anywhere an event says something: its line, who and where, and each value. */
function saysText(pattern: Pattern, params: SqlParams): string {
  const [first] = pattern;
  const startsWord = typeof first === 'string' && /^[\p{L}\p{N}]/u.test(first);
  const [operator, sought] = startsWord
    ? ['~*', params.add(fromWordStart(pattern))]
    : ['ILIKE', params.add(`%${likePattern(pattern)}%`)];
  // One look at all the values together, for the longest word asked, spares most events the
  // look at each. Letters and digits are written in JSON as they are.
  const [longest] = pattern
    .flatMap((piece) => (typeof piece === 'string' ? (piece.match(/[A-Za-z0-9]+/g) ?? []) : []))
    .sort((a, b) => b.length - a.length);
  const glance =
    longest === undefined ? '' : `e.fields::text ILIKE ${params.add(`%${longest}%`)} AND `;
  return `(e.message ${operator} ${sought} OR e.host ${operator} ${sought}
      OR e.user_name ${operator} ${sought} OR host(e.src_ip) ${operator} ${sought}
      OR e.src_port::text ${operator} ${sought}
      OR (${glance}EXISTS (SELECT 1 FROM jsonb_each_text(e.fields) AS f
        WHERE f.key <> ALL (${CLASSIFICATION}::text[]) AND f.value ${operator} ${sought})))`;
}

// ---- what a value looks like -----------------------------------------------------------

const NUMBER = "'^-?[0-9]{1,15}([.][0-9]{1,6})?$'";
const IPV4 = "'^(?:(?:0|[1-9][0-9]{0,2})[.]){3}(?:0|[1-9][0-9]{0,2})$'";
const IPV6 = "'^[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*$'";

/** The operator as it is in SQL; the four are the same there. */
const comparisons: Readonly<Record<Comparison, string>> = {
  '<': '<',
  '<=': '<=',
  '>': '>',
  '>=': '>=',
};

/** Whether a value, given as text, passes a test. */
function passes(value: string, test: FieldTest, params: SqlParams): string {
  switch (test.kind) {
    case 'present':
      return `${value} IS NOT NULL`;
    case 'like':
      return `${value} ILIKE ${params.add(likePattern(test.pattern))}`;
    case 'compare':
      return `CASE WHEN ${value} ~ ${NUMBER}
      THEN ${value}::numeric ${comparisons[test.op]} ${params.add(test.number)}::numeric END`;
    case 'network': {
      const written = test.address.includes(':') ? IPV6 : IPV4;
      const network = params.add(`${test.address}/${test.bits}`);
      return `CASE WHEN ${value} ~ ${written} AND pg_input_is_valid(${value}, 'inet')
      THEN ${value}::inet <<= ${network}::inet END`;
    }
  }
}

/** The names the dashboard uses, which are columns of the table. */
const COLUMNS: Readonly<Record<string, string>> = {
  source: 'e.source',
  host: 'e.host',
  category: 'e.category',
  action: 'e.action',
  outcome: 'e.outcome',
  user: 'e.user_name',
  ip: 'host(e.src_ip)',
  port: 'e.src_port::text',
  message: 'e.message',
};
/** The value a name has in an event, as text: a column of the dashboard, or a field. */
export function searchValueSql(name: string, params: SqlParams): string {
  return Object.hasOwn(COLUMNS, name)
    ? `(${COLUMNS[name] ?? ''})::text`
    : fieldValueSql(name, params);
}

const plainText = (test: FieldTest): string | undefined =>
  test.kind === 'like' && test.pattern.length <= 1 && typeof (test.pattern[0] ?? '') === 'string'
    ? ((test.pattern[0] as string | undefined) ?? '')
    : undefined;

/** Whether a column passes a test, in the way its own index can answer when there is one. */
function columnPasses(name: string, test: FieldTest, params: SqlParams): string {
  const text = plainText(test);
  if (text !== undefined && ['source', 'category', 'action', 'outcome'].includes(name)) {
    // Ámbar's own words, which its parsers write in lower case. PostgreSQL knows how
    // frequent each one is.
    return `${COLUMNS[name]} = ${params.add(text.toLowerCase())}`;
  }
  if (test.kind === 'network' && name === 'ip') {
    return `e.src_ip <<= ${params.add(`${test.address}/${test.bits}`)}::inet`;
  }
  if (test.kind === 'compare' && name === 'port') {
    return `e.src_port ${comparisons[test.op]} ${params.add(test.number)}::numeric`;
  }
  return passes(COLUMNS[name] ?? '', test, params);
}

/** The words that any value that passes the test has. */
function wordsOfTest(test: FieldTest): IndexWord[] {
  if (test.kind === 'like') return wordsOf(test.pattern, { start: false, end: false });
  if (test.kind !== 'network' || test.address.includes(':')) return [];
  // The octets of the network that are whole.
  const octets = test.address.split('.').slice(0, Math.floor(test.bits / 8));
  return [...new Set(octets)].map((text) => ({ text, whole: true }));
}

/** Whether a field, or a column of the dashboard, passes a test. */
function fieldPasses(name: string, test: FieldTest, params: SqlParams): string {
  const inFields = unknowable(passes(fieldValueSql(name, params), test, params));
  if (!Object.hasOwn(COLUMNS, name)) return inFields;
  // A log can have a field of its own with the name of a column: FortiGate's `action`.
  return `(${columnPasses(name, test, params)} OR ${inFields})`;
}

/** What was asked, as conditions on `events e`. */
export interface Asked {
  /** True for the events that were asked for. */
  readonly exact: (params: SqlParams) => string;
  /** True for all of those and for some more, and answered by an index, when one helps. */
  readonly indexed: ((params: SqlParams) => string) | undefined;
}

const askedWith = (needed: Needed | undefined, exact: Asked['exact']): Asked => ({
  exact,
  indexed: needed && ((params) => neededSql(needed, params)),
});

/** What a filter on a column alone asks, `/api/events?host=web-01`. */
export function askedOfColumn(
  name: 'source' | 'host' | 'action' | 'outcome',
  value: string,
): Asked {
  const test: FieldTest = { kind: 'like', pattern: [value] };
  return askedWith(neededWords(wordsOfTest(test)), (params) =>
    // What PostgreSQL knows of the column it would multiply by what it knows of the words, as
    // if one did not follow from the other, and expect too few.
    unknowable(columnPasses(name, test, params)),
  );
}

// ---- a search --------------------------------------------------------------------------

/**
 * PostgreSQL has no statistics for most of these conditions and would take them for true
 * once in two hundred events, so it would read a whole period where the first page is a few
 * rows away. Of a `CASE` it supposes one in two.
 */
const unknowable = (condition: string): string => `CASE WHEN ${condition} THEN true ELSE false END`;

/** True for the events that were asked for; false or null for the rest. */
function exactly(search: Search, params: SqlParams): string {
  switch (search.kind) {
    case 'everything':
      return 'true';
    case 'text':
      return unknowable(saysText(search.pattern, params));
    case 'field':
      return fieldPasses(search.field, search.test, params);
    case 'not':
      return `(${exactly(search.part, params)}) IS NOT TRUE`;
    case 'and':
    case 'or': {
      const parts = search.parts.map((part) => exactly(part, params));
      return `(${parts.join(search.kind === 'and' ? ' AND ' : ' OR ')})`;
    }
  }
}

/** What an index can answer about a search. */
export type Needed =
  /** The event has all of these words. */
  | { readonly kind: 'words'; readonly words: readonly IndexWord[] }
  /** It has one of these, each a field with its value: `LogonType=10`. */
  | { readonly kind: 'named'; readonly values: readonly string[] }
  /** It comes from this address. The table has an index of them. */
  | { readonly kind: 'address'; readonly address: string }
  | { readonly kind: 'and' | 'or'; readonly parts: readonly Needed[] };

const neededWords = (words: readonly IndexWord[]): Needed | undefined =>
  words.length === 0 ? undefined : { kind: 'words', words };

/**
 * A value that the index has with the name of its field, because its words alone are in half
 * of the events: up to 45 characters, with no letter and no number of four digits (migration
 * 012). Only of ASCII is it sure that PostgreSQL agrees on what a letter is.
 */
const NAMED_VALUE = /^(?!.*\d{4})[ -@[-`{-~]{0,45}$/;
/** The longest name, in bytes, that is there with its value. */
const LONGEST_NAME = 200;
/** The names a web log has. Their values are not there with them: their words serve. */
export const WEB_NAMES: ReadonlySet<string> = new Set(
  [
    'process.name cs-method cs-uri-stem cs-uri-query cs-version sc-status sc-bytes cs-referer',
    'cs-user-agent http.request.time url.original url.query_decoded c-ip source.ip source.address',
  ].flatMap((names) => names.split(' ')),
);
const WEB_STORED: ReadonlySet<string> = new Set([...WEB_NAMES].flatMap(storedNames));

/** The one value that passes a test: a text, or an address, which IPv4 writes in one way. */
function onlyValue(test: FieldTest): string | undefined {
  if (test.kind !== 'network') return plainText(test);
  return test.bits === 32 && !test.address.includes(':') ? test.address : undefined;
}

/** A field with its value, under each of the names it can be stored with. */
function neededField(name: string, test: FieldTest): Needed | undefined {
  const text = onlyValue(test);
  if (text === undefined || !NAMED_VALUE.test(text)) return undefined;
  const origins = originsOf(name);
  if (origins.some(({ from, derivation }) => from.startsWith('@') || derivation === 'base')) {
    return undefined;
  }
  const names = [...new Set([...storedNames(name), ...origins.map(({ from }) => from)])];
  const isThere = (stored: string) =>
    !WEB_STORED.has(stored) && Buffer.byteLength(stored) <= LONGEST_NAME;
  if (!names.every(isThere)) return undefined;
  return { kind: 'named', values: names.map((stored) => `${stored}=${text}`) };
}

/** What an index tells about a name and its value better than by the words of the value. */
function neededByField(name: string, test: FieldTest): Needed | undefined {
  const asField = neededField(name, test);
  if (!Object.hasOwn(COLUMNS, name)) return asField;
  const address = name === 'ip' && test.kind === 'network' ? onlyValue(test) : undefined;
  if (address === undefined || asField === undefined) return undefined;
  // The column, or a field of the log's own with the same name.
  return { kind: 'or', parts: [{ kind: 'address', address }, asField] };
}

/** What is needed when all of the parts hold, or one of them, by what each one needs. */
function neededTogether(
  kind: 'and' | 'or',
  parts: readonly (Needed | undefined)[],
): Needed | undefined {
  const known = parts.filter((part) => part !== undefined);
  // In an `or`, a part that needs nothing lets any event in.
  if (known.length === 0 || (kind === 'or' && known.length < parts.length)) return undefined;
  return { kind, parts: known };
}

/** What every event that a search finds has; undefined when no index can tell. */
export function neededFor(search: Search): Needed | undefined {
  switch (search.kind) {
    case 'everything':
    case 'not':
      return undefined;
    case 'text':
      // Text is found where a word begins, unless it begins with a wildcard.
      return neededWords(
        wordsOf(search.pattern, { start: typeof search.pattern[0] !== 'string', end: true }),
      );
    case 'field':
      return neededByField(search.field, search.test) ?? neededWords(wordsOfTest(search.test));
    case 'and':
    case 'or':
      return neededTogether(search.kind, search.parts.map(neededFor));
  }
}

/** The pattern of a rule as one of a search. A dash of any kind is never part of a word. */
function patternOfRule(tokens: readonly PatternToken[]): Pattern {
  const pieces: Pattern[number][] = [];
  for (const token of tokens) {
    const last = pieces[pieces.length - 1];
    if (token.kind === 'any' || token.kind === 'one') {
      pieces.push({ any: token.kind === 'any' ? 'many' : 'one' });
      continue;
    }
    const text = token.kind === 'text' ? token.text : ' ';
    if (typeof last === 'string') pieces[pieces.length - 1] = last + text;
    else pieces.push(text);
  }
  return pieces;
}

/** A number as JavaScript writes the ones that are very big or very small: `-2.5e-10`. */
const WITH_EXPONENT = /^-?\d(?:\.\d+)?e[+-]\d+$/i;
/** What every part of one is made of. */
const OF_A_NUMBER = /^[\d.e+-]*$/i;

/**
 * Whether a number with an exponent can be what passes the pattern of a rule. The engine reads
 * a number of an event as JavaScript writes it, `1e+21`, and PostgreSQL has it with all its
 * digits, `1000000000000000000000`: the words of the index are others, so such a pattern is
 * not looked for by its words.
 */
function takesNumberWithExponent(tokens: readonly PatternToken[]): boolean {
  const said = tokens.map((token) => (token.kind === 'text' ? token.text : '')).join('');
  const whole = tokens.every((token) => token.kind === 'text');
  return whole ? WITH_EXPONENT.test(said) : OF_A_NUMBER.test(said);
}

/** The words of what the events of a rule say (S21). */
function neededBySaid(said: Said): Needed | undefined {
  if (said.kind !== 'like') return neededTogether(said.kind, said.parts.map(neededBySaid));
  if (takesNumberWithExponent(said.pattern)) return undefined;
  return neededWords(wordsOf(patternOfRule(said.pattern), { start: false, end: false }));
}

/** The text of a `tsquery` for what needs nothing but words; undefined for anything else. */
function wordsQuery(needed: Needed): string | undefined {
  if (needed.kind === 'words') return allOf(needed.words);
  if (needed.kind !== 'and' && needed.kind !== 'or') return undefined;
  const parts = needed.parts.flatMap((part) => wordsQuery(part) ?? []);
  if (parts.length < needed.parts.length) return undefined;
  return parts.map((part) => `(${part})`).join(needed.kind === 'and' ? ' & ' : ' | ');
}

function neededSql(needed: Needed, params: SqlParams): string {
  if (needed.kind === 'address') return `e.src_ip = ${params.add(needed.address)}::inet`;
  if (needed.kind === 'named') {
    // Taken as they are and not as text to divide in words. A quote or a backslash inside
    // the quotes is written twice.
    const values = needed.values.map((value) => `'${value.replaceAll(/['\\]/g, '$&$&')}'`);
    return `${EVENT_WORDS} @@ ${params.add(values.join(' | '))}::tsquery`;
  }
  // All the words in one question. A rule can need thousands, and for each question that is put
  // to an event, and not to the index, PostgreSQL takes the words out of it once more.
  const words = wordsQuery(needed);
  if (words !== undefined || needed.kind === 'words') {
    return `${EVENT_WORDS} @@ to_tsquery('simple', ${params.add(words)})`;
  }
  const parts = needed.parts.map((part) => neededSql(part, params));
  return `(${parts.join(needed.kind === 'and' ? ' AND ' : ' OR ')})`;
}

/**
 * The events that can match a rule: those of its sources that say what it needs. An index
 * finds them by the words of that or, when it has none, by those of the sources' names.
 */
export function wantedCondition({ logsource, said }: Wanted, params: SqlParams): string {
  const sources = sourcesFor(logsource);
  const words =
    (said === null ? undefined : neededBySaid(said)) ??
    neededTogether(
      'or',
      sources.map((name) => neededWords(wordsOf([name], { start: false, end: false }))),
    );
  const ofSources = `e.source = ANY (${params.add(sources)}::text[])`;
  return `(${ofSources}${words === undefined ? '' : ` AND ${neededSql(words, params)}`})`;
}

/** What a search asks. */
export const askedInSearch = (search: Search): Asked =>
  askedWith(neededFor(search), (params) => exactly(search, params));
