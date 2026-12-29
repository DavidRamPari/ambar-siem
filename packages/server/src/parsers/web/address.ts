/**
 * The address of a request, as it was asked for and as who answers it reads it (S75, ARCHITECTURE
 * §5.10).
 *
 * A log has the address as it came. Whoever sends it can write any letter as `%55`, a space as
 * `+`, `%09` or a comment of SQL, and a path with `//` or `/./` in it, and the server answers the
 * same. A rule has one way of writing what it looks for, or two or three. So it looks at what came
 * and, when that is another text, at what it says.
 *
 * Whoever attacks writes it, so nothing here takes longer than the address is long.
 */

import { MAX_MESSAGE_LENGTH } from '@centinela/shared';

/** `%00` ends a text for some programs, and rules look for it so: it stays as it is. */
const ESCAPED = /(?:%(?!00)[0-9A-Fa-f]{2})+/g;
/** How IIS lets a letter be written. */
const ESCAPED_WIDE = /%u(?!0000)([0-9A-Fa-f]{4})/gi;
/** A letter or a digit, which nobody has to escape. */
const ESCAPED_LETTER = /%(?:3[0-9]|[46][1-9A-Fa-f]|[57][0-9Aa])/g;

/** The text of some bytes: UTF-8, or a character for each byte when they are not. */
function textOfBytes(hex: string): string {
  const bytes = Buffer.from(hex, 'hex');
  const read = bytes.toString('utf8');
  return read.includes('\uFFFD') ? bytes.toString('latin1') : read;
}

/** Each run of `%XX` as the text of its bytes. What is not an escape stays as it is. */
export function unescaped(text: string): string {
  if (!text.includes('%')) return text;
  return text
    .replace(ESCAPED_WIDE, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))
    .replace(ESCAPED, (run) => textOfBytes(run.replaceAll('%', '')));
}

/** How a log writes what would end its text, or is not printable. */
const ESCAPED_BY_LOG = /(?:\\x[0-9A-Fa-f]{2})+|\\["\\]/g;

/**
 * An address as it was sent. A client can send a quote as it is, as curl does, and then nginx
 * writes `\x22` and Apache `\"`: with `%22` in its place a rule saw it, and so not (S79). Caddy and
 * Traefik write it as it is, and whoever sends them a `\x22` gets one more way of being read: an
 * address is read as it is written and, when this gives another text, as this says that it was
 * sent (`addressOf`). Until the review of 0.4.4 it was read only in the second way, and
 * `'\x2F\x2A'`, which is a text for a database behind Caddy, was a comment here that hid what came
 * after it (R07).
 */
const asSent = (text: string): string =>
  text.includes('\\')
    ? text.replace(ESCAPED_BY_LOG, (run) =>
        run.length === 2 ? run.slice(1) : textOfBytes(run.replaceAll('\\x', '')),
      )
    : text;

/** Whoever escapes twice hopes that something reads it twice. Three times is enough. */
const TIMES = 3;

/** What was read once, read until it says the same. */
function readAgain(once: string): string {
  let read = once;
  for (let i = 1; i < TIMES; i += 1) {
    const next = unescaped(read);
    if (next === read) break;
    read = next;
  }
  return read;
}
const fullyUnescaped = (text: string): string => readAgain(unescaped(text));

/** Only the letters and the digits: a rule can look for `%2F`, and nobody for `%61`. */
const withLetters = (text: string): string =>
  text.replace(ESCAPED_LETTER, (escape) => String.fromCharCode(parseInt(escape.slice(1), 16)));

/** A path without `//` and `/./`, which say nothing. */
const squeezed = (path: string): string => path.replace(/\/(?:\.?\/)+/g, '/');

/** And without `/x/../`, with `/` for `\`, and without what comes after a `;` in each part. */
function resolved(path: string): string {
  const open: string[] = [];
  const parts = path.replaceAll('\\', '/').split('/');
  parts.forEach((part, i) => {
    const semicolon = part.indexOf(';');
    const name = semicolon === -1 ? part : part.slice(0, semicolon);
    if (name === '..') open.pop();
    if (name !== '' && name !== '.' && name !== '..') open.push(name);
    else if (i === parts.length - 1 && open.length > 0) open.push('');
  });
  return `/${open.join('/')}`;
}

const different = (texts: readonly string[]): string[] => [...new Set(texts)];

/** Where the name of the last parameter ends in a part of a query, or -1: its last `=` or `&`. */
function nameEnd(text: string): number {
  for (let at = text.length - 1; at >= 0; at -= 1) {
    const code = text.charCodeAt(at);
    if (code === 61 || code === 38) return at;
  }
  return -1;
}

/** For Windows a `\` in the way out of a folder is a `/`. */
const withBars = (text: string): string =>
  text.includes('..\\') ? squeezed(text.replaceAll('\\', '/')) : text;

/**
 * A query without `x/../`, which says nothing to PHP or to Windows even when there is no `x`:
 * `file=../a/../../b/../../etc` is `file=../../../etc`. What is before the value of a parameter
 * stays where it is.
 */
function folded(text: string): string {
  if (!text.includes('/..')) return text;
  const kept: string[] = [];
  /** Whether each of them comes right after the one before it, with no bar between the two. */
  const stuck: boolean[] = [];
  /** The last one is the name of a parameter, and its value begins with what comes now. */
  let bare = false;
  for (const part of text.split('/')) {
    const last = kept.at(-1);
    if (part !== '..' || bare || last === undefined) {
      kept.push(part);
      stuck.push(bare);
      bare = false;
      continue;
    }
    // Looked at only when it goes, or stays for good: a long one with a thousand folders that
    // come and go after it is not read a thousand times.
    const at = nameEnd(last);
    if (/^\.{0,2}$/.test(last.slice(at + 1))) {
      kept.push(part);
      stuck.push(false);
    } else if (at === -1) {
      kept.pop();
      bare = stuck.pop() === true;
    } else {
      kept[kept.length - 1] = last.slice(0, at + 1);
      bare = true;
    }
  }
  return kept.map((part, i) => (i === 0 || stuck[i] === true ? part : `/${part}`)).join('');
}

// ---- what a language of queries takes for a space -------------------------------------------------

const [LINE, RETURN, SPACE, BANG, HASH, STAR, DASH, BAR, DELETE] = [
  10, 13, 32, 33, 35, 42, 45, 47, 127,
];
/** A space or a control character: what MySQL and MariaDB ask for after `--`. */
const isBlank = (code: number): boolean => code <= SPACE || code === DELETE;
const isDigit = (code: number): boolean => code >= 48 && code <= 57;
const isLetterOrDigit = (code: number): boolean =>
  isDigit(code) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122);

/**
 * Where each comment ends for PostgreSQL and SQL Server, by where it opens: one can have another
 * in it, and it ends where its own one closes. One that does not close is not here.
 */
function nestedEnds(text: string): Map<number, number> {
  const ends = new Map<number, number>();
  const open: number[] = [];
  for (let at = 0; at < text.length - 1; at += 1) {
    const [code, next] = [text.charCodeAt(at), text.charCodeAt(at + 1)];
    if (code === BAR && next === STAR) open.push(at);
    else if (code !== STAR || next !== BAR) continue;
    else {
      const from = open.pop();
      if (from !== undefined) ends.set(from, at + 2);
    }
    at += 1;
  }
  return ends;
}

/** A way of reading the comments of a text. */
interface Reading {
  /** One can have another in it, and `--` begins one whatever comes after: as PostgreSQL has it. */
  readonly nested: boolean;
  /** `#` begins one whatever comes after, as MySQL has it, and not only before a word. */
  readonly hash: boolean;
  /** Where the comment of a line ends, or what says that it may be none. */
  readonly lineEnds: RegExp;
}
/**
 * What ends a text or a name of SQL is in none of the comments of a line of the first two: it could
 * be a text that has `-- ` in it, and what follows something to hide. Whoever attacks can put a
 * quote in a comment all the same, so the last two take each comment of a line for what it is
 * outside of a text (S90). The line ends at a `\r` too for PostgreSQL, and not for MySQL.
 */
const SURE: Reading = { nested: false, hash: false, lineEnds: /[\n'"`$\]]/g };
const SURE_NESTED: Reading = { nested: true, hash: false, lineEnds: /[\n\r'"`$\]]/g };
const EVERY: Reading = { nested: false, hash: true, lineEnds: /\n/g };
const EVERY_NESTED: Reading = { nested: true, hash: false, lineEnds: /[\n\r]/g };

/**
 * A text with one space for each comment of a language of queries, read from left to right as a
 * database reads it: what opens first is the comment, whatever it has in it.
 *
 * - One that opens and closes. For MySQL, MariaDB, Oracle and SQLite it ends where it first
 *   closes; `nested` is how PostgreSQL and SQL Server read it. MySQL and MariaDB run what is in
 *   one that begins with `/*!50000` or `/*M!100000`, so that stays.
 * - `--`, a blank and what follows up to the end of the line, as every database reads it. Any
 *   control character is that blank for MySQL and MariaDB, and not only a space or a tab.
 * - `--` or `#`, a word of letters and digits or nothing, and the end of the line: so the tools
 *   that attack write a space. With more than a word it is a comment for one of them alone: for
 *   MySQL `2--(0)` is arithmetic, and for PostgreSQL `#` is a sign.
 * - With `nested`, `--` and what follows up to the end of the line, whatever comes after the two
 *   dashes, and the line ends at a `\r` too: so PostgreSQL reads it. MySQL goes on reading after
 *   that `\r`, which is why this is the second reading and not the only one.
 * - With `hash`, `#` and what follows up to the end of the line: so MySQL reads it.
 *
 * A comment that does not close is none here. For a database it goes on to the end, and that is
 * how `x=/*` before what is asked for took all of it out of sight (before-next review, R04).
 */
function withoutComments(text: string, { nested, hash, lineEnds }: Reading): string {
  const ends = nested ? nestedEnds(text) : undefined;
  let read = '';
  let from = 0;
  /** The next place where one closes, and the next of `lineEnds`: each is looked for once. */
  let [closes, lineEnd] = [-2, -2];
  for (let at = 0; at < text.length; at += 1) {
    const code = text.charCodeAt(at);
    if (code !== BAR && code !== STAR && code !== DASH && code !== HASH) continue;
    const next = text.charCodeAt(at + 1);
    let end = -1;
    if (code === STAR) {
      if (next === BAR) end = at + 2;
    } else if (code === BAR) {
      if (next !== STAR) continue;
      const version =
        text.charCodeAt(at + 2) === BANG ? at + 3 : text.startsWith('M!', at + 2) ? at + 4 : -1;
      if (ends !== undefined) end = ends.get(at) ?? -1;
      else if (version !== -1) {
        end = version;
        while (isDigit(text.charCodeAt(end))) end += 1;
      } else {
        if (closes !== -1 && closes < at + 2) closes = text.indexOf('*/', at + 2);
        end = closes === -1 ? -1 : closes + 2;
      }
      // It opens nothing, and its `*` closes nothing either.
      if (end === -1) at += 1;
    } else if (code === HASH || next === DASH) {
      const after = code === HASH ? at + 1 : at + 2;
      let word = after;
      while (isLetterOrDigit(text.charCodeAt(word))) word += 1;
      if (text.charCodeAt(word) === RETURN) word += 1;
      if (text.charCodeAt(word) === LINE) end = word + 1;
      else if (code === HASH ? hash : nested || isBlank(text.charCodeAt(after))) {
        if (lineEnd !== -1 && lineEnd < after) {
          lineEnds.lastIndex = after;
          lineEnd = lineEnds.exec(text)?.index ?? -1;
        }
        const ended = lineEnd === -1 ? -1 : text.charCodeAt(lineEnd);
        if (ended === LINE || ended === RETURN) end = lineEnd + 1;
      }
    }
    if (end === -1) continue;
    read += `${text.slice(from, at)} `;
    from = end;
    at = end - 1;
  }
  return from === 0 ? text : read + text.slice(from);
}

/** What can make a comment, in a text that was read. */
const COMMENT_MARK = /\/\*|\*\/|--|#/;
/** What can make a comment of a line, and a line that ends. */
const LINE_COMMENT_MARK = /--|#/;
const LINE_ENDED = /[\n\r]/;
/** Every control character too: SQL Server takes each of them for a space. */
const BLANKS = /[\s\p{Cc}]+/gu;

/** One space for each tab or new line, and one bar for `//` and `/./`. */
const plainOf = (text: string): string => squeezed(text.replace(BLANKS, ' '));

/**
 * What a text says to a language of queries, once for each way of reading its comments that gives
 * another text.
 */
function plainWays(text: string): string[] {
  if (!COMMENT_MARK.test(text)) return [plainOf(text)];
  const ways = [SURE];
  const first = text.indexOf('/*');
  // Two that open, or a comment of a line, which PostgreSQL begins and ends in its own way.
  if ((first !== -1 && text.includes('/*', first + 2)) || text.includes('--')) {
    ways.push(SURE_NESTED);
  }
  if (LINE_ENDED.test(text) && LINE_COMMENT_MARK.test(text)) ways.push(EVERY, EVERY_NESTED);
  return different(ways.map((way) => plainOf(withoutComments(text, way))));
}

/** Nearly every address has none of these, and is read as it was written. */
const ODD_IN_PATH = /[%\\;]|\/[/.*]/;
const ODD_IN_QUERY = /[%+\s\\]|\/[*/.]/;

/**
 * From what was written to what it says, one step of reading after the other. The last two are
 * there once more when a comment can be read in two ways.
 */
function readPath(path: string): string[] {
  const once = unescaped(path);
  const read = readAgain(once);
  const steps = [path, squeezed(withLetters(path)), once, read];
  for (const plain of plainWays(read)) steps.push(plain, resolved(plain));
  return steps;
}

/**
 * The parameters of a query are read one by one: a comment that opens in one does not close in
 * another. An application can put two of them in one query all the same, and so the whole is
 * read too.
 */
function readQuery(query: string): string[] {
  const once = query.replaceAll('+', ' ').split('&').map(unescaped);
  const parts = once.map(readAgain);
  const read = parts.join('&');
  const steps = [query, withLetters(query), once.join('&'), read];
  let plains = [plainOf(read)];
  if (COMMENT_MARK.test(read)) {
    const ways = parts.map(plainWays);
    plains = [ways.map((way) => way[0]).join('&')];
    if (parts.length > 1) plains.push(plainOf(withoutComments(read, SURE)));
    // Whoever has fewer ways than another goes on with its last one.
    for (let n = 1; ways.some((way) => way.length > n); n += 1) {
      plains.push(ways.map((way) => way[Math.min(n, way.length - 1)]).join('&'));
    }
  }
  // With `x/../` and without: a rule can look for a path that is written with it.
  // The second one of each two is as the rules write it when they do not have the space itself.
  for (const plain of different(plains.flatMap((plain) => [plain, folded(withBars(plain))]))) {
    steps.push(plain, plain.replaceAll(' ', '%20'));
  }
  return steps;
}

/** The ways of reading each part of an address, the one that was written first. */
export interface Address {
  readonly paths: readonly string[];
  /** None when it asks for nothing. */
  readonly queries: readonly string[];
  /** The path with its query. */
  readonly wholes: readonly string[];
}

/**
 * What was asked for as it is read, to be found by its words when somebody searches; undefined
 * when it was written so. Of one that is longer than a line the event has enough copies.
 */
export function addressRead(path: string, query: string | undefined): string | undefined {
  const odd = ODD_IN_PATH.test(path) || (query !== undefined && ODD_IN_QUERY.test(query));
  const written = query === undefined ? path : `${path}?${query}`;
  if (!odd || written.length > MAX_MESSAGE_LENGTH) return undefined;
  const asked = query === undefined ? '' : `?${fullyUnescaped(asSent(query).replaceAll('+', ' '))}`;
  const read = `${fullyUnescaped(asSent(path))}${asked}`;
  return read === written ? undefined : read;
}

const NOTHING: readonly string[] = [];

/** The ways of reading an address that is taken as it is written here. */
function readingsOf(path: string, query: string | undefined): Address {
  const odd = ODD_IN_PATH.test(path);
  if (query === undefined) {
    const paths = odd ? different(readPath(path)) : [path];
    return { paths, queries: NOTHING, wholes: paths };
  }
  if (!odd && !ODD_IN_QUERY.test(query)) {
    return { paths: [path], queries: [query], wholes: [`${path}?${query}`] };
  }
  const [paths, queries] = [readPath(path), readQuery(query)];
  // Each step of the one with the same step of the other; the first four are of both.
  const at = (steps: readonly string[], step: number): string =>
    steps[step] ?? steps[4 + (step % 2)] ?? '';
  const wholes: string[] = [];
  for (let step = 0; step < Math.max(paths.length, queries.length); step += 1) {
    wholes.push(`${at(paths, step)}?${at(queries, step)}`);
  }
  return { paths: different(paths), queries: different(queries), wholes: different(wholes) };
}

/**
 * The ways of reading an address: as the log has it and, when the log may have written a quote or
 * a bar in its own way, as it was sent then. Which server wrote the line is not asked: nginx and
 * Apache write so, Caddy and Traefik do not, and each of them has here the reading that is true
 * of it. The one that was written goes first.
 */
export function addressOf(path: string, query: string | undefined): Address {
  const written = readingsOf(path, query);
  if (!path.includes('\\') && query?.includes('\\') !== true) return written;
  const [sentPath, sentQuery] = [asSent(path), query === undefined ? undefined : asSent(query)];
  if (sentPath === path && sentQuery === query) return written;
  const sent = readingsOf(sentPath, sentQuery);
  return {
    paths: different([...written.paths, ...sent.paths]),
    queries: different([...written.queries, ...sent.queries]),
    wholes: different([...written.wholes, ...sent.wholes]),
  };
}
