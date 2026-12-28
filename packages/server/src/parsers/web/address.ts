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

/**
 * Each run of `%XX` as the text of its bytes: UTF-8, or a character for each byte when they are
 * not. What is not an escape stays as it is.
 */
export function unescaped(text: string): string {
  if (!text.includes('%')) return text;
  return text
    .replace(ESCAPED_WIDE, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))
    .replace(ESCAPED, (run) => {
      const bytes = Buffer.from(run.replaceAll('%', ''), 'hex');
      const read = bytes.toString('utf8');
      return read.includes('\uFFFD') ? bytes.toString('latin1') : read;
    });
}

/** Whoever escapes twice hopes that something reads it twice. Three times is enough. */
const TIMES = 3;

function fullyUnescaped(text: string): string {
  let read = text;
  for (let i = 0; i < TIMES; i += 1) {
    const next = unescaped(read);
    if (next === read) break;
    read = next;
  }
  return read;
}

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

/**
 * A query with one space where a language of queries takes a comment, a tab or a new line for
 * one. MySQL runs what is in a comment that begins with `/*!50000`, so that stays.
 */
function withPlainBlanks(query: string): string {
  let read = query;
  if (query.includes('/*')) {
    read = '';
    let from = 0;
    for (let at = query.indexOf('/*'); at !== -1; at = query.indexOf('/*', from)) {
      read += `${query.slice(from, at)} `;
      if (query[at + 2] === '!') {
        from = at + 3;
        while (/\d/.test(query[from] ?? '')) from += 1;
        continue;
      }
      const end = query.indexOf('*/', at + 2);
      from = end === -1 ? query.length : end + 2;
    }
    read = (read + query.slice(from)).replaceAll('*/', ' ');
  }
  return read.replace(/\s+/g, ' ');
}

/** Nearly every address has none of these, and is read as it was written. */
const ODD_IN_PATH = /[%\\;]|\/[/.]/;
const ODD_IN_QUERY = /[%+\s]|\/\*/;

/** From what was written to what it says, one step of reading after the other. */
function readPath(path: string): string[] {
  const read = fullyUnescaped(path);
  return [path, squeezed(withLetters(path)), unescaped(path), read, squeezed(read), resolved(read)];
}
function readQuery(query: string): string[] {
  const spaced = query.replaceAll('+', ' ');
  const read = fullyUnescaped(spaced);
  const plain = withPlainBlanks(read);
  // The last one is as the rules write it when they do not have the space itself.
  const respaced = plain.replaceAll(' ', '%20');
  return [query, withLetters(query), unescaped(spaced), read, plain, respaced];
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
  const asked = query === undefined ? '' : `?${fullyUnescaped(query.replaceAll('+', ' '))}`;
  const read = `${fullyUnescaped(path)}${asked}`;
  return read === written ? undefined : read;
}

const NOTHING: readonly string[] = [];
const different = (texts: readonly string[]): string[] => [...new Set(texts)];

export function addressOf(path: string, query: string | undefined): Address {
  const odd = ODD_IN_PATH.test(path);
  if (query === undefined) {
    const paths = odd ? different(readPath(path)) : [path];
    return { paths, queries: NOTHING, wholes: paths };
  }
  if (!odd && !ODD_IN_QUERY.test(query)) {
    return { paths: [path], queries: [query], wholes: [`${path}?${query}`] };
  }
  const [paths, queries] = [readPath(path), readQuery(query)];
  return {
    paths: different(paths),
    queries: different(queries),
    wholes: different(paths.map((read, step) => `${read}?${queries[step] ?? ''}`)),
  };
}
