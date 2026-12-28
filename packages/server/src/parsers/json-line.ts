/**
 * A line of a log that is a JSON object, and one of which only the beginning came (S68, S69).
 *
 * What is in it is written by whoever sends a request or runs a command. Caddy and Traefik take a
 * megabyte of headers with each request, and Fluent Bit writes the text of a Windows event twice,
 * where a letter that is not of English takes six characters. So whoever is watched can make the
 * line longer than what a shipper sends or a parser reads. Cut anywhere it is not JSON any more;
 * rejected, that request or that command was not there.
 */

/**
 * The longest one that is read. Fluent Bit is told to cut a web log at a megabyte
 * (`shippers/fluent-bit.ts`), and one with that many bytes has at most as many characters. An
 * event of Windows holds 64 KB of text in UTF-16, which are 400,000 characters at the very most.
 */
export const MAX_JSON_LINE_LENGTH = 1_048_576;

/** An escape that did not arrive whole: `\`, `\u`, `\u00`. */
function halfEscape(text: string, at: number): boolean {
  return at !== -1 && text.length - at < (text[at + 1] === 'u' ? 6 : 2);
}

/** JSON has four of them. Whoever writes the line can put any other there. */
const BLANK = /\s/;
/** What a number or a word ends at. */
const ENDS_WORD = /[,}\]\s]/;

/**
 * The JSON of a text that was cut, closed where the cut fell: the values that came whole stay,
 * and of a text that it fell in, what came. A number, a name or a word that it fell in is left
 * out, because half of one is another one.
 */
export function closeJson(text: string): string {
  /** What closes each object and list that is open. */
  const open: string[] = [];
  const closed = (upTo: string) => upTo + open.toReversed().join('');
  /** Up to where the text can be closed as it is: whenever one opens or closes, that is there. */
  let whole = 0;
  /** Whether the next text is the name of something. */
  let naming = false;
  let i = 0;
  // Every way through this goes at least one character on.
  while (i < text.length) {
    const c = text[i] ?? '';
    if (c === '"') {
      let escape = -1;
      i += 1;
      while (i < text.length && text[i] !== '"') {
        if (text[i] === '\\') escape = i;
        i += text[i] === '\\' ? 2 : 1;
      }
      if (i >= text.length) {
        // The cut fell in this one.
        if (naming) break;
        return closed(`${halfEscape(text, escape) ? text.slice(0, escape) : text}"`);
      }
      i += 1;
      if (!naming) whole = i;
      naming = false;
    } else if (c === '{' || c === '[') {
      open.push(c === '{' ? '}' : ']');
      naming = c === '{';
      i += 1;
      whole = i;
    } else if (c === '}' || c === ']') {
      open.pop();
      naming = false;
      i += 1;
      whole = i;
    } else if (c === ',') {
      naming = open.at(-1) === '}';
      i += 1;
    } else if (c === ':' || BLANK.test(c)) {
      i += 1;
    } else {
      // A number, `true`, `false` or `null`.
      do i += 1;
      while (i < text.length && !ENDS_WORD.test(text[i] ?? ''));
      if (i < text.length) whole = i;
    }
  }
  return closed(text.slice(0, whole));
}

/** What is read of a line that is one object: all of it, or as much as there may be, closed. */
export function wholeJson(raw: string): { text: string; cut: boolean } {
  return raw.length > MAX_JSON_LINE_LENGTH
    ? { text: closeJson(raw.slice(0, MAX_JSON_LINE_LENGTH)), cut: true }
    : { text: raw, cut: false };
}

function parsed(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

export interface JsonLine {
  value: unknown;
  cut: boolean;
}

/**
 * What a line has, also when somebody cut it on its way; undefined when it does not even begin as
 * an object.
 */
export function readJsonLine(raw: string): JsonLine | undefined {
  if (!raw.trimStart().startsWith('{')) return undefined;
  const { text, cut } = wholeJson(raw);
  const value = parsed(text);
  if (value !== undefined) return { value, cut };
  const closed = cut ? undefined : parsed(closeJson(text));
  return closed === undefined ? undefined : { value: closed, cut: true };
}
