/**
 * A line of a log that is a JSON object, and one of which only the beginning came (S68).
 *
 * Caddy and Traefik take a megabyte of headers with each request, and write what they are told to
 * of them. So whoever sends a request can make its line longer than what a shipper sends or a
 * parser reads. Cut anywhere, it is not JSON any more; rejected, that request was not there.
 */

/**
 * The longest one that is read. Fluent Bit is told to cut at a megabyte (`shippers/fluent-bit.ts`),
 * and one with that many bytes has at most as many characters.
 */
export const MAX_JSON_LINE_LENGTH = 1_048_576;

/** An escape that did not arrive whole: `\`, `\u`, `\u00`. */
function halfEscape(text: string, at: number): boolean {
  return at !== -1 && text.length - at < (text[at + 1] === 'u' ? 6 : 2);
}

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
  while (i < text.length) {
    const c = text[i];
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
    } else if (c === ':' || c === ' ' || c === '\t') {
      i += 1;
    } else {
      // A number, `true`, `false` or `null`.
      while (i < text.length && !/[,}\]\s]/.test(text[i] ?? '')) i += 1;
      if (i < text.length) whole = i;
    }
  }
  return closed(text.slice(0, whole));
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

/** What a line has; undefined when it does not even begin as an object. */
export function readJsonLine(raw: string): JsonLine | undefined {
  if (!raw.trimStart().startsWith('{')) return undefined;
  const long = raw.length > MAX_JSON_LINE_LENGTH;
  const text = long ? raw.slice(0, MAX_JSON_LINE_LENGTH) : raw;
  const value = long ? undefined : parsed(text);
  if (value !== undefined) return { value, cut: false };
  const closed = parsed(closeJson(text));
  return closed === undefined ? undefined : { value: closed, cut: true };
}
