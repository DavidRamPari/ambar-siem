/**
 * The lines of a delivery (ARCHITECTURE §9). Plain text is one line per newline. NDJSON lines are
 * decoded by what the source's parser reads (`ParserInput`, S11):
 *
 * | JSON value | `line` source | `object` source |
 * | --- | --- | --- |
 * | a string | the string | the string |
 * | an object | its string `message`, else rejected | its own JSON text, `message` or not |
 * | anything else, or not JSON | rejected | rejected |
 *
 *   An event a shipper wraps with a `message` key (Winlogbeat does) therefore still
 *   reaches an object parser whole (this closes S5-09).
 *
 *   The object of a `line` source may also have `file`, the whole path of the log that the line
 *   comes from (S68): a web server with several sites has a log of each, and its lines do not say
 *   which.
 *
 * How long a delivery is, is not only up to who sends it (S69). Whoever visits a site writes a
 * part of its log, and any user of a machine writes what they want in its journal. A delivery
 * that was refused for being long took with it what everybody else did in that second, and
 * Fluent Bit does not send again what was refused. So none is: a line is read up to
 * `MAX_DELIVERY_LINE`, a delivery up to `MAX_DELIVERY`, and the lines that do not fit are told.
 */
import { closeJson } from '../parsers/json-line.js';
import type { ParserInput, IngestSummary } from '../pipeline/types.js';
import { withoutCarriageReturn } from './lines.js';

export type BodyFormat = 'text' | 'ndjson';

export const INVALID_NDJSON_REASON = 'invalid NDJSON line';
export const NO_MESSAGE_REASON = 'no message in object';
export const TOO_LONG_REASON = 'delivery too long';

const MB = 1024 * 1024;
/** The longest line that is read, in characters. A megabyte of Caddy takes three as JSON. */
export const MAX_DELIVERY_LINE = 4 * MB;
/**
 * The most that is taken of a delivery, in characters. Fluent Bit closes one after 2 MB and a
 * last piece of one, and as JSON a character that is not written takes six: 18 MB, and a line that
 * was cut.
 */
export const MAX_DELIVERY = 24 * MB;
/** What a line takes besides its characters, so that a million empty ones are not free. */
export const LINE_COST = 64;

/** The longest path that is one: `PATH_MAX` of Linux is 4,096, and nobody has a log there. */
const MAX_FILE_LENGTH = 1_024;

export interface Rejection {
  line: number;
  reason: string;
  text: string;
  /** How many lines it stands for, when they are more than one: this is the first of them. */
  lines?: number;
}

export interface DecodedBody {
  /** One entry per input line; rejected NDJSON lines are blank so line numbers stay put. */
  lines: string[];
  /** The file that each line comes from, in the same order; none when nobody said it. */
  files?: Array<string | undefined>;
  rejections: Rejection[];
}

type Decoded = { ok: true; text: string; file?: string } | { ok: false; reason: string };

/**
 * A text of NDJSON as one line. A line is always one physical line: newlines would shift line
 * numbers. The line breaks at its end are where it ends, as a shipper may send them, and the ones
 * inside it mean the same as a space. A loop for the end, and no regex: `[\r\n]+$` would scan
 * again a long run of them in the middle of a text at every start.
 */
function oneLine(text: string): string {
  let end = text.length;
  while (end > 0 && (text[end - 1] === '\n' || text[end - 1] === '\r')) end -= 1;
  return (end === text.length ? text : text.slice(0, end)).replace(/[\r\n]+/g, ' ');
}

function decodeNdjsonLine(text: string, input: ParserInput): Decoded {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { ok: false, reason: INVALID_NDJSON_REASON };
  }
  if (typeof value === 'string') {
    // Newlines between tokens of a JSON text mean the same as spaces, so an object survives too.
    const line = oneLine(value);
    return line.trim() === ''
      ? { ok: false, reason: INVALID_NDJSON_REASON }
      : { ok: true, text: line };
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return { ok: false, reason: INVALID_NDJSON_REASON };
  }
  // The object's own JSON text: NDJSON lines hold no raw newline, and the parser reads it.
  if (input === 'object') return { ok: true, text: text.trim() };
  const { message, file } = value as Record<string, unknown>;
  if (typeof message !== 'string' || message.trim() === '') {
    return { ok: false, reason: NO_MESSAGE_REASON };
  }
  return {
    ok: true,
    text: oneLine(message),
    ...(typeof file === 'string' && file !== '' && file.length <= MAX_FILE_LENGTH ? { file } : {}),
  };
}

/** Takes a delivery as it comes, in pieces of any length, without holding what is not read. */
export class DeliveryReader {
  readonly #lines: string[] = [];
  readonly #files: Array<string | undefined> = [];
  readonly #rejections: Rejection[] = [];
  /** The lines that did not fit: the first of them, and how many. */
  #over: Rejection & { lines: number } = { line: 0, reason: TOO_LONG_REASON, text: '', lines: 0 };
  #cost = 0;
  /** How many lines there were. */
  #count = 0;
  #line = '';
  #cut = false;

  constructor(
    private readonly format: BodyFormat,
    private readonly input: ParserInput,
    /** Told how much more is held with each line. It throws when there is no room for it. */
    private readonly hold: (cost: number) => void = () => undefined,
  ) {}

  push(text: string): void {
    let start = 0;
    for (let end = text.indexOf('\n'); end !== -1; end = text.indexOf('\n', start)) {
      this.#append(text, start, end);
      this.#take();
      start = end + 1;
    }
    this.#append(text, start, text.length);
  }

  /** `whole`: whether that was all of it, or there was more and nobody read it. */
  end(whole = true): DecodedBody {
    if (!whole) this.#cut = true;
    if (this.#line !== '') this.#take();
    if (!whole) {
      this.#count += 1;
      this.#leaveOut('');
    }
    const { lines } = this.#over;
    return {
      lines: this.#lines,
      ...(this.#files.length === 0 ? {} : { files: this.#files }),
      rejections: lines === 0 ? this.#rejections : [...this.#rejections, this.#over],
    };
  }

  #append(text: string, from: number, to: number): void {
    const room = MAX_DELIVERY_LINE - this.#line.length;
    if (to - from > room) this.#cut = true;
    this.#line += text.slice(from, Math.min(to, from + room));
  }

  #leaveOut(text: string): void {
    if (this.#over.lines === 0) this.#over = { ...this.#over, line: this.#count, text };
    this.#over.lines += 1;
  }

  /** The line that ended, or as much of it as is read. */
  #take(): void {
    const cut = this.#cut;
    // What is at the end of a line that was cut is not where it ended.
    const line = cut ? this.#line : withoutCarriageReturn(this.#line);
    this.#line = '';
    this.#cut = false;
    this.#count += 1;
    const blank = line.trim() === '';
    this.#cost += line.length + LINE_COST;
    if (this.#cost > MAX_DELIVERY) {
      if (!blank) this.#leaveOut(line);
      return;
    }
    this.hold(line.length + LINE_COST);
    if (this.format === 'text' || blank) {
      this.#lines.push(this.format === 'text' ? line : '');
      return;
    }
    const decoded = decodeNdjsonLine(cut ? closeJson(line) : line, this.input);
    if (!decoded.ok) {
      this.#rejections.push({ line: this.#count, reason: decoded.reason, text: line });
      this.#lines.push('');
      return;
    }
    if (decoded.file !== undefined) this.#files[this.#lines.length] = decoded.file;
    this.#lines.push(decoded.text);
  }
}

/** The same for a body that is here already, as the one of an upload. */
export function decodeBody(body: string, format: BodyFormat, input: ParserInput): DecodedBody {
  const reader = new DeliveryReader(format, input);
  reader.push(body);
  return reader.end();
}

/** How many lines there are in some rejections. */
export const linesOf = (rejections: ReadonlyArray<{ lines?: number | undefined }>): number =>
  rejections.reduce((sum, { lines = 1 }) => sum + lines, 0);

/** Add rejections found before the pipeline to its summary (samples stay in line order). */
export function mergeRejections(
  summary: IngestSummary,
  extra: ReadonlyArray<Omit<Rejection, 'text'>>,
  maxSamples: number,
): IngestSummary {
  if (extra.length === 0) return summary;
  // Whoever sent them has the lines, and is told which ones they are.
  const lost = extra.map(({ line, reason }) => ({ line, reason }));
  const rejections = [...summary.rejections, ...lost]
    .sort((a, b) => a.line - b.line)
    .slice(0, maxSamples);
  return { ...summary, rejected: summary.rejected + linesOf(extra), rejections };
}
