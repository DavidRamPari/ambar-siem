/**
 * Stream lines out of a byte stream without ever holding more than one (capped) line in
 * memory. A line longer than `maxLength` keeps its first `maxLength` characters; the
 * rest, up to the next newline, is skipped. The parsers cut lines further anyway, so
 * a file with a gigabyte-long line cannot exhaust memory.
 *
 * A line ends at a line feed, with or without a carriage return before it.
 */
import { StringDecoder } from 'node:string_decoder';
import { MAX_LINE_LENGTH } from '../parsers/index.js';

/**
 * A line without the carriage return that Windows writes before the line feed. It is of the line
 * end and of no line: with it, the parsers of auth.log, nginx and Apache took none of a file
 * (unseen review, R11). One that is anywhere else stays.
 */
export const withoutCarriageReturn = (line: string): string =>
  line.endsWith('\r') ? line.slice(0, -1) : line;

export async function* readLines(
  chunks: AsyncIterable<Buffer | string>,
  maxLength: number = MAX_LINE_LENGTH,
): AsyncGenerator<string> {
  const decoder = new StringDecoder('utf8');
  let current = '';
  let truncated = false;

  const append = (text: string) => {
    if (truncated) return;
    const room = maxLength - current.length;
    if (text.length > room) {
      current += text.slice(0, room);
      truncated = true;
    } else {
      current += text;
    }
  };

  for await (const chunk of chunks) {
    const text = typeof chunk === 'string' ? chunk : decoder.write(chunk);
    let start = 0;
    for (;;) {
      const newline = text.indexOf('\n', start);
      if (newline === -1) break;
      append(text.slice(start, newline));
      // Not of a line that was cut: what is at its end then is not where it ended.
      yield truncated ? current : withoutCarriageReturn(current);
      current = '';
      truncated = false;
      start = newline + 1;
    }
    append(text.slice(start));
  }
  append(decoder.end());
  if (current !== '') yield truncated ? current : withoutCarriageReturn(current);
}
