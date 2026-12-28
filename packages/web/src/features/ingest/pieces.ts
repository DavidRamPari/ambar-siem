/**
 * A log file in pieces of whole lines, read as they are needed (S72). The server takes 5 MB in a
 * request, and the log of a month has more. What was rotated is compressed, and what PowerShell
 * writes is UTF-16: whoever has one of those should not have to convert it.
 */

/** Of UTF-8, which leaves room under the limit of the server. */
export const MAX_PIECE = 4 * 1024 * 1024;

export interface Piece {
  /** Whole lines, as UTF-8. */
  bytes: Uint8Array<ArrayBuffer>;
  /** How many lines of the file are before it. */
  linesBefore: number;
  /** How much of the file there is up to its end, from 0 to 1. */
  read: number;
}

const NEWLINE = 0x0a;
/** The longest of the marks that say how a text is written. */
const MARK_LENGTH = 3;

const startsWith = (bytes: Uint8Array, ...mark: number[]) =>
  mark.every((byte, index) => bytes[index] === byte);

function joined(parts: readonly Uint8Array[], size: number): Uint8Array<ArrayBuffer> {
  const all = new Uint8Array(size);
  let at = 0;
  for (const part of parts) {
    all.set(part, at);
    at += part.byteLength;
  }
  return all;
}

function countOf(wanted: number, bytes: Uint8Array): number {
  let found = 0;
  for (const byte of bytes) if (byte === wanted) found += 1;
  return found;
}

/** The file as it was before it was compressed, and how long it is then. */
async function contentOf(
  file: Blob,
): Promise<{ stream: ReadableStream<Uint8Array>; length: number }> {
  const head = new Uint8Array(await file.slice(0, 2).arrayBuffer());
  if (!startsWith(head, 0x1f, 0x8b)) return { stream: file.stream(), length: file.size };
  // Its last four bytes say how long it was.
  const end = new Uint8Array(await file.slice(-4).arrayBuffer());
  return {
    stream: file.stream().pipeThrough(new DecompressionStream('gzip')),
    length: end.byteLength < 4 ? 0 : new DataView(end.buffer).getUint32(0, true),
  };
}

interface Decoding {
  /** The bytes of the mark that the text begins with. */
  skip: number;
  /** Makes UTF-8 of each part, and gives what was left when there are no more. */
  toUtf8?: (part?: Uint8Array) => Uint8Array;
}

function decodingOf(head: Uint8Array): Decoding {
  if (startsWith(head, 0xef, 0xbb, 0xbf)) return { skip: 3 };
  const utf16 = startsWith(head, 0xff, 0xfe)
    ? 'utf-16le'
    : startsWith(head, 0xfe, 0xff)
      ? 'utf-16be'
      : undefined;
  if (utf16 === undefined) return { skip: 0 };
  const decoder = new TextDecoder(utf16);
  const encoder = new TextEncoder();
  return {
    skip: 2,
    toUtf8: (part) => encoder.encode(decoder.decode(part, { stream: part !== undefined })),
  };
}

export async function* piecesOf(file: Blob, max = MAX_PIECE): AsyncGenerator<Piece, void> {
  const { stream, length } = await contentOf(file);
  const reader = stream.getReader();
  let held: Uint8Array[] = [];
  let size = 0;
  let given = 0;
  let linesBefore = 0;
  let decoding: Decoding | undefined;
  const hold = (part: Uint8Array) => {
    held.push(part);
    size += part.byteLength;
  };
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (value !== undefined) hold(decoding?.toUtf8?.(value) ?? value);
      if (decoding === undefined) {
        if (size < MARK_LENGTH && !done) continue;
        const head = joined(held, size);
        decoding = decodingOf(head);
        const text = head.subarray(decoding.skip);
        held = [];
        size = 0;
        hold(decoding.toUtf8?.(text) ?? text);
      }
      if (done && decoding.toUtf8) hold(decoding.toUtf8());
      while (size > max || (done && size > 0)) {
        const all = joined(held, size);
        // Up to the last line that ended. One that is longer than a piece is cut.
        const end = size > max ? all.lastIndexOf(NEWLINE, max - 1) + 1 || max : size;
        const bytes = all.slice(0, end);
        held = [all.subarray(end)];
        size -= end;
        given += end;
        // UTF-16 has two bytes for almost everything that a log says.
        const share = given / Math.max(decoding.toUtf8 ? length / 2 : length, 1);
        yield { bytes, linesBefore, read: done && size === 0 ? 1 : Math.min(share, 0.99) };
        linesBefore += countOf(NEWLINE, bytes);
      }
      if (done) return;
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
}

/** Enough to say which log it is. */
const FIRST_LINES = 128 * 1024;

export async function firstLines(file: Blob): Promise<Uint8Array<ArrayBuffer>> {
  for await (const { bytes } of piecesOf(file, FIRST_LINES)) return bytes;
  return new Uint8Array();
}
