/**
 * A log file in pieces of whole lines, read as they are needed (S72). The server takes 5 MB in a
 * request, and the log of a month has more. What was rotated is compressed, what PowerShell
 * writes is UTF-16, the event log of Windows is not text at all, and Microsoft 365 gives a table:
 * whoever has one of those should not have to convert it (S73).
 */
import { eventsOf, isEvtx } from './evtx/events';
import { recordsOf, tableOf } from './table';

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

/** Some of the text of a file, and how much of the file there is up to its end. */
interface Part {
  bytes: Uint8Array;
  read: number;
}

const NEWLINE = 0x0a;
/** The mark of UTF-16 and the names of the columns of a table are in less. */
const BEGINNING = 64 * 1024;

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

/** The file as it was before it was compressed. Its first part has the beginning of it whole. */
async function* contentOf(file: Blob): AsyncGenerator<Part> {
  const head = new Uint8Array(await file.slice(0, 2).arrayBuffer());
  const compressed = startsWith(head, 0x1f, 0x8b);
  // The last four bytes of a compressed one say how long it was.
  const end = compressed ? new Uint8Array(await file.slice(-4).arrayBuffer()) : undefined;
  const length = end?.byteLength === 4 ? new DataView(end.buffer).getUint32(0, true) : file.size;
  const stream = compressed
    ? file.stream().pipeThrough(new DecompressionStream('gzip'))
    : file.stream();
  const reader = stream.getReader();
  let held: Uint8Array[] = [];
  let size = 0;
  let given = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (value !== undefined) {
        held.push(value);
        size += value.byteLength;
      }
      if (size > 0 && (done || given > 0 || size >= BEGINNING)) {
        given += size;
        yield { bytes: joined(held, size), read: Math.min(given / Math.max(length, 1), 1) };
        held = [];
        size = 0;
      }
      if (done) return;
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
}

/** The text of a file as UTF-8, without the mark that says how it was written. */
async function* textOf(file: Blob): AsyncGenerator<Part> {
  const encoder = new TextEncoder();
  let utf16: TextDecoder | undefined;
  let begun = false;
  for await (const { bytes, read } of contentOf(file)) {
    let skip = 0;
    if (!begun) {
      begun = true;
      if (startsWith(bytes, 0xef, 0xbb, 0xbf)) skip = 3;
      else if (startsWith(bytes, 0xff, 0xfe)) utf16 = new TextDecoder('utf-16le');
      else if (startsWith(bytes, 0xfe, 0xff)) utf16 = new TextDecoder('utf-16be');
    }
    // The decoder takes the mark of UTF-16 out by itself.
    yield {
      bytes: utf16 ? encoder.encode(utf16.decode(bytes, { stream: true })) : bytes.subarray(skip),
      read,
    };
  }
  if (utf16) yield { bytes: encoder.encode(utf16.decode()), read: 1 };
}

/** What the server reads: each event in a line. */
async function* linesOf(file: Blob): AsyncGenerator<Part> {
  const encoder = new TextEncoder();
  if (await isEvtx(file)) {
    for await (const { lines, read } of eventsOf(file))
      yield { bytes: encoder.encode(lines), read };
    return;
  }
  const decoder = new TextDecoder();
  let records: ((text: string) => string) | undefined;
  let begun = false;
  for await (const part of textOf(file)) {
    if (!begun) {
      begun = true;
      const table = tableOf(new TextDecoder().decode(part.bytes));
      if (table) records = recordsOf(table);
    }
    const lines = records?.(decoder.decode(part.bytes, { stream: true }));
    yield lines === undefined ? part : { bytes: encoder.encode(lines), read: part.read };
  }
  // The last row may have no end.
  if (records) yield { bytes: encoder.encode(records('\n')), read: 1 };
}

export async function* piecesOf(file: Blob, max = MAX_PIECE): AsyncGenerator<Piece, void> {
  let held: Uint8Array[] = [];
  let size = 0;
  let given = 0;
  let linesBefore = 0;
  const cut = (end: number, read: number): Piece => {
    const all = joined(held, size);
    const piece = { bytes: all.slice(0, end), linesBefore, read };
    held = [all.subarray(end)];
    size -= end;
    given += end;
    linesBefore += countOf(NEWLINE, piece.bytes);
    return piece;
  };
  for await (const { bytes, read } of linesOf(file)) {
    held.push(bytes);
    size += bytes.byteLength;
    while (size > max) {
      // Up to the last line that ended. One that is longer than a piece is cut.
      const end = joined(held, size).lastIndexOf(NEWLINE, max - 1) + 1 || max;
      yield cut(end, Math.min((read * (given + end)) / (given + size), 0.99));
    }
  }
  if (size > 0) yield cut(size, 1);
}

/** Enough to say which log it is. */
const FIRST_LINES = 128 * 1024;

export async function firstLines(file: Blob): Promise<Uint8Array<ArrayBuffer>> {
  for await (const { bytes } of piecesOf(file, FIRST_LINES)) return bytes;
  return new Uint8Array();
}
