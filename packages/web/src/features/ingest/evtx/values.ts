/** The values that an event of Windows has, each one read as its type says (S73). */

export type Json = string | number | boolean | null | Json[] | { [key: string]: Json };

/** Where a value is in its chunk, and what it is. */
export interface Value {
  type: number;
  at: number;
  size: number;
}

export const TYPE_NULL = 0x00;
export const TYPE_STRING = 0x01;
/** Elements, as if they were written where the value goes. */
export const TYPE_XML = 0x21;
/** With this, several values of the type one after another. */
const LIST = 0x80;

const utf16 = new TextDecoder('utf-16le');
const ansi = new TextDecoder('windows-1252');

/** Like every method of a `DataView`, it fails past the end of the chunk. */
export function bytesAt(view: DataView, at: number, size: number): Uint8Array {
  if (at + size > view.byteLength) throw new RangeError('past the end');
  return new Uint8Array(view.buffer, view.byteOffset + at, size);
}

export const textAt = (view: DataView, at: number, size: number): string =>
  utf16.decode(bytesAt(view, at, size));

const hexOf = (bytes: Uint8Array): string =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();

/**
 * Without the zeros that end it. A loop and no expression: `/\0+$/` begins again at every zero
 * of a text that has thousands of them and then a letter, and one event took twenty seconds
 * (before-next review, R07).
 */
function withoutEnd(text: string): string {
  let end = text.length;
  while (end > 0 && text.charCodeAt(end - 1) === 0) end -= 1;
  return end === text.length ? text : text.slice(0, end);
}
const digits = (value: number, length = 2) => String(value).padStart(length, '0');

/** As it is, unless a JSON would change it. */
function whole(value: bigint): Json {
  const number = Number(value);
  return Number.isSafeInteger(number) ? number : String(value);
}

/** From the beginning of 1601 to that of 1970, in the steps of 100 ns in which Windows counts. */
const EPOCH = 116_444_736_000_000_000n;

function timeOf(steps: bigint): string {
  const date = new Date(Number((steps - EPOCH) / 10_000n));
  if (Number.isNaN(date.getTime())) return String(steps);
  return date.toISOString().replace(/\d{3}Z$/, `${digits(Number(steps % 10_000_000n), 7)}Z`);
}

/** The eight numbers of a `SYSTEMTIME`: the third is the day of the week. */
function calendarTime(view: DataView, at: number): string {
  const part = (n: number, length?: number) => digits(view.getUint16(at + 2 * n, true), length);
  return `${part(0, 4)}-${part(1)}-${part(3)}T${part(4)}:${part(5)}:${part(6)}.${part(7, 3)}Z`;
}

/** As Windows writes them, and the rules: `{0CCE9217-69AE-11D9-BED3-505054503030}`. */
function guid(view: DataView, at: number): string {
  const hex = (value: number, length: number) => value.toString(16).padStart(length, '0');
  const last = hexOf(bytesAt(view, at + 8, 8));
  const parts = [
    hex(view.getUint32(at, true), 8),
    hex(view.getUint16(at + 4, true), 4),
    hex(view.getUint16(at + 6, true), 4),
    last.slice(0, 4),
    last.slice(4),
  ];
  return `{${parts.join('-').toUpperCase()}}`;
}

/** Who somebody is for Windows: `S-1-5-18`. */
function sid(view: DataView, at: number): string {
  const authority = view.getUint16(at + 2) * 2 ** 32 + view.getUint32(at + 4);
  const parts = Array.from({ length: view.getUint8(at + 1) }, (_, n) =>
    view.getUint32(at + 8 + 4 * n, true),
  );
  return ['S', view.getUint8(at), authority, ...parts].join('-');
}

type Read = (view: DataView, at: number, size: number) => Json;

/** By the number of the type, with how long one is where there can be a list of them. */
const TYPES: Readonly<Record<number, { read: Read; size?: number }>> = {
  [TYPE_STRING]: { read: (view, at, size) => withoutEnd(textAt(view, at, size)) },
  0x02: { read: (view, at, size) => withoutEnd(ansi.decode(bytesAt(view, at, size))) },
  0x03: { size: 1, read: (view, at) => view.getInt8(at) },
  0x04: { size: 1, read: (view, at) => view.getUint8(at) },
  0x05: { size: 2, read: (view, at) => view.getInt16(at, true) },
  0x06: { size: 2, read: (view, at) => view.getUint16(at, true) },
  0x07: { size: 4, read: (view, at) => view.getInt32(at, true) },
  0x08: { size: 4, read: (view, at) => view.getUint32(at, true) },
  0x09: { size: 8, read: (view, at) => whole(view.getBigInt64(at, true)) },
  0x0a: { size: 8, read: (view, at) => whole(view.getBigUint64(at, true)) },
  0x0b: { size: 4, read: (view, at) => view.getFloat32(at, true) },
  0x0c: { size: 8, read: (view, at) => view.getFloat64(at, true) },
  // Windows writes them as words, and so do the rules.
  0x0d: { size: 4, read: (view, at) => String(view.getUint32(at, true) !== 0) },
  0x0f: { size: 16, read: guid },
  0x10: {
    read: (view, at, size) =>
      `0x${(size === 8 ? view.getBigUint64(at, true) : view.getUint32(at, true)).toString(16)}`,
  },
  0x11: { size: 8, read: (view, at) => timeOf(view.getBigUint64(at, true)) },
  0x12: { size: 16, read: calendarTime },
  0x13: { read: sid },
  0x14: { size: 4, read: (view, at) => `0x${view.getUint32(at, true).toString(16)}` },
  0x15: { size: 8, read: (view, at) => `0x${view.getBigUint64(at, true).toString(16)}` },
};

/** What is of no type that is known here is given byte by byte. */
export function readValue(view: DataView, { type, at, size }: Value): Json {
  const isList = (type & LIST) !== 0;
  const each = TYPES[type & ~LIST];
  if (each !== undefined && !isList) return each.read(view, at, size);
  if ((type & ~LIST) === TYPE_STRING) return withoutEnd(textAt(view, at, size)).split('\0');
  const step = each?.size;
  if (each === undefined || step === undefined) return hexOf(bytesAt(view, at, size));
  return Array.from({ length: Math.floor(size / step) }, (_, n) =>
    each.read(view, at + n * step, step),
  );
}
