// @vitest-environment node
import { gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { firstLines, piecesOf, type Piece } from '../src/features/ingest/pieces';

const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes);

async function all(file: Blob, max?: number): Promise<Piece[]> {
  const pieces: Piece[] = [];
  for await (const piece of piecesOf(file, max)) pieces.push(piece);
  return pieces;
}

const LINES = Array.from({ length: 5_000 }, (_, index) => `line ${String(index)} of the log\n`);
const LOG = LINES.join('');

describe('a file in pieces', () => {
  it.each([
    ['as it is', new Blob([LOG])],
    ['compressed', new Blob([gzipSync(LOG)])],
    ['compressed, with a mark of UTF-8', new Blob([gzipSync(`\uFEFF${LOG}`)])],
    ['in UTF-16', new Blob([Buffer.from(`\uFEFF${LOG}`, 'utf16le')])],
    ['in the other UTF-16', new Blob([Buffer.from(`\uFEFF${LOG}`, 'utf16le').swap16()])],
  ])('is whole %s, and no line is cut', async (_, file) => {
    const pieces = await all(file, 10_000);
    expect(pieces.length).toBeGreaterThan(5);
    expect(pieces.map(({ bytes }) => text(bytes)).join('')).toBe(LOG);
    let lines = 0;
    for (const { bytes, linesBefore } of pieces) {
      expect(bytes.byteLength).toBeLessThanOrEqual(10_000);
      expect(text(bytes).endsWith('\n')).toBe(true);
      expect(linesBefore).toBe(lines);
      lines += text(bytes).split('\n').length - 1;
    }
    expect(lines).toBe(LINES.length);
    let given = 0;
    for (const { bytes, read } of pieces) {
      given += bytes.byteLength;
      expect(read).toBeCloseTo(given / LOG.length, 1);
    }
    expect(pieces.at(-1)?.read).toBe(1);
  });

  it('keeps what the end of the file says without a line break', async () => {
    const [only, ...others] = await all(new Blob(['one\ntwo']));
    expect(others).toEqual([]);
    expect(only).toMatchObject({ linesBefore: 0, read: 1 });
    expect(text(only?.bytes ?? new Uint8Array())).toBe('one\ntwo');
  });

  it('cuts a line that is longer than a piece, and goes on', async () => {
    const pieces = await all(new Blob([`${'x'.repeat(25)}\nshort\n`]), 10);
    expect(pieces.map(({ bytes }) => text(bytes))).toEqual([
      'x'.repeat(10),
      'x'.repeat(10),
      'xxxxx\n',
      'short\n',
    ]);
    expect(pieces.map(({ linesBefore }) => linesBefore)).toEqual([0, 0, 0, 1]);
  });

  it.each([
    ['', []],
    ['x', ['x']],
    ['ñ\n', ['ñ\n']],
    ['\n\n', ['\n\n']],
  ])('takes %j', async (content, expected) => {
    const pieces = await all(new Blob([content]));
    expect(pieces.map(({ bytes }) => text(bytes))).toEqual(expected);
  });

  it('fails on a compressed file that is broken', async () => {
    const broken = gzipSync(LOG).subarray(0, 200);
    await expect(all(new Blob([broken]))).rejects.toThrow();
  });

  it('reads no more than it needs for its first lines', async () => {
    let parts = 0;
    // Node gives a file in the parts that it was made of, and a browser in small ones.
    const file = new Blob(Array.from({ length: 200 }, () => LOG));
    const stream = file.stream.bind(file);
    Object.defineProperty(file, 'stream', {
      value: () =>
        stream().pipeThrough(
          new TransformStream<Uint8Array, Uint8Array>({
            transform(chunk, controller) {
              parts += chunk.byteLength;
              controller.enqueue(chunk);
            },
          }),
        ),
    });
    const first = await firstLines(file);
    expect(first.byteLength).toBeLessThanOrEqual(128 * 1024);
    expect(text(first)).toBe(LOG.repeat(2).slice(0, text(first).length));
    expect(text(first).endsWith('\n')).toBe(true);
    expect(parts).toBeLessThan(file.size / 4);
    expect(await firstLines(new Blob([]))).toHaveLength(0);
  });
});
