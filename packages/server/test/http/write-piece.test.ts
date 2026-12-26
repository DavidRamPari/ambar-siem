import { once } from 'node:events';
import { Writable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import { writePiece } from '../../src/http/write-piece.js';

/** Takes one piece at a time, each a moment after it was written. */
function slow(taken: string[]): Writable {
  return new Writable({
    highWaterMark: 1,
    write(chunk: Buffer, _encoding, done) {
      taken.push(chunk.toString());
      setImmediate(done);
    },
  });
}

describe('writePiece', () => {
  it('waits for room, and does not keep listening after each piece', async () => {
    const taken: string[] = [];
    const out = slow(taken);
    const listeners = () =>
      ['drain', 'close', 'error'].map((name) => out.listenerCount(name)).join(' ');
    const before = listeners();
    const pieces = Array.from({ length: 30 }, (_, n) => `piece ${n}`);
    for (const piece of pieces) {
      await writePiece(out, piece);
      expect(out.writableNeedDrain).toBe(false);
      expect(listeners()).toBe(before);
    }
    expect(taken).toEqual(pieces);
  });

  it('stops waiting when whoever reads leaves', async () => {
    const out = new Writable({ highWaterMark: 1, write: () => undefined });
    const writing = writePiece(out, 'a piece that nobody takes');
    out.destroy();
    await expect(writing).resolves.toBeUndefined();
  });

  it('does not wait for one who had left before', async () => {
    const out = slow([]);
    out.destroy();
    await once(out, 'close');
    await expect(writePiece(out, 'too late')).resolves.toBeUndefined();
  });
});
