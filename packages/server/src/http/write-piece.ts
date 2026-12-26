/** Answers that go out in pieces: the files of events (S20) and of evidence (S35). */
import { once } from 'node:events';
import type { Writable } from 'node:stream';

/**
 * Writes a piece, and waits until there is room for the next one or nobody to read it. A
 * stream that is already gone says neither of them, so nobody waits for it.
 */
export async function writePiece(out: Writable, piece: string): Promise<void> {
  if (out.write(piece) || out.destroyed) return;
  const waiting = new AbortController();
  const { signal } = waiting;
  try {
    await Promise.race([once(out, 'drain', { signal }), once(out, 'close', { signal })]);
  } finally {
    // The one that did not come is not listened to any more: a long file waits many times.
    waiting.abort();
  }
}
