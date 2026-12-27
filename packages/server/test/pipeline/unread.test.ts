/** What is kept of the lines that nobody could read (S59, ARCHITECTURE §8.24). */
import { describe, expect, it, vi } from 'vitest';
import {
  createUnreadLines,
  MAX_SAMPLE_LENGTH,
  MAX_WAITING,
  UnreadOfCall,
  type UnreadNote,
} from '../../src/pipeline/unread.js';

const at = (seconds: number) => new Date(Date.UTC(2026, 11, 26, 12, 0, seconds));
const lost = (reason: string, ...texts: string[]): UnreadOfCall => {
  const call = new UnreadOfCall();
  for (const text of texts) call.add(reason, text);
  return call;
};
const log = { error: vi.fn(), info: vi.fn() };

/** What is written, and a database that can be away. */
function keeper() {
  const written: UnreadNote[][] = [];
  const tried: number[] = [];
  let away: Promise<void> | undefined;
  const unread = createUnreadLines({
    write: async (notes) => {
      tried.push(notes.length);
      await away;
      written.push([...notes]);
    },
    log,
  });
  return {
    unread,
    written,
    tried,
    goes: (until: Promise<void> | undefined) => {
      away = until;
    },
  };
}
const textsOf = (note: UnreadNote | undefined) => note?.samples.map(({ text }) => text);

describe('the lines of a call', () => {
  it('are counted by their reason, and the first ones and the last ones are kept', () => {
    const call = lost('odd', ...Array.from({ length: 1000 }, (_, i) => `line ${i}`));
    call.add('older than the server', 'x');
    expect([...call.reasons]).toEqual([
      [
        'odd',
        {
          lines: 1000,
          first: ['line 0', 'line 1', 'line 2'],
          last: ['line 997', 'line 998', 'line 999'],
        },
      ],
      ['older than the server', { lines: 1, first: ['x'], last: [] }],
    ]);
  });
});

describe('what is written down', () => {
  it('is one note for each reason of a stream, however many calls there were', async () => {
    const { unread, written } = keeper();
    unread.note('one', at(1), lost('odd', 'a', 'b'));
    unread.note('one', at(2), lost('odd', 'c', 'd', 'e', 'f', 'g'));
    unread.note('two', at(3), lost('odd', 'z'));
    unread.note('two', at(4), lost('odd'));
    await unread.flush();
    expect(written).toEqual([
      [
        {
          streamId: 'one',
          reason: 'odd',
          lines: 7,
          firstAt: at(1),
          lastAt: at(2),
          samples: ['a', 'b', 'c', 'e', 'f', 'g'].map((text, i) => ({
            at: at(i < 2 ? 1 : 2).toISOString(),
            text,
            cut: false,
          })),
        },
        expect.objectContaining({ streamId: 'two', lines: 1 }),
      ],
    ]);
    // Nothing is written when there is nothing new.
    await unread.flush();
    expect(written).toHaveLength(1);
  });

  it('is a line as it came, cut, and as the database can have it', async () => {
    const { unread, written } = keeper();
    const long = 'ñ'.repeat(MAX_SAMPLE_LENGTH + 1);
    unread.note('one', at(1), lost('odd', long, long.slice(1), 'a\0b \ud800 <b>'));
    await unread.flush();
    expect(written[0]?.[0]?.samples).toMatchObject([
      { text: long.slice(1), cut: true },
      { text: long.slice(1), cut: false },
      { text: 'a\u2400b \ufffd <b>', cut: false },
    ]);
  });

  it('waits when the database is away, and is of the next time with what came meanwhile', async () => {
    const { unread, written, tried, goes } = keeper();
    let fail: (err: Error) => void = () => undefined;
    goes(new Promise((_, reject) => (fail = reject)));
    unread.note('one', at(1), lost('odd', 'a', 'b', 'c'));
    const first = unread.flush();
    await vi.waitFor(() => expect(tried).toEqual([1]), 20_000);
    unread.note('one', at(2), lost('odd', 'd', 'e', 'f', 'g'));
    // Whoever asks meanwhile waits for the one before: two at once could change the order.
    const second = unread.flush();
    expect(tried).toEqual([1]);
    goes(undefined);
    fail(new Error('away'));
    await expect(first).rejects.toThrow('away');
    await second;
    expect(written).toHaveLength(1);
    expect(written[0]).toMatchObject([{ lines: 7, firstAt: at(1), lastAt: at(2) }]);
    expect(textsOf(written[0]?.[0])).toEqual(['a', 'b', 'c', 'e', 'f', 'g']);
  });

  it('does not grow with who sends', async () => {
    const { unread, written } = keeper();
    for (let i = 0; i < MAX_WAITING + 5; i += 1)
      unread.note(`stream ${i}`, at(1), lost('odd', 'x'));
    unread.note('stream 0', at(2), lost('odd', 'y'));
    await unread.flush();
    expect(written[0]).toHaveLength(MAX_WAITING);
    // One that was there goes on.
    expect(written[0]?.[0]).toMatchObject({ streamId: 'stream 0', lines: 2 });
  });

  it('is written each some seconds, and when the server stops', async () => {
    vi.useFakeTimers();
    try {
      const { unread, written } = keeper();
      unread.start();
      unread.note('one', at(1), lost('odd', 'a'));
      await vi.advanceTimersByTimeAsync(15_000);
      expect(written).toHaveLength(1);
      unread.note('one', at(2), lost('odd', 'b'));
      await unread.stop();
      expect(written).toHaveLength(2);
      await vi.advanceTimersByTimeAsync(60_000);
      expect(written).toHaveLength(2);
    } finally {
      vi.useRealTimers();
    }
  });
});
