import { describe, expect, it } from 'vitest';
import { backwards, LiteralTrie, type Literal } from '../../src/detection/sigma/trie.js';

function randomFrom(seed: number) {
  let state = seed;
  const next = (below: number) => {
    state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff;
    return (state >> 8) % below;
  };
  const text = (alphabet: string, longest: number) =>
    Array.from({ length: 1 + next(longest) }, () => alphabet.charAt(next(alphabet.length))).join(
      '',
    );
  return { next, text };
}

const listOf = (texts: Iterable<string>): Literal[] =>
  [...new Set(texts)].map((text, id) => ({ text, id }));

const idsOf = (literals: readonly Literal[], test: (text: string) => boolean) =>
  literals.filter(({ text }) => test(text)).map(({ id }) => id);

function within(trie: LiteralTrie, text: string): number[] {
  const found = new Set<number>();
  trie.addWithin(text, found);
  return [...found].sort((a, b) => a - b);
}

describe('LiteralTrie', () => {
  // The alphabets have letters beyond ASCII and halves of an emoji, which take another way.
  it.each([
    ['a few literals', 'ab', 5, 12],
    ['more nodes than the table has', 'abcd', 9, 3000],
    ['letters beyond ASCII', 'aé\u0080\u017f\ud83d\ude00', 7, 2000],
  ])('finds what includes() finds: %s', (_name, alphabet, longest, count) => {
    const { text } = randomFrom(count);
    const literals = listOf(Array.from({ length: count }, () => text(alphabet, longest)));
    const trie = new LiteralTrie(literals);
    for (let round = 0; round < 200; round += 1) {
      const value = text(`${alphabet}z`, 40);
      expect(within(trie, value), value).toEqual(idsOf(literals, (own) => value.includes(own)));
    }
  });

  it('finds what startsWith() and endsWith() find', () => {
    const { text } = randomFrom(7);
    const literals = listOf(Array.from({ length: 400 }, () => text('abc', 6)));
    const starting = new LiteralTrie(literals);
    const ending = new LiteralTrie(
      literals.map((literal) => ({ ...literal, text: backwards(literal.text) })),
    );
    for (let round = 0; round < 500; round += 1) {
      const value = text('abcz', 12);
      const starts = new Set<number>();
      starting.addStarting(value, starts);
      expect([...starts].sort((a, b) => a - b)).toEqual(
        idsOf(literals, (own) => value.startsWith(own)),
      );
      const ends = new Set<number>();
      ending.addEnding(value, ends);
      expect([...ends].sort((a, b) => a - b)).toEqual(
        idsOf(literals, (own) => value.endsWith(own)),
      );
    }
  });

  it('finds a literal inside another, and nothing in an empty text', () => {
    const literals = listOf(['she', 'he', 'hers', 'his', 's']);
    const trie = new LiteralTrie(literals);
    expect(within(trie, 'ushers')).toEqual(idsOf(literals, (own) => own !== 'his'));
    expect(within(trie, '')).toEqual([]);
  });
});
