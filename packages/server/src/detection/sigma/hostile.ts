/**
 * Texts that make an expression work: as long as any that is looked at, where it starts to match
 * again and again. They tell what an expression can cost, whatever the logs bring.
 */
import { MAX_MATCH_LENGTH } from '../event-view.js';

const FILLING = 'xy 0a';
/** What most classes of characters take, alone and as it goes together in words and in numbers. */
const RUNS = ['a', '0', ' ', 'a ', 'a0', '0.'];
/** Of what an expression has to find as it is, how many to repeat. */
const REPEATED = 3;

/** What an expression has to find as it is, a piece at a time. */
const literalsOf = (pattern: string): string[] =>
  pattern
    .split(/[.*+?()[\]{}|^$]|\\[sSwWdDbB]/)
    .map((part) => part.replace(/\\(.)/g, '$1'))
    .filter((part) => part !== '');

/** Where it seems to match again and again. The same one for the same seed. */
export function hostileText(pattern: string, seed: number): string {
  let state = seed;
  const next = (below: number) => {
    state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff;
    return (state >> 8) % below;
  };
  const starts = literalsOf(pattern);
  let text = '';
  while (text.length < MAX_MATCH_LENGTH) {
    const start = next(3) === 0 ? starts[next(starts.length)] : undefined;
    text += start ?? FILLING.charAt(next(FILLING.length));
  }
  return text.slice(0, MAX_MATCH_LENGTH);
}

/**
 * Those and the ones that say the same without end. They are the worst for what is counted: with
 * `(ab){1,900}c`, a text of eight thousand characters takes ten seconds.
 */
export function hostileTexts(pattern: string): string[] {
  const repeated = [...new Set([...literalsOf(pattern).slice(0, REPEATED), ...RUNS])];
  return [
    ...[1, 2].map((seed) => hostileText(pattern, seed)),
    ...repeated.map((part) =>
      part.repeat(Math.ceil(MAX_MATCH_LENGTH / part.length)).slice(0, MAX_MATCH_LENGTH),
    ),
  ];
}
