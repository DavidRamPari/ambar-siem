/**
 * Texts that make an expression work: as long as any that is looked at, where it starts to match
 * again and again.
 */
import { MAX_MATCH_LENGTH } from '../../src/detection/event-view.js';

const FILLING = 'xy 0a漢é';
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
