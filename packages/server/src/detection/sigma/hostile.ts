/**
 * Texts that make an expression work: as long as any that is looked at, where it starts to match
 * again and again. They tell what an expression can cost, whatever the logs bring.
 */
import { MAX_MATCH_LENGTH } from '../event-view.js';

const FILLING = 'xy 0a';

/** The same one for the same seed. */
export function hostileText(pattern: string, seed: number): string {
  let state = seed;
  const next = (below: number) => {
    state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff;
    return (state >> 8) % below;
  };
  const starts = pattern
    .split(/[.*+?()[\]{}|^$]|\\[sSwWdDbB]/)
    .map((part) => part.replace(/\\(.)/g, '$1'))
    .filter((part) => part !== '');
  let text = '';
  while (text.length < MAX_MATCH_LENGTH) {
    const start = next(3) === 0 ? starts[next(starts.length)] : undefined;
    text += start ?? FILLING.charAt(next(FILLING.length));
  }
  return text.slice(0, MAX_MATCH_LENGTH);
}
