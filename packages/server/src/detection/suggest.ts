/** What somebody probably meant with a word that is none of those that there are (S30). */

/** How many letters have to be changed, added, removed or swapped to make one word of another. */
export function distance(a: string, b: string): number {
  let before: number[] = [];
  let row = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i += 1) {
    const next = [i];
    for (let j = 1; j <= b.length; j += 1) {
      const same = a[i - 1] === b[j - 1];
      let least = Math.min(
        (row[j] ?? 0) + 1,
        (next[j - 1] ?? 0) + 1,
        (row[j - 1] ?? 0) + (same ? 0 : 1),
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        least = Math.min(least, (before[j - 2] ?? 0) + 1);
      }
      next.push(least);
    }
    before = row;
    row = next;
  }
  return row[b.length] ?? 0;
}

/** Longer words than this are not names that somebody has misspelled. */
const MAX_LENGTH = 100;
/** `DestinationIp` is not a `DestinationPort` that somebody wrote wrong. */
const MAX_WRONG = 2;

/**
 * The word that is closest, without regard to upper and lower case; null when none is close: one
 * letter in three can be wrong, one at least and two at most. Of those that are as close, the
 * first.
 */
export function suggest(word: string, words: Iterable<string>): string | null {
  const wanted = word.toLowerCase();
  if (wanted === '' || wanted.length > MAX_LENGTH) return null;
  let best: string | null = null;
  let least = Math.max(1, Math.min(MAX_WRONG, Math.floor(wanted.length / 3))) + 1;
  for (const other of words) {
    // The difference of their lengths is the least that there can be between them.
    if (Math.abs(other.length - wanted.length) >= least) continue;
    const far = distance(wanted, other.toLowerCase());
    if (far < least) {
      least = far;
      best = other;
    }
  }
  return best;
}
