/**
 * The key that a map has had the longest, for the maps that let their oldest entry go when
 * they are full (S18-S31 review).
 *
 * A map keeps the place of every entry it lost until it is made again, and a new iterator
 * passes over all of them to get to its first entry. When the oldest leaves for each new one,
 * that is up to 160,000 places every time, and finding it was most of the work. One iterator
 * is kept for each map: it stays where it got to, so each place is passed once.
 */
const iterators = new WeakMap<Map<string, unknown>, MapIterator<string>>();

/**
 * The oldest key, or undefined for an empty map. Whoever asks takes it out of the map before
 * asking again, because the iterator is past it by then.
 */
export function oldestKey(map: Map<string, unknown>): string | undefined {
  // An iterator that got to the end stays there: the second one starts again.
  for (let tries = 0; tries < 2; tries += 1) {
    let keys = iterators.get(map);
    if (keys === undefined) {
      keys = map.keys();
      iterators.set(map, keys);
    }
    const next = keys.next();
    if (!next.done) return next.value;
    iterators.delete(map);
  }
  return undefined;
}
