/**
 * How much a YAML text says once each alias is what it refers to. An alias is a few characters
 * that stand for a whole list, and the limit of the parser only stops the aliases that are
 * inside other aliases: a list of 9,000 values that 99 fields refer to is 891,000 values in a
 * text of 46,000 characters, which took 10 s and 1.8 GB to check and could be kept (S25-S30
 * review).
 */
import { isAlias, isCollection, isPair, type Document } from 'yaml';

/** As many values as a text of 60,000 characters could write one by one. */
export const MAX_YAML_VALUES = 30_000;

/** The scalars of a document with its aliases read, counted up to a little more than `most`. */
export function valuesIn(document: Document, most = MAX_YAML_VALUES): number {
  const sizes = new Map<object, number>();
  const visiting = new Set<object>();
  const sizeOf = (node: unknown): number => {
    if (typeof node !== 'object' || node === null) return 1;
    if (isPair(node)) return sizeOf(node.key) + sizeOf(node.value);
    if (!isAlias(node) && !isCollection(node)) return 1;
    const known = sizes.get(node);
    if (known !== undefined) return known;
    // An alias of something that it is inside of has no end.
    if (visiting.has(node)) return Number.POSITIVE_INFINITY;
    visiting.add(node);
    let size = 0;
    if (isAlias(node)) {
      size = sizeOf(node.resolve(document));
    } else {
      for (const item of node.items) {
        size += sizeOf(item);
        if (size > most) break;
      }
    }
    visiting.delete(node);
    sizes.set(node, size);
    return size;
  };
  return sizeOf(document.contents);
}
