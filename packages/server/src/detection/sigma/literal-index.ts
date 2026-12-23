/**
 * Multi-pattern matching for the literal patterns that make up most of SigmaHQ's rules:
 * `v` (equals), `v*` (prefix), `*v` (suffix) and `*v*` (substring), case-insensitive.
 *
 * Per field, every such literal of the rule set is indexed once: a map for equality, a
 * trie for prefixes, a trie of reversed literals for suffixes and an Aho–Corasick automaton
 * for substrings (`trie.ts`). For an event, each field value is scanned once (time linear in
 * the value plus the matches, whatever the number of rules), and every rule's check becomes a
 * set lookup. A Windows process-creation event otherwise costs thousands of `includes` calls.
 */
import { UnsupportedRuleError } from '../errors.js';
import { backwards, LiteralTrie, type Literal } from './trie.js';

export type LiteralShape = 'equals' | 'prefix' | 'suffix' | 'contains';

type TrieShape = Exclude<LiteralShape, 'equals'>;

class FieldLiterals {
  private readonly equals = new Map<string, number>();
  private readonly lists: Record<TrieShape, Literal[]> = { prefix: [], suffix: [], contains: [] };
  private tries: Record<TrieShape, LiteralTrie | null> | null = null;

  add(shape: LiteralShape, text: string, id: number): void {
    if (shape === 'equals') this.equals.set(text, id);
    else this.lists[shape].push({ text: shape === 'suffix' ? backwards(text) : text, id });
    this.tries = null;
  }

  match(value: string): Set<number> {
    const found = new Set<number>();
    const equal = this.equals.get(value);
    if (equal !== undefined) found.add(equal);
    // Built when the first value comes, when every rule has been read.
    this.tries ??= {
      prefix: trieOf(this.lists.prefix),
      suffix: trieOf(this.lists.suffix),
      contains: trieOf(this.lists.contains),
    };
    this.tries.prefix?.addStarting(value, found);
    this.tries.suffix?.addEnding(value, found);
    this.tries.contains?.addWithin(value, found);
    return found;
  }
}

const trieOf = (literals: readonly Literal[]) =>
  literals.length > 0 ? new LiteralTrie(literals) : null;

/** Literal patterns of one rule set, by field slot (`-1` is `message`). */
export interface LiteralField {
  slot: number;
  /** Field name; null for `message`. */
  field: string | null;
}

export class LiteralIndex {
  private readonly fields = new Map<number, FieldLiterals>();
  private readonly ids = new Map<string, number>();
  private readonly owners: LiteralField[] = [];
  private readonly lengths: number[] = [];

  /** Number of distinct literals registered. */
  get size(): number {
    return this.ids.size;
  }

  /**
   * Register a lower-cased, non-empty literal for a field; the same literal and shape on
   * the same field get the same id.
   */
  register(slot: number, field: string | null, shape: LiteralShape, literal: string): number {
    if (literal === '') throw new UnsupportedRuleError('detection:empty-literal');
    const key = `${slot}\u0000${shape}\u0000${literal}`;
    const existing = this.ids.get(key);
    if (existing !== undefined) return existing;
    const id = this.ids.size;
    this.ids.set(key, id);
    this.owners.push({ slot, field });
    this.lengths.push(literal.length);
    let literals = this.fields.get(slot);
    if (!literals) {
      literals = new FieldLiterals();
      this.fields.set(slot, literals);
    }
    literals.add(shape, literal, id);
    return id;
  }

  /** The field a literal id belongs to. */
  fieldOf(id: number): LiteralField | undefined {
    return this.owners[id];
  }

  /**
   * How likely it is, roughly, that a value has one of these literals: each character halves
   * it. Only good to compare: `get` is in more requests than `/cgi-bin/luci`.
   */
  likelihood(ids: ReadonlySet<number>): number {
    let sum = 0;
    for (const id of ids) sum += 2 ** -(this.lengths[id] ?? 0);
    return sum;
  }

  /** Ids of every literal of the field that the lower-cased value matches. */
  match(slot: number, value: string): ReadonlySet<number> {
    return this.fields.get(slot)?.match(value) ?? EMPTY;
  }
}

const EMPTY: ReadonlySet<number> = new Set();
