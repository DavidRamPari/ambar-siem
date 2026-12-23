/**
 * Many literals looked for in one pass over a text: a trie, with the links of Aho and
 * Corasick for the literals that may be anywhere in it.
 *
 * It is kept in flat arrays. The nodes are numbered level by level, so the children of a node
 * follow one another, in the order of their characters, and only where they start has to be
 * written down. The hashes that rules look for make hundreds of thousands of nodes, and an
 * object for each took ten times the memory.
 */

export interface Literal {
  readonly text: string;
  readonly id: number;
}

/** The node where nothing has been read yet. No node leads to it, so it also says "none". */
const ROOT = 0;
const ASCII = 128;
/** Nodes, from the root on, whose next step is one lookup. Most of a text never leaves them. */
const TABLE_ROWS = 256;

const at = (list: Int32Array | Uint16Array, index: number): number => list[index] as number;

export class LiteralTrie {
  /** The character that leads to each node. */
  private readonly code: Uint16Array;
  /** The children of `node` go from `firstChild[node]` to just before `firstChild[node + 1]`. */
  private readonly firstChild: Int32Array;
  /** The id of the literal that ends at each node, or -1. */
  private readonly idAt: Int32Array;
  /** The node of the longest text that ends here too and starts later. */
  private readonly suffix: Int32Array;
  /** The nearest node where a literal ends: this one, or one of its suffixes. */
  private readonly ending: Int32Array;
  /** For the first nodes, where each ASCII character leads to. */
  private readonly table: Int32Array;
  private readonly rows: number;

  /** The literals are all different and none is empty. */
  constructor(literals: readonly Literal[]) {
    const sorted = [...literals].sort((a, b) => (a.text < b.text ? -1 : 1));
    const most = sorted.reduce((sum, { text }) => sum + text.length, 1);
    const code = new Uint16Array(most);
    const firstChild = new Int32Array(most + 1);
    const idAt = new Int32Array(most).fill(-1);
    const parent = new Int32Array(most);
    // The literals that go through a node follow one another in the sorted list.
    const from = new Int32Array(most);
    const to = new Int32Array(most);
    to[ROOT] = sorted.length;
    let count = 1;
    for (let node = ROOT, depth = 0, nextLevel = 1; node < count; node += 1) {
      if (node === nextLevel) {
        nextLevel = count;
        depth += 1;
      }
      firstChild[node] = count;
      let i = at(from, node);
      const end = at(to, node);
      const first = sorted[i];
      if (first?.text.length === depth && i < end) {
        idAt[node] = first.id;
        i += 1;
      }
      while (i < end) {
        const c = sorted[i]?.text.charCodeAt(depth) ?? 0;
        code[count] = c;
        parent[count] = node;
        from[count] = i;
        do i += 1;
        while (i < end && sorted[i]?.text.charCodeAt(depth) === c);
        to[count] = i;
        count += 1;
      }
    }
    firstChild[count] = count;
    this.code = code.slice(0, count);
    this.firstChild = firstChild.slice(0, count + 1);
    this.idAt = idAt.slice(0, count);
    this.suffix = new Int32Array(count);
    this.ending = new Int32Array(count);
    for (let node = 1; node < count; node += 1) {
      const above = at(parent, node);
      if (above !== ROOT) this.suffix[node] = this.next(at(this.suffix, above), at(code, node));
      this.ending[node] = at(idAt, node) >= 0 ? node : at(this.ending, at(this.suffix, node));
    }
    this.rows = Math.min(count, TABLE_ROWS);
    this.table = new Int32Array(this.rows * ASCII);
    for (let node = ROOT; node < this.rows; node += 1) {
      for (let c = 0; c < ASCII; c += 1) this.table[node * ASCII + c] = this.next(node, c);
    }
  }

  private child(node: number, c: number): number {
    const { code } = this;
    let low = at(this.firstChild, node);
    let high = at(this.firstChild, node + 1) - 1;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (at(code, middle) < c) low = middle + 1;
      else high = middle;
    }
    return low === high && at(code, low) === c ? low : ROOT;
  }

  /** Where a character leads to: a child of the node, or of the longest suffix that has it. */
  private next(node: number, c: number): number {
    let from = node;
    let child = this.child(from, c);
    while (child === ROOT && from !== ROOT) {
      from = at(this.suffix, from);
      child = this.child(from, c);
    }
    return child;
  }

  /** Adds the ids of the literals that are anywhere in the text. */
  addWithin(text: string, found: Set<number>): void {
    const { idAt, suffix, ending, table, rows } = this;
    let node = ROOT;
    for (let i = 0; i < text.length; i += 1) {
      const c = text.charCodeAt(i);
      if (c < ASCII) {
        let child = ROOT;
        while (node >= rows && (child = this.child(node, c)) === ROOT) node = at(suffix, node);
        node = child === ROOT ? at(table, node * ASCII + c) : child;
      } else {
        node = this.next(node, c);
      }
      for (let end = at(ending, node); end !== ROOT; end = at(ending, at(suffix, end))) {
        found.add(at(idAt, end));
      }
    }
  }

  /** Adds the ids of the literals that the text starts with. */
  addStarting(text: string, found: Set<number>): void {
    let node = ROOT;
    for (let i = 0; i < text.length; i += 1) {
      node = this.child(node, text.charCodeAt(i));
      if (node === ROOT) return;
      const id = at(this.idAt, node);
      if (id >= 0) found.add(id);
    }
  }

  /** The same for a trie of literals written backwards, with those that the text ends with. */
  addEnding(text: string, found: Set<number>): void {
    let node = ROOT;
    for (let i = text.length - 1; i >= 0; i -= 1) {
      node = this.child(node, text.charCodeAt(i));
      if (node === ROOT) return;
      const id = at(this.idAt, node);
      if (id >= 0) found.add(id);
    }
  }
}

/** A text with its UTF-16 units in the opposite order, for `addEnding`. */
export function backwards(text: string): string {
  let out = '';
  for (let i = text.length - 1; i >= 0; i -= 1) out += text.charAt(i);
  return out;
}
