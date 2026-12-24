/**
 * What comes next, among many things that each have a time that changes. Most of the times it
 * is put off, with every match of a group: that costs nothing until its old time comes, when
 * it is put back where it belongs. Of two at the same time the first is the one whose name is
 * lower, so the order does not depend on how they got here.
 */
interface Note {
  at: number;
  name: string;
}

const before = (a: Note, b: Note): boolean => a.at < b.at || (a.at === b.at && a.name < b.name);

/** How many notes of the forgotten there can be, beyond as many as the others. */
const SPARE = 1024;

export class Agenda {
  /** A binary heap: each note is before the two at twice its place. */
  private readonly heap: Note[] = [];
  /** The time each one is noted at. It is never later than its own. */
  private readonly noted = new Map<string, number>();

  /** `timeOf` says when the one of that name is now; Infinity when it is not any more. */
  constructor(private readonly timeOf: (name: string) => number) {}

  /** Has to be told of each one that is new or can have moved. */
  note(name: string): void {
    const at = this.timeOf(name);
    if (at === Number.POSITIVE_INFINITY || (this.noted.get(name) ?? Infinity) <= at) return;
    this.noted.set(name, at);
    this.push({ at, name });
  }

  /** How many notes it keeps, the ones that are out of date too. */
  get size(): number {
    return this.heap.length;
  }

  /** When the first one is; Infinity without any. */
  get next(): number {
    for (;;) {
      const [first] = this.heap;
      if (first === undefined) return Number.POSITIVE_INFINITY;
      const { at, name } = first;
      const stale = this.noted.get(name) !== at;
      if (!stale && this.timeOf(name) === at) return at;
      this.pop();
      if (stale) continue;
      this.noted.delete(name);
      this.note(name);
    }
  }

  /**
   * One that is not any more, and that nobody will ask for at its time. Its note would stay
   * until then, which can be days away and behind others that do not move: the heap is made
   * again when most of its notes are of the forgotten.
   */
  forget(name: string): void {
    if (!this.noted.delete(name)) return;
    if (this.heap.length <= 2 * this.noted.size + SPARE) return;
    this.heap.length = 0;
    for (const [other, at] of this.noted) this.push({ at, name: other });
  }

  /** Take the first one out. */
  take(): string | undefined {
    if (this.next === Number.POSITIVE_INFINITY) return undefined;
    const name = this.pop()?.name;
    if (name !== undefined) this.noted.delete(name);
    return name;
  }

  clear(): void {
    this.heap.length = 0;
    this.noted.clear();
  }

  private push(note: Note): void {
    const { heap } = this;
    let at = heap.length;
    for (;;) {
      const up = (at - 1) >> 1;
      const parent = heap[up];
      if (at === 0 || parent === undefined || !before(note, parent)) break;
      heap[at] = parent;
      at = up;
    }
    heap[at] = note;
  }

  private pop(): Note | undefined {
    const { heap } = this;
    const [first] = heap;
    const last = heap.pop();
    if (last === undefined || heap.length === 0) return first;
    let at = 0;
    for (;;) {
      const left = 2 * at + 1;
      const [a, b] = [heap[left], heap[left + 1]];
      const smaller = a !== undefined && b !== undefined && before(b, a) ? left + 1 : left;
      const child = heap[smaller];
      if (child === undefined || !before(child, last)) break;
      heap[at] = child;
      at = smaller;
    }
    heap[at] = last;
    return first;
  }
}
