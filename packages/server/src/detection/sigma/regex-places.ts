/**
 * Looks for a regular expression by following every place of it at once (ARCHITECTURE §5.6). An
 * expression with its counted repetitions written out has one place for each character that it
 * takes: `ab{2,3}` has four. What is known while a text is read is in which of them it can be, one
 * bit for each. With each character all of them go on to the next ones, and those that do not take
 * it are left out. So a text costs what its length says, whatever is written in it: nobody can
 * make a line that is slower than another one as long.
 *
 * In the books it is a Glushkov automaton, followed in the bits of a number as Shift-And does
 * (Navarro and Raffinot, *Flexible Pattern Matching in Strings*, Cambridge 2002, chapter 5).
 */
import { countUpTo, type Characters } from './characters.js';
import type { Span } from './pattern.js';
import { GAP, type RegexNode } from './regex-syntax.js';

/** The parts that an expression can come to with its repetitions written out. */
const MOST_PARTS = 10_000;
/** The numbers that each of the tables made from it can take. */
const MOST_NUMBERS = 50_000;

/** Nobody writes one like that, but to see what happens. */
export class RegexTooBigError extends Error {
  constructor() {
    super('The expression has too many places');
    this.name = 'RegexTooBigError';
  }
}

/** Places, by what has to hold in the gap that is next to them (`GAP`). */
type Places = Map<number, number[]>;

/** A part of an expression, as the parts around it see it. */
interface Fragment {
  /** What has to hold for it to match no character at all: none when it never does. */
  readonly empty: ReadonlySet<number>;
  /** The places where it can begin, and where it can end. */
  readonly first: Places;
  readonly last: Places;
}

/** A text goes from any of these places to any of those, when `holds` does between them. */
interface Link {
  readonly holds: number;
  readonly from: readonly number[];
  readonly to: readonly number[];
}

/** What holds everywhere. */
const ALWAYS = 0;

const fragment = (empty: Iterable<number>, places: readonly number[] = []): Fragment => {
  const one = (): Places => new Map(places.length > 0 ? [[ALWAYS, [...places]]] : []);
  return { empty: new Set(empty), first: one(), last: one() };
};

function add(places: Places, more: Places, holds: number): void {
  for (const [also, list] of more) {
    const known = places.get(also | holds);
    if (known === undefined) places.set(also | holds, [...list]);
    else for (const place of list) known.push(place);
  }
}

/** Gives each place its number, and says which ones come after which. */
class PlaceBuilder {
  /** What each place takes. */
  readonly takes: Characters[] = [];
  readonly links: Link[] = [];
  /** How many parts it has, with the repetitions written out. */
  parts = 0;
  private numbers = 0;

  build(node: RegexNode): Fragment {
    this.parts += 1;
    if (this.parts > MOST_PARTS) throw new RegexTooBigError();
    switch (node.kind) {
      case 'character':
        return fragment([], [this.takes.push(node.of) - 1]);
      case 'gap':
        return fragment([node.holds]);
      case 'sequence':
        return node.parts.reduce<Fragment>(
          (before, part) => this.inOrder(before, this.build(part)),
          fragment([ALWAYS]),
        );
      case 'either':
        return node.parts.reduce<Fragment>((others, part) => {
          const one = this.build(part);
          add(others.first, one.first, ALWAYS);
          add(others.last, one.last, ALWAYS);
          return { ...others, empty: new Set([...others.empty, ...one.empty]) };
        }, fragment([]));
      case 'times':
        return this.times(node.part, node.least, node.most);
    }
  }

  /** `x{2,4}` is `xx(x(x)?)?`, and `x{2,}` is `xx+`. */
  private times(part: RegexNode, least: number, most: number): Fragment {
    const isEndless = !Number.isFinite(most);
    const copies = Array.from({ length: isEndless ? Math.max(1, least) : most }, () =>
      this.build(part),
    );
    const last = copies.at(-1);
    if (isEndless && last) this.link(last.last, last.first);
    // `(a?){2,4}` is `a{0,4}`: with less to say, there is less to follow.
    const canBeEmpty = last?.empty.has(ALWAYS) === true;
    const asked = canBeEmpty ? 0 : least;
    return copies.reduceRight<Fragment>(
      (rest, copy, i) => {
        const whole = this.inOrder(canBeEmpty ? { ...copy, empty: new Set() } : copy, rest);
        return i < asked ? whole : { ...whole, empty: new Set([...whole.empty, ALWAYS]) };
      },
      fragment([ALWAYS]),
    );
  }

  /** One after the other. It takes the lists of both, for a fragment is used once. */
  private inOrder(a: Fragment, b: Fragment): Fragment {
    this.link(a.last, b.first);
    for (const holds of a.empty) add(a.first, b.first, holds);
    for (const holds of b.empty) add(b.last, a.last, holds);
    const empty = [...a.empty].flatMap((one) => [...b.empty].map((other) => one | other));
    return { empty: new Set(empty), first: a.first, last: b.last };
  }

  private link(last: Places, first: Places): void {
    for (const [after, from] of last) {
      for (const [before, to] of first) {
        this.numbers += from.length + to.length;
        if (this.numbers > MOST_NUMBERS) throw new RegexTooBigError();
        this.links.push({ holds: after | before, from: [...from], to: [...to] });
      }
    }
  }
}

/** The bits of a number. */
const WORD = 32;

/** Some places, as which word of the bits they are in and which bits of it, for each word. */
function bitsOf(places: readonly number[]): number[] {
  const words = new Map<number, number>();
  for (const place of places) {
    const word = Math.floor(place / WORD);
    words.set(word, (words.get(word) ?? 0) | (1 << (place % WORD)));
  }
  return [...words].flat();
}

/** `[holds, how many words, the words]`, for each thing that has to hold. */
const tableOf = (places: Places): Int32Array =>
  Int32Array.from(
    [...places].flatMap(([holds, list]) => {
      const bits = bitsOf(list);
      return [holds, bits.length / 2, ...bits];
    }),
  );

const NEW_LINE = 0x0a;
const ASCII = 128;
const isWord = Array.from({ length: ASCII }, (_, code) => /\w/.test(String.fromCharCode(code)));

/** What holds between two characters of a text, or at one of its ends. */
function gapAt(text: string, at: number): number {
  const before = at > 0 ? text.charCodeAt(at - 1) : -1;
  const after = at < text.length ? text.charCodeAt(at) : -1;
  const isEdge = (isWord[before] ?? false) !== (isWord[after] ?? false);
  let holds: number = isEdge ? GAP.wordEdge : GAP.noWordEdge;
  if (before === -1) holds |= GAP.textStart | GAP.lineStart;
  if (before === NEW_LINE) holds |= GAP.lineStart;
  if (after === -1) holds |= GAP.textEnd | GAP.lineEnd;
  if (after === NEW_LINE) holds |= GAP.lineEnd;
  return holds;
}

/** The whole character that ends at a place of a text, which can be two of JavaScript. */
function characterBefore(text: string, at: number): number {
  const whole = at > 1 ? (text.codePointAt(at - 2) ?? 0) : 0;
  return whole > 0xffff ? whole : text.charCodeAt(at - 1);
}

interface Walk {
  /** Where it begins to read. */
  readonly from: number;
  /** To the beginning of the text, and not to its end. */
  readonly isBackwards: boolean;
  /** Whether a match can begin anywhere, or only where the walk does. */
  readonly isAnywhere: boolean;
  /** Whether it is enough with the first place where a match ends, or it wants the last one. */
  readonly isFirst: boolean;
}

/** An expression, ready to be looked for. */
class PlaceTable {
  /** The operations that it takes for each character of a text, more or less. */
  readonly work: number;
  /** The numbers that it keeps: its tables, and the ranges of the classes of its places. */
  readonly size: number;
  /** How many numbers it takes to have a bit for each place. */
  private readonly words: number;
  /** Where the ranges of all the places begin and end: what is between two is the same to it. */
  private readonly cuts: Int32Array;
  /** The same for the characters of ASCII, which are almost all of them. */
  private readonly asciiRows: Int32Array;
  /** For the characters between two cuts, the places that take them. */
  private readonly rows: Int32Array;
  /** Which of the rows a match can begin with: 1 for those. */
  private readonly begins: Uint8Array;
  /** The places from which a text goes to the one after, and those where it can stay. */
  private readonly next: Int32Array;
  private readonly same: Int32Array;
  /** The other links: `[holds, how many words, the words, how many words, the words]`. */
  private readonly links: Int32Array;
  private readonly starts: Int32Array;
  private readonly ends: Int32Array;
  private readonly empty: readonly number[];
  /** Whether it asks for something that is not a character. */
  private readonly looksAround: boolean;
  private now: Int32Array;
  private after: Int32Array;

  constructor(tree: RegexNode) {
    const builder = new PlaceBuilder();
    const { empty, first, last } = builder.build(tree);
    const { takes, links } = builder;
    this.words = Math.max(1, Math.ceil(takes.length / WORD));
    this.next = new Int32Array(this.words);
    this.same = new Int32Array(this.words);
    this.now = new Int32Array(this.words);
    this.after = new Int32Array(this.words);
    this.links = Int32Array.from(
      links.flatMap((link) => {
        if (this.isShort(link)) return [];
        const [from, to] = [bitsOf(link.from), bitsOf(link.to)];
        return [link.holds, from.length / 2, ...from, to.length / 2, ...to];
      }),
    );
    this.starts = tableOf(first);
    this.ends = tableOf(last);
    this.empty = [...empty];
    const asked = [...empty, ...first.keys(), ...last.keys(), ...links.map(({ holds }) => holds)];
    this.looksAround = asked.some((holds) => holds !== ALWAYS);
    this.work =
      Math.ceil(builder.parts / 8) + this.links.length + this.starts.length + this.ends.length;

    // A class that many places have is one list of ranges, and it is counted once.
    const classes = [...new Set(takes)];
    const cuts = new Set(classes.flat().flatMap(([from, to]) => [from, to + 1]));
    this.cuts = Int32Array.from(cuts).sort();
    this.asciiRows = Int32Array.from({ length: ASCII }, (_, code) => countUpTo(this.cuts, code));
    this.rows = this.readRows(takes);
    const firsts = [...new Set([...first.values()].flat())];
    this.begins = Uint8Array.from({ length: this.cuts.length + 1 }, (_, row) =>
      firsts.some((place) => this.isIn(row, place)) ? 1 : 0,
    );
    const ranges = classes.reduce((sum, set) => sum + set.length, 0);
    this.size =
      2 * ranges +
      this.cuts.length +
      this.rows.length +
      this.begins.length +
      this.links.length +
      this.starts.length +
      this.ends.length;
  }

  /** Notes a link that only goes to the next place, or stays in the same one. */
  private isShort({ holds, from, to }: Link): boolean {
    if (holds !== ALWAYS || from.length * to.length > 4) return false;
    const pairs = from.flatMap((a) => to.map((b) => [a, b] as const));
    if (pairs.some(([a, b]) => b !== a && b !== a + 1)) return false;
    for (const [a, b] of pairs) {
      const bits = a === b ? this.same : this.next;
      const word = Math.floor(a / WORD);
      bits[word] = (bits[word] ?? 0) | (1 << (a % WORD));
    }
    return true;
  }

  private readRows(takes: readonly Characters[]): Int32Array {
    const size = (this.cuts.length + 1) * this.words;
    if (size > MOST_NUMBERS) throw new RegexTooBigError();
    const rows = new Int32Array(size);
    for (const [place, ranges] of takes.entries()) {
      for (const [from, to] of ranges) {
        const last = countUpTo(this.cuts, to);
        for (let row = countUpTo(this.cuts, from); row <= last; row += 1) {
          const at = row * this.words + Math.floor(place / WORD);
          rows[at] = (rows[at] ?? 0) | (1 << (place % WORD));
        }
      }
    }
    return rows;
  }

  private isIn(row: number, place: number): boolean {
    const bits = this.rows[row * this.words + Math.floor(place / WORD)] ?? 0;
    return (bits & (1 << (place % WORD))) !== 0;
  }

  /** Where a match ends, or -1. */
  walk(text: string, { from, isBackwards, isAnywhere, isFirst }: Walk): number {
    const { words, cuts, asciiRows, rows, next, same, begins, empty } = this;
    const stop = isBackwards ? 0 : text.length;
    this.now.fill(0);
    let isSomewhere = false;
    let found = -1;
    for (let at = from; ;) {
      const gap = this.looksAround ? gapAt(text, at) : ALWAYS;
      const canBegin = isAnywhere || at === from;
      if (
        (isSomewhere && this.canEnd(gap)) ||
        (canBegin && empty.length > 0 && this.isNothing(gap))
      ) {
        if (isFirst) return at;
        found = at;
      }
      if (at === stop || (!isSomewhere && !canBegin)) return found;

      const code = isBackwards ? characterBefore(text, at) : (text.codePointAt(at) ?? 0);
      const length = code > 0xffff ? 2 : 1;
      at += isBackwards ? -length : length;
      const row = asciiRows[code] ?? countUpTo(cuts, code);
      // Most of the time it is nowhere, and stays so.
      if (!isSomewhere && !begins[row]) continue;

      const { now, after } = this;
      let carried = 0;
      for (let w = 0; w < words; w += 1) {
        const bits = now[w] ?? 0;
        const moved = bits & (next[w] ?? 0);
        after[w] = (bits & (same[w] ?? 0)) | (moved << 1) | carried;
        carried = moved >>> 31;
      }
      if (isSomewhere) this.follow(gap);
      if (canBegin) this.begin(gap);
      let any = 0;
      for (let w = 0; w < words; w += 1) {
        const bits = (after[w] ?? 0) & (rows[row * words + w] ?? 0);
        after[w] = bits;
        any |= bits;
      }
      isSomewhere = any !== 0;
      this.now = after;
      this.after = now;
    }
  }

  private isNothing(gap: number): boolean {
    return this.empty.some((holds) => (holds & ~gap) === 0);
  }

  private canEnd(gap: number): boolean {
    const { ends, now } = this;
    for (let i = 0; i < ends.length;) {
      const isHere = ((ends[i] ?? 0) & ~gap) === 0;
      const stop = i + 2 + (ends[i + 1] ?? 0) * 2;
      for (i += 2; i < stop; i += 2) {
        if (isHere && ((now[ends[i] ?? 0] ?? 0) & (ends[i + 1] ?? 0)) !== 0) return true;
      }
    }
    return false;
  }

  private begin(gap: number): void {
    const { starts, after } = this;
    for (let i = 0; i < starts.length;) {
      const isHere = ((starts[i] ?? 0) & ~gap) === 0;
      const stop = i + 2 + (starts[i + 1] ?? 0) * 2;
      for (i += 2; i < stop; i += 2) {
        const word = starts[i] ?? 0;
        if (isHere) after[word] = (after[word] ?? 0) | (starts[i + 1] ?? 0);
      }
    }
  }

  private follow(gap: number): void {
    const { links, now, after } = this;
    for (let i = 0; i < links.length;) {
      const isHere = ((links[i] ?? 0) & ~gap) === 0;
      let isFrom = false;
      const middle = i + 2 + (links[i + 1] ?? 0) * 2;
      for (i += 2; i < middle; i += 2) {
        if (((now[links[i] ?? 0] ?? 0) & (links[i + 1] ?? 0)) !== 0) isFrom = isHere;
      }
      const stop = i + 1 + (links[i] ?? 0) * 2;
      for (i += 1; i < stop; i += 2) {
        const word = links[i] ?? 0;
        if (isFrom) after[word] = (after[word] ?? 0) | (links[i + 1] ?? 0);
      }
    }
  }
}

/** The same expression, for a text that is read from its end. */
function reversed(node: RegexNode): RegexNode {
  switch (node.kind) {
    case 'sequence':
      return { kind: 'sequence', parts: node.parts.map(reversed).reverse() };
    case 'either':
      return { kind: 'either', parts: node.parts.map(reversed) };
    case 'times':
      return { ...node, part: reversed(node.part) };
    default:
      return node;
  }
}

export interface PlaceMatcher {
  /** The operations that it takes for each character of a text, more or less. */
  readonly work: number;
  /** The numbers that it keeps in memory, more or less. */
  readonly size: number;
  test(text: string): boolean;
  /** Of the matches that begin first, the longest one. */
  find(text: string): Span | null;
}

/** Throws a `RegexTooBigError` when there is too much to follow. */
export function matcherOf(tree: RegexNode): PlaceMatcher {
  const table = new PlaceTable(tree);
  let backwards: PlaceTable | undefined;
  return {
    work: table.work,
    size: table.size,
    test(text) {
      const any = { from: 0, isBackwards: false, isAnywhere: true, isFirst: true };
      return table.walk(text, any) !== -1;
    },
    find(text) {
      // Read from its end, the last place where a match ends is where the first one begins.
      backwards ??= new PlaceTable(reversed(tree));
      const all = { from: text.length, isBackwards: true, isAnywhere: true, isFirst: false };
      const start = backwards.walk(text, all);
      if (start === -1) return null;
      const rest = { from: start, isBackwards: false, isAnywhere: false, isFirst: false };
      return [start, table.walk(text, rest)];
    },
  };
}
