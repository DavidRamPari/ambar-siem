/**
 * Whether a value may be in a list, without asking the database (S27, ARCHITECTURE §5.13). A
 * million indicators take 16 MB here: of each one there are 64 bits of a hash and no text. What
 * it answers yes to is looked for in the database, so a wrong yes costs a question and nothing
 * else, and there is no wrong no.
 */
import { randomInt } from 'node:crypto';
import type { IndicatorKind } from '@centinela/shared';
import ipaddr from 'ipaddr.js';
import type { IndicatorValue } from './read-value.js';

const KIND: Readonly<Record<IndicatorKind, number>> = { address: 1, domain: 2, file: 3 };

/**
 * Both halves of a hash, from the last character to the first. Every number here is a signed one
 * of 32 bits: V8 keeps those in place, and would make an object of each larger one.
 */
class Hash {
  #a = 0;
  #b = 0;
  a = 0;
  b = 0;

  constructor(
    private readonly seedA: number,
    private readonly seedB: number,
  ) {}

  begin(kind: number): void {
    this.#a = this.seedA ^ kind;
    this.#b = this.seedB ^ kind;
  }

  add(word: number): void {
    const a = Math.imul(this.#a ^ word, 0x5bd1e995);
    this.#a = a ^ (a >>> 15);
    const b = Math.imul(this.#b ^ word, 0x1b873593);
    this.#b = b ^ (b >>> 13);
  }

  /** Leaves the hash of what was added so far in `a` and `b`; more can be added after. */
  read(): void {
    this.a = mix(this.#a);
    // Two zeros are an empty place of the table.
    this.b = mix(this.#b) | 1;
  }
}

function mix(value: number): number {
  let h = value ^ (value >>> 16);
  h = Math.imul(h, 0x85ebca6b);
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35);
  return h ^ (h >>> 16);
}

/** The 32 or 128 bits of an address, as whole numbers of 32. */
export function wordsOf(address: string): number[] | undefined {
  const four = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(address);
  if (four !== null) {
    const [, a, b, c, d] = four;
    return [(Number(a) << 24) | (Number(b) << 16) | (Number(c) << 8) | Number(d)];
  }
  if (!ipaddr.IPv6.isValid(address)) return undefined;
  const { parts } = ipaddr.IPv6.parse(address);
  return [0, 2, 4, 6].map((i) => ((parts[i] ?? 0) << 16) | (parts[i + 1] ?? 0));
}

/**
 * Whether an address is of the inside of a network. No list has one (`read-value.ts`), and they
 * are most of what a network at home or at work says, so they are not looked for.
 */
function isInside([first = 0, ...others]: readonly number[]): boolean {
  if (others.length > 0) return first >>> 25 === 0x7e || first >>> 22 === 0x3fa;
  const byte = first >>> 24;
  return byte === 10 || byte === 127 || first >>> 20 === 0xac1 || first >>> 16 === 0xc0a8;
}

/** The bits of a word that belong to a network of so many bits, `at` of them before the word. */
const maskOf = (length: number, at: number): number => {
  const kept = Math.min(32, Math.max(0, length - at));
  return kept === 0 ? 0 : -1 << (32 - kept);
};

/** Slots of the table, for so many texts to fill half of it at most. */
const slotsFor = (size: number): number => 2 ** Math.ceil(Math.log2(Math.max(8, size * 2)));

export class IndicatorFilter {
  readonly #hash: Hash;
  /** Two numbers for each place. */
  #table: Int32Array;
  #mask: number;
  #size = 0;
  /** The lengths of the networks that there are, by how many words an address has. */
  readonly #lengths = new Map<number, number[]>([
    [1, []],
    [4, []],
  ]);

  /** `expected`: how many there will be; with more it makes itself larger. */
  constructor(expected = 0, seeds: readonly [number, number] = [randomSeed(), randomSeed()]) {
    this.#hash = new Hash(...seeds);
    const slots = slotsFor(expected);
    this.#table = new Int32Array(slots * 2);
    this.#mask = slots - 1;
  }

  get size(): number {
    return this.#size;
  }

  /** Memory of the table. */
  get bytes(): number {
    return this.#table.byteLength;
  }

  add({ kind, value }: IndicatorValue): void {
    if (kind === 'address') {
      const [address = '', length] = value.split('/');
      const words = wordsOf(address);
      if (words === undefined) return;
      const bits = length === undefined ? words.length * 32 : Number(length);
      const lengths = this.#lengths.get(words.length);
      if (lengths !== undefined && !lengths.includes(bits)) {
        lengths.push(bits);
        // The narrowest network says most of an address, so it comes first.
        lengths.sort((a, b) => b - a);
      }
      this.#hashNetwork(words, bits);
    } else {
      this.#hashText(kind, value);
    }
    this.#put(this.#hash.a, this.#hash.b);
    if (this.#size * 2 > this.#mask + 1) this.#grow();
  }

  /** Of the networks that an address is in, the lengths of those that may be in a list. */
  networksOf(address: string): number[] {
    const words = wordsOf(address);
    if (words === undefined || isInside(words)) return [];
    const found: number[] = [];
    for (const length of this.#lengths.get(words.length) ?? []) {
      this.#hashNetwork(words, length);
      if (this.#has(this.#hash.a, this.#hash.b)) found.push(length);
    }
    return found;
  }

  /** Of a name and those that it is under, the ones that may be in a list, the longest first. */
  domainsOf(name: string): string[] {
    if (this.#size === 0) return [];
    const found: string[] = [];
    this.#hash.begin(KIND.domain);
    for (let i = name.length - 1; i >= 0; i -= 1) {
      this.#hash.add(name.charCodeAt(i));
      if (i > 0 && name.charAt(i - 1) !== '.') continue;
      this.#hash.read();
      if (this.#has(this.#hash.a, this.#hash.b)) found.unshift(name.slice(i));
    }
    return found;
  }

  hasFile(hash: string): boolean {
    if (this.#size === 0) return false;
    this.#hashText('file', hash);
    return this.#has(this.#hash.a, this.#hash.b);
  }

  #hashText(kind: 'domain' | 'file', text: string): void {
    this.#hash.begin(KIND[kind]);
    for (let i = text.length - 1; i >= 0; i -= 1) this.#hash.add(text.charCodeAt(i));
    this.#hash.read();
  }

  #hashNetwork(words: readonly number[], length: number): void {
    this.#hash.begin(KIND.address);
    let at = 0;
    for (const word of words) {
      this.#hash.add(word & maskOf(length, at));
      at += 32;
    }
    this.#hash.add(words.length * 256 + length);
    this.#hash.read();
  }

  #placeOf(a: number, b: number): number {
    let slot = a & this.#mask;
    for (;;) {
      const at = slot * 2;
      const second = this.#table[at + 1];
      if (second === 0 || (second === b && this.#table[at] === a)) return at;
      slot = (slot + 1) & this.#mask;
    }
  }

  #has(a: number, b: number): boolean {
    return this.#table[this.#placeOf(a, b) + 1] !== 0;
  }

  #put(a: number, b: number): void {
    const at = this.#placeOf(a, b);
    if (this.#table[at + 1] !== 0) return;
    this.#table[at] = a;
    this.#table[at + 1] = b;
    this.#size += 1;
  }

  #grow(): void {
    const before = this.#table;
    this.#table = new Int32Array(before.length * 2);
    this.#mask = before.length - 1;
    this.#size = 0;
    for (let at = 0; at < before.length; at += 2) {
      const second = before[at + 1] ?? 0;
      if (second !== 0) this.#put(before[at] ?? 0, second);
    }
  }
}

/** Whoever writes the logs does not know it, so they cannot choose texts that look the same. */
const randomSeed = (): number => randomInt(2 ** 31);
