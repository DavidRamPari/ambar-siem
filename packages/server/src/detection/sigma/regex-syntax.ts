/**
 * Reads a regular expression as a tree: what comes after what, one of several, how many times. The
 * syntax is that of RE2, which has all that the rules of SigmaHQ use, and it means the same
 * (ARCHITECTURE §5.6): no lookaround and no references to what was matched before.
 */
import {
  allBut,
  anyOf,
  charactersCalled,
  inAnyCase,
  LAST_CODE,
  oneCharacter,
  type Characters,
} from './characters.js';
import type { RegexFlags } from './regex.js';

/** What has to be true between two characters, as bits that can go together. */
export const GAP = {
  textStart: 1,
  textEnd: 2,
  lineStart: 4,
  lineEnd: 8,
  wordEdge: 16,
  noWordEdge: 32,
} as const;

export type RegexNode =
  /** One character, of these. */
  | { readonly kind: 'character'; readonly of: Characters }
  /** No character, where all of these hold. */
  | { readonly kind: 'gap'; readonly holds: number }
  | { readonly kind: 'sequence'; readonly parts: readonly RegexNode[] }
  | { readonly kind: 'either'; readonly parts: readonly RegexNode[] }
  | {
      readonly kind: 'times';
      readonly part: RegexNode;
      readonly least: number;
      /** Infinity when it has no end. */
      readonly most: number;
    };

/** It is not right, or RE2 has no such thing. */
export class RegexSyntaxError extends Error {
  constructor(
    /** What it cannot be read from, as it is written. */
    readonly part: string,
  ) {
    super(`Not an expression of RE2: ${part}`);
    this.name = 'RegexSyntaxError';
  }
}

const NEW_LINE = 0x0a;
/** How many times a part can be asked for, with those of the parts that it is in. */
const MOST_TIMES = 1_000;
/** Groups inside groups. Nobody writes so many. */
const MOST_DEPTH = 100;
/** Of what is wrong, in characters. */
const MOST_SHOWN = 40;

const PLACES: Readonly<Record<string, number>> = {
  A: GAP.textStart,
  z: GAP.textEnd,
  b: GAP.wordEdge,
  B: GAP.noWordEdge,
};
const CONTROL: Readonly<Record<string, number>> = { a: 7, f: 12, n: 10, r: 13, t: 9, v: 11 };

/** A number that begins with a zero, or that is longer, makes a brace like any other character. */
const COUNT = '(0|[1-9]\\d{0,8})';
const REPEAT = new RegExp(`^(?:([*+?])|\\{${COUNT}(?:(,)${COUNT}?)?\\})\\??`);
/** `(`, `(?<name>`, `(?P<name>` and `(?i-s:` open a group; `(?i)` is for what comes after it. */
const GROUP = /^\((?:\?(?:P?<(\w+)>|([imsU]*)(?:-([imsU]+))?([:)])))?/;
const LITERAL = /^\\Q([^]*?)(?:\\E|$)/;
const PERL = /^\\([dswDSW])/;
const UNICODE = /^\\([pP])(?:\{(\^?)(\w{0,40})\}|([A-Z]))/;
const POSIX = /^\[:(\^?)([^\]]{0,40}?):\]/;
const HEX = /^\\(?:[xu]\{([0-9a-fA-F]+)\}|x([0-9a-fA-F]{2})|u([0-9a-fA-F]{1,4}))/;
/** `\1` to `\7` on their own ask for what a group matched. */
const OCTAL = /^\\(0[0-7]{0,2}|[1-7][0-7]{1,2})/;
const CONTROL_KEY = /^\\c([A-Z])/;
/** What is not a letter nor a digit of ASCII is itself. */
const ITSELF = /^\\([\0-/:-@[-`{-\x7f])/;

const codeOf = (text: string): number => text.codePointAt(0) ?? 0;

/** How many times over the counted repetitions of a part come to. */
function timesOf(node: RegexNode): number {
  switch (node.kind) {
    case 'sequence':
    case 'either':
      return node.parts.reduce((most, part) => Math.max(most, timesOf(part)), 1);
    case 'times':
      return timesOf(node.part) * Math.max(1, Number.isFinite(node.most) ? node.most : node.least);
    default:
      return 1;
  }
}

class Reader {
  private at = 0;
  private depth = 0;
  private readonly names = new Set<string>();

  constructor(private readonly source: string) {}

  read(flags: RegexFlags): RegexNode {
    const tree = this.alternatives({ ...flags });
    // Only a parenthesis that closes nothing stops it before the end.
    if (this.at < this.source.length) this.fail(')');
    return tree;
  }

  /** Of a long part, enough to know which one it is. */
  private fail(part: string): never {
    throw new RegexSyntaxError([...part.slice(0, 2 * MOST_SHOWN)].slice(0, MOST_SHOWN).join(''));
  }

  private failFrom(start: number): never {
    return this.fail(this.source.slice(start));
  }

  private take(pattern: RegExp): RegExpExecArray | null {
    const found = pattern.exec(this.source.slice(this.at));
    this.at += found?.[0].length ?? 0;
    return found;
  }

  private character(): number {
    const code = this.source.codePointAt(this.at) ?? 0;
    this.at += String.fromCodePoint(code).length;
    return code;
  }

  private alternatives(flags: RegexFlags): RegexNode {
    const parts = [this.sequence(flags)];
    while (this.source[this.at] === '|') {
      this.at += 1;
      parts.push(this.sequence(flags));
    }
    return parts.length === 1 && parts[0] ? parts[0] : { kind: 'either', parts };
  }

  /** `flags` is of the group: `(?i)` changes it from there to where the group ends. */
  private sequence(flags: RegexFlags): RegexNode {
    const parts: RegexNode[] = [];
    while (this.at < this.source.length && !/[|)]/.test(this.source[this.at] ?? '')) {
      parts.push(...this.atoms(flags));
      const repeat = this.take(REPEAT);
      if (!repeat) continue;
      // What it repeats is the last thing before it: with `a(?i)*` too.
      const part = parts.pop();
      if (!part) this.fail(repeat[0]);
      parts.push(this.repeated(part, repeat));
      const another = REPEAT.exec(this.source.slice(this.at));
      if (another) this.fail(repeat[0] + another[0]);
    }
    return parts.length === 1 && parts[0] ? parts[0] : { kind: 'sequence', parts };
  }

  private repeated(part: RegexNode, [text, sign, low, comma, high]: RegExpExecArray): RegexNode {
    if (sign !== undefined) {
      const most = sign === '?' ? 1 : Number.POSITIVE_INFINITY;
      return { kind: 'times', part, least: sign === '+' ? 1 : 0, most };
    }
    const least = Number(low);
    const top = high === undefined ? Number.POSITIVE_INFINITY : Number(high);
    const node: RegexNode = { kind: 'times', part, least, most: comma ? top : least };
    if (node.most < least || timesOf(node) > MOST_TIMES) this.fail(text);
    return node;
  }

  /** One, but for the flags on their own, which are none, and for `\Q...\E`. */
  private atoms(flags: RegexFlags): RegexNode[] {
    const start = this.at;
    const next = this.source[start];
    if (next === '(') return this.group(flags);
    if (next === '[') return [{ kind: 'character', of: this.charClass(flags) }];
    if (next === '\\') return this.escaped(flags);
    const repeat = this.take(REPEAT);
    if (repeat) this.fail(repeat[0]);
    const code = this.character();
    if (next === '^') return [gap(flags.multiline ? GAP.lineStart : GAP.textStart)];
    if (next === '$') return [gap(flags.multiline ? GAP.lineEnd : GAP.textEnd)];
    if (next !== '.') return [literal(code, flags)];
    return [{ kind: 'character', of: allBut(flags.dotAll ? [] : oneCharacter(NEW_LINE)) }];
  }

  private group(flags: RegexFlags): RegexNode[] {
    const start = this.at;
    const [opening, name, on = '', off = '', end] = this.take(GROUP) ?? this.failFrom(start);
    if (opening === '(' && this.source[this.at] === '?') this.failFrom(start);
    if (name !== undefined) {
      if (this.names.has(name)) this.fail(opening);
      this.names.add(name);
    }
    const own = end === ')' ? flags : { ...flags };
    // `U` changes which match is taken when there are several, and not whether there is one.
    for (const [letters, isOn] of [
      [on, true],
      [off, false],
    ] as const) {
      if (letters.includes('i')) own.ignoreCase = isOn;
      if (letters.includes('m')) own.multiline = isOn;
      if (letters.includes('s')) own.dotAll = isOn;
    }
    if (end === ')') return [];
    this.depth += 1;
    if (this.depth > MOST_DEPTH) this.failFrom(start);
    const tree = this.alternatives(own);
    this.depth -= 1;
    if (this.source[this.at] !== ')') this.failFrom(start);
    this.at += 1;
    return [tree];
  }

  private escaped(flags: RegexFlags): RegexNode[] {
    const holds = PLACES[this.source[this.at + 1] ?? ''];
    if (holds !== undefined) {
      this.at += 2;
      return [gap(holds)];
    }
    const quoted = this.take(LITERAL)?.[1];
    if (quoted !== undefined) return [...quoted].map((text) => literal(codeOf(text), flags));
    const of = this.namedClass(flags);
    return [of ? { kind: 'character', of } : literal(this.oneEscaped(), flags)];
  }

  /** `\d`, `\W`, `\pL`, `\P{Greek}`. */
  private namedClass({ ignoreCase }: RegexFlags): Characters | null {
    const perl = this.take(PERL)?.[1];
    if (perl !== undefined) {
      const name = perl.toLowerCase();
      return charactersCalled('perl', name, { isOut: perl !== name, ignoreCase });
    }
    const found = this.take(UNICODE);
    if (!found) return null;
    const [text, letter, no, name = '', short = name] = found;
    const isOut = (letter === 'P') !== (no === '^');
    return charactersCalled('unicode', short, { isOut, ignoreCase }) ?? this.fail(text);
  }

  /** The character that an escape stands for. */
  private oneEscaped(): number {
    const start = this.at;
    const hex = this.take(HEX);
    if (hex) {
      const code = Number.parseInt(hex[1] ?? hex[2] ?? hex[3] ?? '', 16);
      return code <= LAST_CODE ? code : this.fail(hex[0]);
    }
    const octal = this.take(OCTAL)?.[1];
    if (octal !== undefined) return Number.parseInt(octal, 8);
    const key = this.take(CONTROL_KEY)?.[1];
    if (key !== undefined) return codeOf(key) - 0x40;
    const itself = this.take(ITSELF)?.[1];
    if (itself !== undefined) return codeOf(itself);
    const letter = String.fromCodePoint(this.source.codePointAt(start + 1) ?? 0);
    const control = CONTROL[letter];
    if (control === undefined) this.fail(this.source.slice(start, start + 1 + letter.length));
    this.at += 2;
    return control;
  }

  private charClass(flags: RegexFlags): Characters {
    const start = this.at;
    this.at += 1;
    const isOut = this.source[this.at] === '^';
    if (isOut) this.at += 1;
    const named = new Set<Characters>();
    const written: Array<readonly [first: number, last: number]> = [];
    // A `]` that comes first is one more character.
    for (let isFirst = true; isFirst || this.source[this.at] !== ']'; isFirst = false) {
      if (this.at >= this.source.length) this.failFrom(start);
      const set = this.posixClass(flags) ?? this.namedClass(flags);
      if (set) named.add(set);
      else written.push(this.range());
    }
    this.at += 1;
    const ranges = anyOf(written);
    const all = anyOf(...named, flags.ignoreCase ? inAnyCase(ranges) : ranges);
    return isOut ? allBut(all) : all;
  }

  private posixClass({ ignoreCase }: RegexFlags): Characters | null {
    const found = this.take(POSIX);
    if (!found) return null;
    const [text, no, name = ''] = found;
    return charactersCalled('posix', name, { isOut: no === '^', ignoreCase }) ?? this.fail(text);
  }

  private range(): readonly [first: number, last: number] {
    const start = this.at;
    const first = this.oneInClass();
    // A dash that comes last is one more character.
    if (!/^-[^\]]/.test(this.source.slice(this.at, this.at + 2))) return [first, first];
    this.at += 1;
    const last = this.oneInClass();
    return first <= last ? [first, last] : this.fail(this.source.slice(start, this.at));
  }

  private oneInClass(): number {
    return this.source[this.at] === '\\' ? this.oneEscaped() : this.character();
  }
}

const gap = (holds: number): RegexNode => ({ kind: 'gap', holds });

function literal(code: number, { ignoreCase }: RegexFlags): RegexNode {
  const of = oneCharacter(code);
  return { kind: 'character', of: ignoreCase ? inAnyCase(of) : of };
}

/** The tree of an expression. Throws a `RegexSyntaxError` for what is not one of RE2. */
export function readRegex(pattern: string, flags: RegexFlags): RegexNode {
  return new Reader(pattern).read(flags);
}
