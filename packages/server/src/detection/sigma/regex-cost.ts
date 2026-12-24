/**
 * How much an expression can make RE2 work, told from how it is written (ARCHITECTURE §5.12).
 * RE2 takes a time in proportion to the text, and to how many places of the expression it has to
 * follow at once. They are few without counted repetitions: `a.{1,200}b` has one for each `a` of
 * the last two hundred characters. It is counted and not timed, so what one server takes any other
 * takes too, however slow it is or busy.
 */
import type { RegexFlags } from './regex.js';

/** What a class of Unicode takes to compile next to one character: `\pL` is hundreds of ranges. */
const UNICODE_SIZE = 200;
/** What a place costs that can be followed with any others, next to one that is only written. */
const FOLLOWED = 40;
/** The same when they are always the first ones: how many they are is all there is to know. */
const COUNTED = 6;

/**
 * What all the expressions of a rule can come to: a hundred characters or so that can be any,
 * after something. RE2 takes seconds with the worst text for that, and nothing can stop it.
 */
export const MAX_REGEX_COST = 4_000;

/** RE2 takes no more than a thousand times, so more are as good as these. */
const MAX_TIMES = 1_000_000;
/** Groups inside groups. Nobody writes so many, and RE2 takes a thousand. */
const MAX_DEPTH = 100;

/** What a part of an expression comes to, with its counted repetitions written out. */
interface Part {
  /** What it takes to compile. */
  readonly size: number;
  /** The places where a text can be in it. */
  readonly places: number;
  /** What it costs to follow it when it begins the expression. */
  readonly first: number;
  /** The same when it comes after something, which can be in many places of the text. */
  readonly later: number;
  /** The most characters that it can match; without end with a `*` or a `+`. */
  readonly length: number;
}

const NOTHING: Part = { size: 0, places: 0, first: 0, later: 0, length: 0 };
const character = (size = 1): Part => ({ ...NOTHING, size, places: 1, length: 1 });

const REPEAT = /^(?:[*+?]|\{(\d+)(?:,(\d*))?\})/;
/** `(?:`, `(?i:`, `(?<name>` and `(?P<name>` open a group. */
const GROUP = /^\((?:\?(?:P?<\w+>|[a-zA-Z-]*:))?/;
/** `(?i)` only sets flags. */
const FLAGS = /^\(\?[a-zA-Z-]*\)/;
const UNICODE = /^\\[pP](?:\{[^}]{0,40}\}|.)/;
/** `\x{10FFFF}`, `\u0041`, `\012`, or one character after the backslash. */
const ESCAPE = /^\\(?:[xu]\{[^}]{0,40}\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[0-7]{1,3}|[^])/;
/** A `]` that comes first is one more character of the class. */
const CLASS = /^\[\^?\]?(?:\\[^]|\[:\^?\w+:\]|[^\]\\])*\]?/;
/** Places of the text that are not characters. */
const PLACE = /^(?:[$^]|\\[bB])/;

/** Reads as much of RE2's syntax as it takes; what is not right in it RE2 says better. */
class CostReader {
  private at = 0;
  private depth = 0;

  constructor(
    private readonly source: string,
    /** `^` is where each line begins, and not only where the text does. */
    private readonly lines: boolean,
  ) {}

  read(): Part {
    let whole = this.alternatives();
    while (this.at < this.source.length) {
      this.at += 1;
      whole = inOrder(whole, this.alternatives());
    }
    return whole;
  }

  private take(pattern: RegExp): RegExpExecArray | null {
    const found = pattern.exec(this.source.slice(this.at));
    this.at += found?.[0].length ?? 0;
    return found;
  }

  private alternatives(): Part {
    let all = this.sequence();
    while (this.source[this.at] === '|') {
      this.at += 1;
      const other = this.sequence();
      all = {
        size: all.size + other.size,
        places: all.places + other.places,
        first: all.first + other.first,
        later: all.later + other.later,
        length: Math.max(all.length, other.length),
      };
    }
    return all;
  }

  private sequence(): Part {
    let whole = NOTHING;
    while (this.at < this.source.length && !/[|)]/.test(this.source[this.at] ?? '')) {
      const place = this.take(PLACE)?.[0];
      if (place === undefined) whole = inOrder(whole, this.repeated(this.atom()));
      // What is after the beginning of the text begins only once.
      else if (place !== '^' || this.lines) whole = inOrder(whole, { ...NOTHING, length: 1 });
    }
    return whole;
  }

  private atom(): Part {
    if (this.take(FLAGS)) return NOTHING;
    if (this.take(GROUP)) {
      if (this.depth === MAX_DEPTH) {
        this.at = this.source.length;
        return character(Number.POSITIVE_INFINITY);
      }
      this.depth += 1;
      const inside = this.alternatives();
      this.depth -= 1;
      if (this.source[this.at] === ')') this.at += 1;
      return inside;
    }
    const inClass = this.take(CLASS)?.[0];
    if (inClass !== undefined) {
      return character(1 + UNICODE_SIZE * (inClass.match(/\\[pP]/g)?.length ?? 0));
    }
    if (this.take(UNICODE)) return character(UNICODE_SIZE);
    if (!this.take(ESCAPE)) this.at += 1;
    return character();
  }

  private repeated(part: Part): Part {
    let whole = part;
    for (let found = this.take(REPEAT); found; found = this.take(REPEAT)) {
      const [sign, least, most] = found;
      this.take(/^\?/);
      if (least === undefined) {
        if (sign !== '?') whole = { ...again(whole, 1), length: Number.POSITIVE_INFINITY };
      } else if (most === '') {
        whole = { ...again(whole, Number(least)), length: Number.POSITIVE_INFINITY };
      } else whole = again(whole, Number(most ?? least));
    }
    return whole;
  }
}

/** One after the other. */
const inOrder = (a: Part, b: Part): Part => ({
  size: a.size + b.size,
  places: a.places + b.places,
  first: a.first + (a.length === 0 ? b.first : b.later),
  later: a.later + b.later,
  length: a.length + b.length,
});

/** As many times as it can be. */
function again(part: Part, most: number): Part {
  const times = Math.min(Math.max(1, most), MAX_TIMES);
  const places = part.places * times;
  const later = times === 1 ? part.later : places * FOLLOWED;
  // One character at a time from the beginning, a text is always in the first places of it.
  const counted = times === 1 ? part.first : places * COUNTED;
  return {
    size: part.size * times,
    places,
    first: part.length > 1 ? later : counted,
    later,
    length: part.length * times,
  };
}

/**
 * What an expression can cost for each character of a text, where one that is only written is 1.
 * The numbers come from measuring thousands of them with the worst texts that are known.
 */
export function regexCost(pattern: string, { multiline }: Pick<RegexFlags, 'multiline'>): number {
  // A flag inside the pattern is taken for all of it.
  const lines = multiline || /\(\?[a-zA-Z]*m/.test(pattern);
  const { size, first } = new CostReader(pattern, lines).read();
  return size + first;
}
