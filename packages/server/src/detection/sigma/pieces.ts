/**
 * Texts that a value has to contain for a pattern to match it, for the prefilter. They are
 * lower-cased and looked for in the lower-cased value, so they can only leave out what the
 * pattern would not match: a pattern of which nothing can be told gives none.
 */
import type { PatternToken } from './pattern.js';
import type { RegexFlags } from './regex.js';

/** A shorter text is in almost everything, and looking for it helps nobody. */
const SHORTEST = 3;

/** Texts of which at least one has to be there; null when nothing is known. */
export type Pieces = readonly string[] | null;

/** The same guess as `LiteralIndex.likelihood`. */
const likelihood = (pieces: readonly string[]) =>
  pieces.reduce((sum, piece) => sum + 2 ** -piece.length, 0);

/** Both have to be there: the one that says more. */
function better(a: Pieces, b: Pieces): Pieces {
  if (a === null || b === null) return a ?? b;
  return likelihood(b) < likelihood(a) ? b : a;
}

const asPieces = (text: string): Pieces => (text.length < SHORTEST ? null : [text.toLowerCase()]);

const isAscii = (text: string) => !/[^\p{ASCII}]/u.test(text);

/**
 * The longest text between the wildcards of a pattern. A character beyond ASCII can change
 * with what is around it when it is lower-cased, so `|cased` patterns that have one, which are
 * not matched against the lower-cased value, give none.
 */
export function piecesOfPattern(tokens: readonly PatternToken[], cased: boolean): Pieces {
  let best: Pieces = null;
  for (const token of tokens) {
    if (token.kind === 'text' && (!cased || isAscii(token.text))) {
      best = better(best, asPieces(token.text));
    }
  }
  return best;
}

/** What this reader does not follow. The pattern is fine; it only has no pieces. */
class NotRead extends Error {}

const REPEAT = /^(?:[*+?]|\{(\d+)(?:,\d*)?\})\??/;
/** `(?:`, `(?i:`, `(?<name>` and `(?P<name>` open a group; `(?i)` only sets flags. */
const GROUP = /^\(\?(?:([a-zA-Z-]*)([:)])|P?<\w+>)/;
/** Escapes that stand for one of several characters, for a place, or for a control character. */
const NOT_TEXT = /^\\[dDsSwWbBAzafnrtv]/;
const PROPERTY = /^\\[pP](?:[A-Za-z]|\{\^?\w+\})/;
/** Escaped, these are themselves. */
const PUNCTUATION = /^[ -/:-@[-`{-~]$/;

/**
 * Reads as much of RE2's syntax as it takes to know which characters follow one another in
 * every match.
 */
class RegexReader {
  private at = 0;

  constructor(
    private readonly source: string,
    /** RE2 takes `ſ` for an `s` when case does not matter, and `ſ` is its own lower case. */
    private readonly folds: boolean,
  ) {}

  read(): Pieces {
    const pieces = this.alternatives();
    if (this.at < this.source.length) throw new NotRead();
    return pieces;
  }

  /** `a|b|c`: one of them matches, so one piece of each. */
  private alternatives(): Pieces {
    const branches = [this.sequence()];
    while (this.source[this.at] === '|') {
      this.at += 1;
      branches.push(this.sequence());
    }
    return branches.every((branch) => branch !== null) ? branches.flat() : null;
  }

  private sequence(): Pieces {
    let best: Pieces = null;
    let run = '';
    const endRun = () => {
      best = better(best, asPieces(run));
      run = '';
    };
    while (this.at < this.source.length && !/[|)]/.test(this.source[this.at] ?? '')) {
      const atom = this.atom();
      const { times, repeated } = this.repetition();
      if (typeof atom === 'string' && times > 0) {
        run += atom;
        if (repeated) endRun();
      } else {
        endRun();
        if (typeof atom !== 'string' && times > 0) best = better(best, atom);
      }
    }
    endRun();
    return best;
  }

  /** The least times that what was just read is there. */
  private repetition(): { times: number; repeated: boolean } {
    const match = REPEAT.exec(this.source.slice(this.at));
    if (!match) return { times: 1, repeated: false };
    this.at += match[0].length;
    if (match[1] !== undefined) return { times: Number(match[1]), repeated: true };
    return { times: match[0].startsWith('+') ? 1 : 0, repeated: true };
  }

  /** One character that is always the same, or the pieces of what is not. */
  private atom(): string | Pieces {
    const rest = this.source.slice(this.at);
    const c = rest.charAt(0);
    if (c === '(') return this.group(rest);
    if (c === '[') return this.skip(classLength(rest));
    if (c === '.' || c === '^' || c === '$') return this.skip(1);
    if (c === '\\') {
      const known = (NOT_TEXT.exec(rest) ?? PROPERTY.exec(rest))?.[0];
      if (known !== undefined) return this.skip(known.length);
      const escaped = rest.charAt(1);
      if (!PUNCTUATION.test(escaped)) throw new NotRead();
      this.at += 2;
      return escaped;
    }
    this.at += 1;
    return isAscii(c) && !(this.folds && /s/i.test(c)) ? c : null;
  }

  private group(rest: string): Pieces {
    const special = GROUP.exec(rest);
    if (rest.startsWith('(?') && !special) throw new NotRead();
    this.at += special?.[0].length ?? 1;
    if (special?.[2] === ')') return null;
    const pieces = this.alternatives();
    if (this.source[this.at] !== ')') throw new NotRead();
    this.at += 1;
    return pieces;
  }

  private skip(length: number): null {
    this.at += length;
    return null;
  }
}

/** The length of the `[...]` that a text starts with. A `]` that comes first is in the class. */
function classLength(rest: string): number {
  const match = /^\[\^?\]?(?:\\[\s\S]|\[:\^?\w+:\]|[^\]\\])*\]/.exec(rest);
  if (!match) throw new NotRead();
  return match[0].length;
}

/** The texts that every match of a regular expression has, one of them at least. */
export function piecesOfRegex(pattern: string, flags: RegexFlags): Pieces {
  // A flag inside the pattern is taken for all of it: that only leaves fewer texts.
  const folds = flags.ignoreCase || /\(\?[a-zA-Z]*i/.test(pattern);
  try {
    return new RegexReader(pattern, folds).read();
  } catch (error) {
    if (error instanceof NotRead) return null;
    throw error;
  }
}
