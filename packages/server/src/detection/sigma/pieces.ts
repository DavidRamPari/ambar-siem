/**
 * Texts that a value has to contain for a pattern to match it, for the prefilter. They are
 * lower-cased and looked for in the lower-cased value, so they can only leave out what the
 * pattern would not match: a pattern of which nothing can be told gives none.
 */
import type { PatternToken } from './pattern.js';
import type { RegexNode } from './regex-syntax.js';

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

/**
 * The letter that a place of an expression always has, in lower case. It has none when it can be
 * one of several: without a care for the case an `s` can be `ſ`, which is its own lower case.
 */
function letterOf(node: RegexNode): string | null {
  if (node.kind !== 'character') return null;
  const letters = new Set(
    node.of.map(([first, last]) =>
      first === last ? String.fromCodePoint(first).toLowerCase() : null,
    ),
  );
  const [letter = null] = letters;
  return letters.size === 1 && letter !== null && isAscii(letter) ? letter : null;
}

/** What comes one after the other: the best piece of what is always there. */
function piecesOfSequence(parts: readonly RegexNode[]): Pieces {
  let best: Pieces = null;
  let run = '';
  const endRun = () => {
    best = better(best, asPieces(run));
    run = '';
  };
  for (const part of parts) {
    const isRepeated = part.kind === 'times';
    const letter = isRepeated && part.least > 0 ? letterOf(part.part) : letterOf(part);
    if (letter !== null) run += letter;
    if (letter === null || isRepeated) endRun();
    if (letter === null) best = better(best, piecesOfRegex(part));
  }
  endRun();
  return best;
}

/** The texts that every match of a regular expression has, one of them at least. */
export function piecesOfRegex(tree: RegexNode): Pieces {
  switch (tree.kind) {
    case 'sequence':
      return piecesOfSequence(tree.parts);
    case 'either': {
      const each = tree.parts.map(piecesOfRegex);
      return each.every((pieces) => pieces !== null) ? each.flat() : null;
    }
    case 'times':
      return tree.least > 0 ? piecesOfRegex(tree.part) : null;
    default:
      return null;
  }
}
