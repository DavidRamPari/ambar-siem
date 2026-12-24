/**
 * The regular expressions of the rules (ARCHITECTURE §5.6). They are run on what an attacker
 * writes, so they are not those of JavaScript, which can take years with a line made on purpose.
 * They have the syntax of RE2, and with any text they take a time in proportion to its length.
 */
import { UnsupportedRuleError } from '../errors.js';
import { matcherOf, RegexTooBigError, type PlaceMatcher } from './regex-places.js';
import { readRegex, RegexSyntaxError, type RegexNode } from './regex-syntax.js';

export interface RegexFlags {
  /** `|re|i`: ignore case. */
  ignoreCase: boolean;
  /** `|re|m`: `^` and `$` match at line breaks. */
  multiline: boolean;
  /** `|re|s`: `.` matches line breaks. */
  dotAll: boolean;
}

export interface CompiledRegex extends PlaceMatcher {
  readonly tree: RegexNode;
}

/**
 * The most that an expression can ask for, and so can all those of a rule that somebody writes. It
 * is some thirty milliseconds with the longest text that is looked at. The rule of SigmaHQ that
 * asks for most asks for 300.
 */
export const MOST_REGEX_WORK = 4_000;

/** Compiled once, however many rules have it. */
const known = new Map<string, CompiledRegex>();
const MOST_KNOWN = 1_000;

export function compileRegex(pattern: string, flags: RegexFlags): CompiledRegex {
  const key = `${flags.ignoreCase}/${flags.multiline}/${flags.dotAll}/${pattern}`;
  const before = known.get(key);
  if (before) return before;
  const regex = compile(pattern, flags);
  if (known.size === MOST_KNOWN) known.clear();
  known.set(key, regex);
  return regex;
}

function compile(pattern: string, flags: RegexFlags): CompiledRegex {
  try {
    const tree = readRegex(pattern, flags);
    const matcher = matcherOf(tree);
    if (matcher.work > MOST_REGEX_WORK) throw new RegexTooBigError();
    return { ...matcher, tree };
  } catch (error) {
    if (error instanceof RegexSyntaxError) {
      throw new UnsupportedRuleError('regex:not-re2', error.part);
    }
    if (error instanceof RegexTooBigError) {
      throw new UnsupportedRuleError('regex:too-much', pattern.slice(0, 200));
    }
    throw error;
  }
}

/** What an expression asks for: nothing when it is not right, and no end when it is too much. */
export function regexWork(pattern: string, flags: RegexFlags): number {
  try {
    return compileRegex(pattern, flags).work;
  } catch (error) {
    if (!(error instanceof UnsupportedRuleError)) throw error;
    return error.code === 'regex:too-much' ? Number.POSITIVE_INFINITY : 0;
  }
}
