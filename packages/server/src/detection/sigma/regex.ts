/**
 * `|re` patterns run against attacker-controlled log content, so they compile with RE2
 * (`re2-wasm`), whose matching time is linear in the input (ARCHITECTURE §5.6, D-007).
 * Patterns RE2 cannot express (backreferences, lookaround) make the rule unsupported.
 */
import { RE2 } from 're2-wasm';
import { UnsupportedRuleError } from '../errors.js';
import type { Span } from './pattern.js';

export interface RegexFlags {
  /** `|re|i`: ignore case. */
  ignoreCase: boolean;
  /** `|re|m`: `^` and `$` match at line breaks. */
  multiline: boolean;
  /** `|re|s`: `.` matches line breaks. */
  dotAll: boolean;
}

export interface CompiledRegex {
  test(value: string): boolean;
  /** Where the first match is; null when there is none, or RE2 does not say it well. */
  find(value: string): Span | null;
}

/**
 * Compiled once each: a pattern with long counted repetitions takes RE2 up to a tenth of a
 * second. They come from the rules in the repository, so there are as many as those have.
 */
const compiled = new Map<string, CompiledRegex>();

export function compileRegex(pattern: string, flags: RegexFlags): CompiledRegex {
  // re2-wasm only runs in Unicode mode, so `u` is always set.
  const flagText = `u${flags.ignoreCase ? 'i' : ''}${flags.multiline ? 'm' : ''}${flags.dotAll ? 's' : ''}`;
  const key = `${flagText}/${pattern}`;
  let regex = compiled.get(key);
  if (regex === undefined) {
    regex = compile(pattern, flagText);
    compiled.set(key, regex);
  }
  return regex;
}

function compile(pattern: string, flagText: string): CompiledRegex {
  let re: RE2;
  try {
    re = new RE2(pattern, flagText);
  } catch (error) {
    const detail = error instanceof Error ? error.message : 'invalid pattern';
    throw new UnsupportedRuleError('regex:not-re2', detail);
  }
  return {
    test: (value) => re.test(value),
    find(value) {
      const match = re.exec(value);
      const text = match?.[0];
      if (!match || text === undefined) return null;
      // re2-wasm counts characters, and JavaScript counts an emoji as two.
      const start = [...value].slice(0, match.index).join('').length;
      const end = start + text.length;
      return value.slice(start, end) === text ? [start, end] : null;
    },
  };
}
