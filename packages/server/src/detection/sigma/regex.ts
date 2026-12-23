/**
 * `|re` patterns run against attacker-controlled log content, so they compile with RE2
 * (`re2-wasm`), whose matching time is linear in the input (ARCHITECTURE §5.6, D-007).
 * Patterns RE2 cannot express (backreferences, lookaround) make the rule unsupported.
 */
import { UnsupportedRuleError } from '../errors.js';
import type { Span } from './pattern.js';
import { compileExpression, TooMuchError, type Expression } from './re2.js';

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

export function compileRegex(pattern: string, flags: RegexFlags): CompiledRegex {
  // re2-wasm only runs in Unicode mode, so `u` is always set.
  const flagText = `u${flags.ignoreCase ? 'i' : ''}${flags.multiline ? 'm' : ''}${flags.dotAll ? 's' : ''}`;
  let expression: Expression;
  try {
    expression = compileExpression(pattern, flagText);
  } catch (error) {
    if (error instanceof TooMuchError) throw error;
    const detail = error instanceof Error ? error.message : 'invalid pattern';
    // Whoever reads it has the expression before their eyes.
    const before = `Invalid regular expression: /${pattern}/${flagText}: `;
    throw new UnsupportedRuleError(
      'regex:not-re2',
      detail.startsWith(before) ? detail.slice(before.length) : detail,
    );
  }
  return {
    test: (value) => expression.use((re) => re.test(value)),
    find(value) {
      const match = expression.use((re) => re.exec(value));
      const text = match?.[0];
      if (!match || text === undefined) return null;
      // re2-wasm counts characters, and JavaScript counts an emoji as two.
      const start = [...value].slice(0, match.index).join('').length;
      const end = start + text.length;
      return value.slice(start, end) === text ? [start, end] : null;
    },
  };
}
