/**
 * RE2 itself, to see that an expression means here what it means there. `re2-wasm` runs in a
 * memory of 16 MB that nothing gives back, so another one is started now and then. When it is
 * full before that, it throws something that is not a `SyntaxError`.
 */
import { createRequire } from 'node:module';
import type { RE2 } from 're2-wasm';
import type { RegexFlags } from '../../src/detection/sigma/regex.js';

const require = createRequire(import.meta.url);

function start(): typeof RE2 {
  for (const file of ['re2-wasm', 're2-wasm/build/wasm/re2.js']) {
    delete require.cache[require.resolve(file)];
  }
  return (require('re2-wasm') as { RE2: typeof RE2 }).RE2;
}

/** The expressions that fit in one, when they are as short as those of the tests. */
const EACH = 300;
let engine = start();
let compiled = 0;

/** Throws a `SyntaxError` for what RE2 does not take. */
export function re2(pattern: string, flags: RegexFlags): RE2 {
  compiled += 1;
  if (compiled % EACH === 0) engine = start();
  const { ignoreCase, multiline, dotAll } = flags;
  return new engine(
    pattern,
    `u${ignoreCase ? 'i' : ''}${multiline ? 'm' : ''}${dotAll ? 's' : ''}`,
  );
}

export function isRe2(pattern: string, flags: RegexFlags): boolean {
  try {
    re2(pattern, flags);
    return true;
  } catch (error) {
    if (error instanceof SyntaxError) return false;
    throw error;
  }
}
