/**
 * RE2 runs in a WebAssembly memory of 16 MB that does not grow. An expression that needs more
 * throws, and the batch of events that it was looking at fails with it. What each one takes
 * depends on the text, for RE2 keeps what it finds out about it, and the text comes from the
 * logs. The rules bring more expressions with every update, and this says when it is time to do
 * something about it.
 */
import { join } from 'node:path';
import { RE2 } from 're2-wasm';
import { expect, it } from 'vitest';
import { parse } from 'yaml';
import { loadRuleSet } from '../../src/detection/index.js';
import { planModifiers, splitDetectionKey } from '../../src/detection/sigma/modifiers.js';
import { compileRegex, type RegexFlags } from '../../src/detection/sigma/regex.js';
import { repoRoot } from '../../src/paths.js';

interface Expression {
  pattern: string;
  flags: RegexFlags;
}

const { rules } = loadRuleSet(join(repoRoot, 'rules'));

function expressionsIn(value: unknown): Expression[] {
  if (Array.isArray(value)) return value.flatMap(expressionsIn);
  if (typeof value !== 'object' || value === null) return [];
  return Object.entries(value).flatMap(([key, inner]) => {
    const { modifiers } = splitDetectionKey(key);
    if (!modifiers.includes('re')) return expressionsIn(inner);
    const { regexFlags } = planModifiers(modifiers);
    return [inner].flat().map((pattern) => ({ pattern: String(pattern), flags: regexFlags }));
  });
}

const expressions = new Map(
  rules
    .filter(({ meta }) => meta.supported)
    .flatMap(({ source }) => expressionsIn((parse(source) as { detection?: unknown }).detection))
    .map((expression) => [JSON.stringify(expression), expression]),
);

/** The longest text that is looked at, where the expression starts to match again and again. */
function hostile({ pattern }: Expression, seed: number): string {
  let state = seed;
  const next = (below: number) => {
    state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff;
    return (state >> 8) % below;
  };
  const starts = pattern
    .split(/[.*+?()[\]{}|^$]|\\[sSwWdDbB]/)
    .map((part) => part.replace(/\\(.)/g, '$1'))
    .filter((part) => part !== '');
  let text = '';
  while (text.length < 8192) {
    text += next(3) === 0 && starts.length > 0 ? starts[next(starts.length)] : 'xy 0a'[next(5)];
  }
  return text.slice(0, 8192);
}

it('the expressions of the rules leave half of its memory free, whatever the text', () => {
  expect(expressions.size).toBeGreaterThan(100);
  for (const expression of expressions.values()) {
    const regex = compileRegex(expression.pattern, expression.flags);
    for (let seed = 1; seed <= 3; seed += 1) regex.test(hostile(expression, seed));
  }
  // Compiled and not used, all of them take a twentieth of it.
  const more: RE2[] = [];
  expect(() => {
    for (let round = 0; round < 10; round += 1) {
      for (const { pattern, flags } of expressions.values()) {
        more.push(new RE2(pattern, flags.ignoreCase ? 'ui' : 'u'));
      }
    }
  }).not.toThrow();
}, 60_000);
