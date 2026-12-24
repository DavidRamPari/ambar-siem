/**
 * RE2 runs in a WebAssembly memory of 16 MB that does not grow. When it is full another one is
 * started (`sigma/re2.ts`), which takes a while and has to be the exception. What each expression
 * takes depends on the text, for RE2 keeps what it finds out about it, and the text comes from
 * the logs. The rules bring more expressions with every update, and this says when it is time to
 * do something about it.
 */
import { join } from 'node:path';
import { expect, it } from 'vitest';
import { parse } from 'yaml';
import { loadRuleSet } from '../../src/detection/index.js';
import { planModifiers, splitDetectionKey } from '../../src/detection/sigma/modifiers.js';
import { compileRegex, type RegexFlags } from '../../src/detection/sigma/regex.js';
import { MAX_REGEX_COST, regexCost } from '../../src/detection/sigma/regex-cost.js';
import { memoryApart, memoryRestarts } from '../../src/detection/sigma/re2.js';
import { repoRoot } from '../../src/paths.js';
import { hostileText } from './hostile.js';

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

it('the expressions of the rules leave half of its memory free, whatever the text', () => {
  expect(expressions.size).toBeGreaterThan(100);
  const apart = memoryApart();
  apart.run(() => {
    for (const { pattern, flags } of expressions.values()) {
      const regex = compileRegex(pattern, flags);
      for (const seed of [1, 2, 3]) regex.test(hostileText(pattern, seed));
    }
  });
  // Of the 11 MB that are left for them.
  expect(apart.taken()).toBeLessThan(5.7 * 1024 * 1024);
  expect(memoryRestarts()).toBe(0);
}, 60_000);

it('almost all of them cost less than what somebody can write in the dashboard', () => {
  const over = [...expressions.values()].filter(
    ({ pattern, flags }) => regexCost(pattern, flags) > MAX_REGEX_COST,
  );
  expect(over.length).toBeLessThanOrEqual(3);
});
