import { describe, expect, it } from 'vitest';
import { regexCost } from '../../src/detection/sigma/regex-cost.js';

const cost = (pattern: string, multiline = false) => regexCost(pattern, { multiline });

/** A hundred places that a text can be in, whatever they are of. */
const COUNTED = 100 + 100 * 6;
const FOLLOWED = 100 + 100 * 40;

describe('what an expression can cost', () => {
  it.each<[pattern: string, characters: number]>([
    ['', 0],
    ['whoami', 6],
    ['^whoami$', 6],
    ['who|am|i', 6],
    ['(?i)who(?:a)(?<name>m)(?P<name>i)', 6],
    ['(?i:who)', 3],
    ['a+b*c?', 3],
    ['a+?b*?c??', 3],
    ['\\x{1F600}\\x41\\u0041\\u{41}\\012\\.', 6],
    ['[a-z][^a-z][]a][^]a][\\]a][[:alpha:]]', 6],
    ['a{b', 3],
    ['\\pL\\p{Greek}', 400],
    ['[\\pL\\d]', 201],
  ])('is what is written of it: %s', (pattern, characters) => {
    expect(cost(pattern)).toBe(characters);
  });

  it.each([
    '.{1,100}',
    '.{100}',
    '.{100,}',
    '.{0,100}?',
    '^.{100}',
    '(.){100}',
    '[^a]{100}',
    '(?:a|b){50}',
    '(?:a{100})',
    '(?i)a{100}',
  ])('is little more with what counts from the beginning: %s', (pattern) => {
    expect(cost(pattern)).toBe(COUNTED);
  });

  it.each([
    ['a.{1,100}', 1],
    ['a*.{100}', 1],
    ['\\b.{100}', 0],
    ['(?:a|bc).{100}', 3],
    ['(ab){50}', 0],
    ['(?:a{10}){10}', 0],
    ['(?:.{100}|a)+', 1],
    ['(?m)^.{100}', 0],
  ])('is a lot when it counts from many places at once: %s', (pattern, more) => {
    expect(cost(pattern)).toBe(FOLLOWED + more);
  });

  it('knows that a line can begin in many places', () => {
    expect(cost('^.{100}')).toBe(COUNTED);
    expect(cost('^.{100}', true)).toBe(FOLLOWED);
  });

  it('says something of what is not an expression', () => {
    for (const wrong of [
      '(',
      ')',
      '))(',
      '[',
      '[^',
      '\\',
      '{',
      '(?',
      '(?<',
      '\\p',
      '\\p{',
      'a{2',
      '|',
      '*',
    ]) {
      expect(cost(wrong)).toBeLessThan(1_000);
    }
    expect(cost('a{99999999999999999999}')).toBeGreaterThan(1_000_000);
    expect(cost(`(){${'9'.repeat(400)}}`)).toBe(0);
  });

  it('ends with parentheses without end, and soon with what never closes', () => {
    expect(cost(`${'('.repeat(100)}a${')'.repeat(100)}`)).toBe(1);
    expect(cost('('.repeat(60_000))).toBe(Number.POSITIVE_INFINITY);
    // Each of these looked at to the end of the text would be a thousand million characters.
    for (const open of ['\\p{', '\\x{', '[:a', '(?<a', '(?a', '{1']) {
      expect(cost(open.repeat(15_000))).toBeGreaterThan(0);
    }
  });
});
