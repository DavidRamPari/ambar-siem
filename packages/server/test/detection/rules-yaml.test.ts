/**
 * The keys that a map of a rule has twice (ARCHITECTURE §5.1, version-0.4.4 review R12). They are
 * found by looking each one up once, and not by comparing it with all of those before it: a rule
 * of 60,000 characters can be one map of 15,000 keys, and the square of that was three seconds
 * each time that the rule was read.
 */
import { parseAllDocuments, parseDocument, type Document } from 'yaml';
import { describe, expect, it } from 'vitest';
import { readText } from '../../src/detection/check-text.js';
import { parseRuleYaml } from '../../src/detection/rules/ruleset.js';
import { readRuleYaml, repeatedKeys, RULE_YAML } from '../../src/detection/rules/yaml.js';
import { randomFrom } from '../parsers/deformed.js';

/** What is wrong with a text, by where it is. */
const errorsOf = (documents: readonly Pick<Document, 'errors'>[]): string[] =>
  documents
    .flatMap(({ errors }) => errors.map(({ code, pos }) => `${pos[0]} ${code}`))
    .sort((one, other) => Number.parseInt(one, 10) - Number.parseInt(other, 10));
/** As the keys were told apart until now: each one compared with the others while it is read. */
const comparing = (text: string) =>
  errorsOf(parseAllDocuments(text, { ...RULE_YAML, uniqueKeys: true }));
const lookingUp = (text: string) => errorsOf(readRuleYaml(text));

/** The same few keys in every way of writing one, so that many are there twice. */
const KEYS = [
  ...['a', '"a"', "'a'", 'b', 'A', '1', '"1"', '01', '1.0', '1.5', '0x1', '0', '-0', '+1'],
  ...[
    'true',
    'True',
    '"true"',
    'null',
    '~',
    '""',
    '.nan',
    '.NaN',
    '.inf',
    'a b',
    '&x a',
    '!!str 1',
  ],
  ...['!!int 1', '[a]', '{a: 1}', '<<', '*x'],
];

function drawn(random: () => number): string {
  const oneOf = <T>(list: readonly T[]): T => list[Math.floor(random() * list.length)] as T;
  const value = (depth: number): string => {
    const kind = random();
    if (depth < 2 && kind < 0.2) return `{${pairs(depth + 1).join(', ')}}`;
    if (depth < 2 && kind < 0.3)
      return `[${pairs(depth + 1)
        .map((pair) => `{${pair}}`)
        .join(', ')}]`;
    return oneOf(['1', 'x', '', '&x y', '[1, 2]']);
  };
  const pairs = (depth: number): string[] =>
    Array.from({ length: 1 + Math.floor(random() * 5) }, () => {
      const key = oneOf(KEYS);
      return random() < 0.15 ? key : `${key}: ${value(depth)}`;
    });
  const lines = pairs(0).flatMap((pair) => {
    if (random() < 0.15) return [`? ${pair.split(': ')[0] ?? ''}`, ': 1'];
    if (random() < 0.3)
      return [`${pair.split(': ')[0] ?? 'a'}:`, ...pairs(1).map((p) => `    ${p}`)];
    return [pair.includes(': ') ? pair : `${pair}:`];
  });
  return `${lines.join('\n')}\n`;
}

describe('the keys that a map has twice', () => {
  it.each([
    ['a: 1\na: 2\n', ['5 DUPLICATE_KEY']],
    ['a: 1\n"a": 2\n', ['5 DUPLICATE_KEY']],
    ['1: a\n"1": b\n', []],
    ['a: {b: 1, c: 2, b: 3}\n', ['16 DUPLICATE_KEY']],
    ['- a: 1\n  a: 2\n- a: 3\n', ['9 DUPLICATE_KEY']],
    ['? a\n? a\n', ['6 DUPLICATE_KEY']],
    ['a: 1\nb: 2\nA: 3\n', []],
    ['.nan: 1\n.nan: 2\n', []],
    ['[a]: 1\n[a]: 2\n', []],
  ])('are the ones of %j', (text, expected) => {
    expect(lookingUp(text)).toEqual(expected);
    expect(comparing(text)).toEqual(expected);
  });

  it('are as many as when each key is compared with the others, each at its key', () => {
    const random = randomFrom(20261229);
    let repeated = 0;
    for (let i = 0; i < 4_000; i += 1) {
      const text = drawn(random);
      const found = lookingUp(text);
      const compared = comparing(text);
      const repeatedIn = (errors: string[]) =>
        errors.filter((error) => error.endsWith('DUPLICATE_KEY'));
      const others = (errors: string[]) =>
        errors.filter((error) => !error.endsWith('DUPLICATE_KEY'));
      // As many keys are there twice, and all else that is wrong is as it was. Where each one is,
      // is said by the cases above: here it is the key itself, and compared while the text is
      // read it can be the end of the line before, or further back.
      expect(repeatedIn(found).length, text).toBe(repeatedIn(compared).length);
      expect(others(found), text).toEqual(others(compared));
      for (const error of repeatedIn(found)) {
        expect(text.charAt(Number.parseInt(error, 10)), `${text}\n${error}`).toMatch(/\S/);
      }
      if (found.some((error) => error.endsWith('DUPLICATE_KEY'))) repeated += 1;
    }
    // Enough of both kinds for the comparison to say something.
    expect(repeated).toBeGreaterThan(1_000);
    expect(repeated).toBeLessThan(3_500);
  });

  it('are said at their own line, also after a key that has no value', () => {
    const text = 'title: a\ndescription:\ntitle: b\n';
    expect(readText(text)).toEqual({
      problems: [{ code: 'yaml-repeated', detail: 'title: b', suggestion: null, line: 3 }],
    });
  });

  it('are an error wherever the text of a rule is read', () => {
    const text = 'title: a\nlevel: low\ntitle: b\n';
    expect(parseRuleYaml(text)).toEqual({ error: 'yaml:duplicate-key (Map keys must be unique)' });
    expect(readText(text)).toEqual({
      problems: [{ code: 'yaml-repeated', detail: 'title: b', suggestion: null, line: 3 }],
    });
    expect(repeatedKeys(parseDocument(text, RULE_YAML)).errors.map(({ code }) => code)).toEqual([
      'DUPLICATE_KEY',
    ]);
  });

  it('come before the errors that are after them, for whoever takes the first one', () => {
    const { errors } = repeatedKeys(parseDocument('a: 1\na: 2\nb: [unclosed\n', RULE_YAML));
    expect(errors.map(({ code }) => code)[0]).toBe('DUPLICATE_KEY');
    expect(errors.length).toBeGreaterThan(1);
    expect(errors.map(({ pos }) => pos[0])).toEqual(
      errors.map(({ pos }) => pos[0]).toSorted((one, other) => one - other),
    );
  });

  it('are found in a map of 100,000 keys in the time that its length takes', () => {
    // Comparing each key with the others, this map takes minutes: six times as many keys as the
    // 15,000 of the review, which took three seconds. Looked up once each, it is under a second.
    const keys = Array.from({ length: 100_000 }, (_, i) => `k${i.toString(36)}`);
    const text = `{${keys.join(',')},k0}`;
    const began = performance.now();
    const found = lookingUp(text);
    expect(performance.now() - began).toBeLessThan(15_000);
    expect(found).toEqual([`${text.length - 3} DUPLICATE_KEY`]);
  });

  it('are put among the other errors in one pass, when all of 200,000 keys are the same', () => {
    // Each of them put in its place by looking at all the errors before it took the square too.
    const text = `{${'a,'.repeat(200_000)}b: [`;
    const began = performance.now();
    const [document] = readRuleYaml(text);
    expect(performance.now() - began).toBeLessThan(15_000);
    const codes = document?.errors.map(({ code }) => code) ?? [];
    expect(codes.filter((code) => code === 'DUPLICATE_KEY')).toHaveLength(199_999);
    expect(codes.length).toBeGreaterThan(199_999);
    // The first of them is the first error, and the one of what is not closed is after them.
    expect(codes[0]).toBe('DUPLICATE_KEY');
    expect(document?.errors.at(-1)?.code).not.toBe('DUPLICATE_KEY');
  });
});
