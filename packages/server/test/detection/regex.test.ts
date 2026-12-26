import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { MAX_MATCH_LENGTH } from '../../src/detection/event-view.js';
import {
  CATEGORIES,
  charactersCalled,
  LAST_CODE,
  SCRIPTS,
} from '../../src/detection/sigma/characters.js';
import { UnsupportedRuleError } from '../../src/detection/errors.js';
import { loadRuleSet } from '../../src/detection/index.js';
import { planModifiers, splitDetectionKey } from '../../src/detection/sigma/modifiers.js';
import {
  compileRegex,
  MOST_REGEX_SIZE,
  MOST_REGEX_WORK,
  regexCost,
  regexWork,
  type RegexFlags,
} from '../../src/detection/sigma/regex.js';
import { repoRoot } from '../../src/paths.js';
import { hostileText } from './hostile.js';
import { isRe2, re2 } from './re2.js';

const PLAIN: RegexFlags = { ignoreCase: false, multiline: false, dotAll: false };
const flagsOf = (letters: string): RegexFlags => ({
  ignoreCase: letters.includes('i'),
  multiline: letters.includes('m'),
  dotAll: letters.includes('s'),
});

/** Numbers at random, the same ones for the same seed. */
function randomFrom(seed: number) {
  let state = seed;
  const next = (below: number): number => {
    state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff;
    return (state >> 8) % below;
  };
  const pick = <T>(list: readonly T[]): T => list[next(list.length)] as T;
  const some = <T>(most: number, one: () => T): T[] => Array.from({ length: next(most + 1) }, one);
  return { next, pick, some };
}

/** The part of an expression that is refused, and the code that it is refused with. */
function refusal(pattern: string): [code: string, detail: string | null] | null {
  try {
    compileRegex(pattern, PLAIN);
    return null;
  } catch (error) {
    if (error instanceof UnsupportedRuleError) return [error.code, error.detail];
    throw error;
  }
}

interface Written {
  readonly pattern: string;
  readonly flags: RegexFlags;
}

function expressionsIn(value: unknown): Written[] {
  if (Array.isArray(value)) return value.flatMap(expressionsIn);
  if (typeof value !== 'object' || value === null) return [];
  return Object.entries(value).flatMap(([key, inner]) => {
    const { modifiers } = splitDetectionKey(key);
    if (!modifiers.includes('re')) return expressionsIn(inner);
    const flags = planModifiers(modifiers).regexFlags;
    return [inner].flat().map((pattern) => ({ pattern: String(pattern), flags }));
  });
}

/** The expressions of each rule of the repository that has some. */
const byRule = loadRuleSet(join(repoRoot, 'rules'))
  .rules.map(({ source }) => expressionsIn((parse(source) as { detection?: unknown }).detection))
  .filter((expressions) => expressions.length > 0);
const ofTheRules = [
  ...new Map(byRule.flat().map((expression) => [JSON.stringify(expression), expression])).values(),
];

describe('what an expression matches', () => {
  it.each<[pattern: string, flags: string, yes: readonly string[], no: readonly string[]]>([
    ['', '', ['', 'a'], []],
    ['abc', '', ['abc', 'xxabcx', 'ababc'], ['', 'ab', 'abxc', 'ABC']],
    ['^abc$', '', ['abc'], ['xabc', 'abcx', 'abc\n', 'x\nabc']],
    ['^abc$', 'm', ['abc', 'x\nabc\ny'], ['x\nabcy']],
    ['\\Aabc\\z', 'm', ['abc'], ['x\nabc\ny']],
    ['a.c', '', ['abc', 'a😀c', 'a漢c'], ['a\nc', 'ac']],
    ['a.c', 's', ['a\nc'], []],
    ['ab|cd|', '', [''], []],
    ['x(?:ab|c)+y', '', ['xaby', 'xccabcy'], ['xy', 'xacy']],
    ['ab{2,3}c', '', ['abbc', 'abbbc'], ['abc', 'abbbbc']],
    ['^(?:ab){2,}$', '', ['abab', 'ababab'], ['ab', 'ababa']],
    ['^a{3}$', '', ['aaa'], ['aa', 'aaaa']],
    ['^a{0,2}b?$', '', ['', 'aa', 'b', 'aab'], ['aaa', 'abb']],
    ['^(?:a?){2,3}$', '', ['', 'a', 'aaa'], ['aaaa']],
    ['a{,3}', '', ['a{,3}'], ['aaa']],
    ['a{01}', '', ['a{01}'], ['a']],
    ['\\bcmd\\b', '', ['cmd', 'a cmd.exe', 'cmd\n'], ['cmda', '_cmd', 'xcmd']],
    ['\\Bcmd', '', ['xcmd'], ['cmd', ' cmd']],
    ['[a-c]x[^a-c]y[]-]z[\\]a]', '', ['bxdy-z]', 'ax漢y]za'], ['dxdy-z]', 'axay]za']],
    ['^[\\w.-]+$', '', ['a.b-c_9'], ['a b', 'á']],
    ['^\\d\\D\\s\\S\\w\\W$', '', ['1a b_-'], ['1ab b_-', '11 b_-']],
    // Without a care for the case, `ſ` is an `s` and the sign of the kelvin is a `k`.
    ['^skÑσ$', 'i', ['skÑσ', 'SKñς', '\u017f\u212añΣ'], ['skns']],
    ['^\\w\\W$', 'i', ['s-'], ['s\u017f', 's\u212a']],
    ['a(?i)b(?-i)c', '', ['abc', 'aBc'], ['Abc', 'abC']],
    ['a(?i:b|c)d|(?i-i:e)', '', ['aBd', 'e'], ['abD', 'E']],
    ['^\\pL+\\P{L}\\p{Greek}\\p{^Greek}$', '', ['ñá漢1αa'], ['ñ1αα', '11αa']],
    ['^[\\p{Lu}[:digit:]]+[[:^alpha:]]$', '', ['ÁB1-'], ['áB1-', 'ÁB1a']],
    ['^\\x41\\x{1F600}\\u0042\\u{43}\\103\\t\\.\\/\\_$', '', ['A😀BCC\t./_'], ['A😀BCC\t./-']],
    ['^\\Qa.b*\\E+$', '', ['a.b*', 'a.b***'], ['axb*', 'a.bbb']],
    ['[😀-😎]', '', ['x😃'], ['x🤖', '\ud83d']],
  ])('%s with the flags "%s"', (pattern, letters, yes, no) => {
    const flags = flagsOf(letters);
    const regex = compileRegex(pattern, flags);
    const other = re2(pattern, flags);
    for (const [texts, isIn] of [
      [yes, true],
      [no, false],
    ] as const) {
      for (const text of texts) {
        expect([text, regex.test(text)]).toEqual([text, isIn]);
        expect([text, other.test(text)]).toEqual([text, isIn]);
      }
    }
  });

  it('says where the first match is, as long as it can be', () => {
    const find = (pattern: string, text: string) => compileRegex(pattern, PLAIN).find(text);
    expect(find('b+', 'aabbbab')).toEqual([2, 5]);
    expect(find('b+?|bb', 'aabbbab')).toEqual([2, 5]);
    expect(find('(?:ab|b)c*', 'xabccc')).toEqual([1, 6]);
    expect(find('漢$', '😀漢a漢')).toEqual([4, 5]);
    expect(find('.😀', '漢😀a')).toEqual([0, 3]);
    expect(find('\\bb', 'ab b')).toEqual([3, 4]);
    expect(find('x*', 'aax')).toEqual([0, 0]);
    expect(find('x', 'aa')).toBeNull();
    expect(find('$', 'aa')).toEqual([2, 2]);
  });
});

describe('the syntax', () => {
  it.each([
    // What RE2 leaves out on purpose.
    ['ab(?=x)c', '(?=x)c'],
    ['(?<!x)a', '(?<!x)a'],
    ['(?>a)', '(?>a)'],
    ['(a)\\1', '\\1'],
    ['a\\Z', '\\Z'],
    ['a++', '++'],
    ['a{2}{3}', '{2}{3}'],
    // What is not right.
    ['a(bc', '(bc'],
    ['ab)c', ')'],
    ['*a', '*'],
    ['a|+b', '+'],
    ['(?i)?', '?'],
    ['[a-', '[a-'],
    ['[]', '[]'],
    ['x[z-a]', 'z-a'],
    ['[[:nada:]]', '[:nada:]'],
    ['\\p{Nada}', '\\p{Nada}'],
    // A script has the name that RE2 has for it, and no other of those that JavaScript knows.
    ['\\p{Grek}', '\\p{Grek}'],
    ['\\p{Unknown}', '\\p{Unknown}'],
    ['\\p{Cn}', '\\p{Cn}'],
    ['\\y', '\\y'],
    ['\\😀', '\\😀'],
    ['a\\', '\\'],
    ['\\x{110000}', '\\x{110000}'],
    ['(?<n>a)(?P<n>b)', '(?P<n>'],
    ['(?i-)a', '(?i-)a'],
    ['a{3,2}', '{3,2}'],
    ['a{1001}', '{1001}'],
    ['(a{100}){11}', '{11}'],
    ['😀'.repeat(50) + '(', '('],
    ['(' + '😀'.repeat(50), '(' + '😀'.repeat(39)],
  ])('has no %s', (pattern, part) => {
    expect(refusal(pattern)).toEqual(['regex:not-re2', part]);
    expect(isRe2(pattern, PLAIN)).toBe(false);
  });

  it('is the one of RE2, whatever is written', () => {
    const { pick, some } = randomFrom(20261224);
    const PARTS = [
      ...['a', '1', 'é', '-', ',', '(', '(', ')', ')', '[', ']', '{', '}', '|', '*', '+', '?', '^'],
      ...['$', '.', '\\', '(?', '(?:', '(?i)', '(?i-s:', '(?-)', '(?P<', '(?<n>', '(?P<n>', '>'],
      ...['(?=', '(?<!', '(?#', '(?x)', '{2}', '{2,}', '{3,2}', '{,3}', '{01}', '{1001}', '{60}'],
      ...['{999999999}', '{9999999999}', '*?', '++', '[^', '[]', 'a-z', 'z-a', '-]', '\\d', '\\W'],
      ...['\\b', '\\B', '\\A', '\\z', '\\Z', '\\Q', '\\E', '\\pL', '\\p{^Lu}', '\\p{Foo}', '\\p{'],
      ...['\\x41', '\\x4', '\\x{41}', '\\x{110000}', '\\x{', '\\u0041', '\\u', '\\cA', '\\0'],
      ...['\\12', '\\1', '\\8', '\\n', '\\e', '\\_', '\\-', '/', '\\ ', '\\é', '[:alpha:]', '[:'],
      ...['[[:^digit:]]', '[[:foo:]]', '[\\d-z]', '[a-\\d]', '[\\b]', '\0', '\n'],
    ];
    let right = 0;
    for (let i = 0; i < 3_000; i += 1) {
      const pattern = [pick(PARTS), ...some(5, () => pick(PARTS))].join('');
      const isRight = isRe2(pattern, PLAIN);
      expect([pattern, refusal(pattern) === null]).toEqual([pattern, isRight]);
      if (isRight) right += 1;
    }
    expect(right).toBeGreaterThan(500);
  }, 60_000);
});

describe('the classes of Unicode', () => {
  const those = (name: string) =>
    charactersCalled('unicode', name, { isOut: false, ignoreCase: false });

  /**
   * Every character is of one script and of one category. Should a newer Node know a script that
   * `SCRIPTS` does not have, its characters are of none here and this says which they are.
   */
  it.each([
    ['script', SCRIPTS, (name: string) => `\\p{Script=${name}}`, '\\p{Script=Unknown}'],
    ['category', [...CATEGORIES, 'Cs'], (name: string) => `\\p{${name}}`, '\\p{Cn}'],
  ] as const)(
    'have in each %s the characters that JavaScript has in it',
    (_, names, classOf, rest) => {
      const known = names.filter((name) => those(name) !== null);
      const owner = new Uint8Array(LAST_CODE + 1);
      const wrong: string[] = [];
      for (const [i, name] of known.entries()) {
        for (const [first, last] of those(name) ?? []) {
          for (let code = first; code <= last; code += 1) {
            if (owner[code] !== 0) wrong.push(`${code.toString(16)} is in two of them`);
            owner[code] = i + 1;
          }
        }
      }
      const tests = [rest, ...known.map(classOf)].map((one) => new RegExp(`^${one}$`, 'u'));
      for (let code = 0; code <= LAST_CODE && wrong.length < 10; code += 1) {
        const which = owner[code] ?? 0;
        if (tests[which]?.test(String.fromCodePoint(code))) continue;
        wrong.push(`${code.toString(16)} is not of ${known[which - 1] ?? 'none of them'}`);
      }
      expect(wrong).toEqual([]);
      expect(known.length).toBeGreaterThan(names.length - 20);
    },
  );

  it.each(['L', 'M', 'N', 'P', 'S', 'Z'])('have in %s the categories that begin so', (letter) => {
    const set = those(letter) ?? [];
    const isIn = new RegExp(`^\\p{${letter}}$`, 'u');
    let last = -1;
    for (const [first, end] of set) {
      expect(first).toBeGreaterThan(last + 1);
      expect(isIn.test(String.fromCodePoint(first)) && isIn.test(String.fromCodePoint(end))).toBe(
        true,
      );
      if (first > 0) expect(isIn.test(String.fromCodePoint(first - 1))).toBe(false);
      if (end < LAST_CODE) expect(isIn.test(String.fromCodePoint(end + 1))).toBe(false);
      last = end;
    }
    const two = CATEGORIES.filter((name) => name.startsWith(letter));
    const sizeOf = (ranges: ReadonlyArray<readonly [number, number]>) =>
      ranges.reduce((sum, [first, end]) => sum + end - first + 1, 0);
    expect(sizeOf(set)).toBe(two.reduce((sum, name) => sum + sizeOf(those(name) ?? []), 0));
  });

  it('are what RE2 has for `C` and for `Any`', () => {
    expect(those('Any')).toEqual([[0, LAST_CODE]]);
    const control = compileRegex('^\\pC$', PLAIN);
    const other = re2('^\\pC$', PLAIN);
    for (const text of ['\u0007', '\u00ad', '\ue000', '\u{f0000}', '\u0378', 'a', ' ']) {
      expect([text, control.test(text)]).toEqual([text, other.test(text)]);
    }
    expect(control.test('\ud800')).toBe(true);
  });

  it('take every name that RE2 has for a script', () => {
    const inBoth = SCRIPTS.filter((name) => isRe2(`\\p{${name}}`, PLAIN));
    expect(inBoth.length).toBeGreaterThan(150);
    expect(inBoth.filter((name) => refusal(`\\p{${name}}`) !== null)).toEqual([]);
  });

  /**
   * Each name took a pass over all of Unicode, 45 ms, and an expression can name hundreds of them:
   * one of 2,000 characters held the server for 3.6 s. Now one pass says it for all.
   */
  it('are read once for all the names, and not once for each', () => {
    const names = ['Adlam', 'Ahom', 'Avestan', 'Bamum', 'Batak', 'Carian', 'Cham', 'Dogra'];
    const real = Object.getOwnPropertyDescriptor(RegExp.prototype, 'test');
    const test = real?.value as (this: RegExp, text: string) => boolean;
    let asked = 0;
    RegExp.prototype.test = function counted(this: RegExp, text: string): boolean {
      asked += 1;
      return test.call(this, text);
    };
    try {
      compileRegex(names.map((name) => `\\p{${name}}`).join('|'), PLAIN);
    } finally {
      if (real) Object.defineProperty(RegExp.prototype, 'test', real);
    }
    expect(asked).toBeLessThan(100_000);
  });
});

describe('next to RE2', () => {
  /** That both say the same of some texts; how many of them matched. */
  function compare({ pattern, flags }: Written, texts: readonly string[]): number {
    const regex = compileRegex(pattern, flags);
    const other = re2(pattern, flags);
    let matched = 0;
    for (const text of texts) {
      const what = JSON.stringify([pattern, flags, text]);
      const isIn = regex.test(text);
      expect([what, isIn]).toEqual([what, other.test(text)]);
      const span = regex.find(text);
      expect([what, span !== null]).toEqual([what, isIn]);
      if (span === null) continue;
      matched += 1;
      const found = other.exec(text);
      const before = [...text].slice(0, found?.index).join('');
      expect([what, span[0]]).toEqual([what, before.length]);
    }
    return matched;
  }

  it('says the same of expressions and texts made at random', () => {
    const { pick, next, some } = randomFrom(Number(process.env['REGEX_SEED'] ?? 20261224));
    const ATOMS = [
      ...[
        'a',
        'b',
        'x',
        'K',
        's',
        '0',
        ' ',
        '.',
        '\\w',
        '\\W',
        '\\d',
        '\\s',
        '\\S',
        '[ab]',
        '[^a]',
      ],
      ...[
        '[a-c0-9]',
        '[^\\w]',
        '[^\\s"]',
        '[-/–]',
        '[^–]',
        '\\.',
        '\\\\',
        '\\x61',
        'é',
        'σ',
        '[à-ý]',
      ],
      ...['\\n', '{', '[]a]', '[😀-😎]', '\\p{Lu}', '[[:alpha:]]', '\\Qa.\\E', '_'],
    ];
    const PLACES = ['^', '$', '\\b', '\\A', '\\z', '(?i)', '(?s)', '(?m)', '(?-i)'];
    const TIMES = ['*', '+', '?', '*?', '{2}', '{0,2}', '{1,3}', '{2,}', '{3,7}', '{0}'];
    const LETTERS = [
      ...['a', 'b', 'c', 'A', 'x', 'k', 'K', '\u212a', 's', 'ſ', '0', ' ', '\n', '.', '\\', '"'],
      ...['-', '–', 'é', 'É', 'ς', 'Σ', '漢', '😀', '_', ']', '{', 'ab', 'a.'],
    ];
    const sequence = (depth: number): string => [one(depth), ...some(3, () => one(depth))].join('');
    const one = (depth: number): string => {
      const kind = next(20);
      if (kind === 0) return pick(PLACES);
      const isGroup = kind < 5 && depth < 3;
      const options = [sequence, ...some(2, () => sequence)];
      const body = isGroup
        ? `${pick(['(', '(?:', '(?i:'])}${options.map((make) => make(depth + 1)).join('|')})`
        : pick(ATOMS);
      return next(2) === 0 ? body : body + pick(TIMES);
    };
    let matched = 0;
    for (let i = 0; i < 400; i += 1) {
      const expression = { pattern: sequence(0), flags: flagsOf(pick(['', 'i', 'm', 'is'])) };
      const letters = [pick(LETTERS), ...some(5, () => pick(LETTERS))];
      const texts = Array.from({ length: 10 }, () => some(14, () => pick(letters)).join(''));
      matched += compare(expression, texts);
    }
    expect(matched).toBeGreaterThan(1_000);
    expect(matched).toBeLessThan(3_900);
  }, 60_000);

  it('says the same of the expressions of the rules', () => {
    expect(ofTheRules.length).toBeGreaterThan(100);
    const matched = ofTheRules.map((expression, i) => {
      // As short as it can be to match now and then, for RE2 takes its time with the long ones.
      const texts = Array.from({ length: 30 }, (_, seed) =>
        hostileText(expression.pattern, i + seed * 1_000).slice(0, 20 * (seed + 1)),
      );
      return compare(expression, texts);
    });
    expect(matched.filter((count) => count > 0).length).toBeGreaterThan(30);
  }, 60_000);
});

describe('what an expression asks for', () => {
  it('is little for those of the rules, together too', () => {
    const sums = byRule.map((expressions) =>
      expressions.reduce((sum, { pattern, flags }) => sum + regexWork(pattern, flags), 0),
    );
    expect(Math.max(...sums)).toBeLessThan(MOST_REGEX_WORK / 10);
  });

  it('keeps little in memory for those of the rules, together too', () => {
    const sums = byRule.map((expressions) =>
      expressions.reduce((sum, { pattern, flags }) => sum + regexCost(pattern, flags).size, 0),
    );
    expect(Math.max(...sums)).toBeLessThan(MOST_REGEX_SIZE / 10);
  });

  /** Characters that are not next to each other: each is a range of its own in every table. */
  const scattered = (length: number) =>
    `[${Array.from({ length }, (_, i) => String.fromCodePoint(0x4e00 + 2 * i)).join('')}]`;

  it('is too much when it would keep megabytes, whatever it asks for each character', () => {
    // 2.7 MB of tables for a class of 25,000, with a work of 9. A rule fits two of them.
    expect(refusal(scattered(24_989))?.[0]).toBe('regex:too-much');
    expect(regexCost(scattered(24_989), PLAIN)).toEqual({
      work: Number.POSITIVE_INFINITY,
      size: Number.POSITIVE_INFINITY,
    });
    // Every letter a thousand times, without a care for the case, is taken as it was.
    expect(regexCost('\\pL{1000}', flagsOf('i')).size).toBeLessThan(MOST_REGEX_SIZE);
    expect(regexCost('a(b', PLAIN)).toEqual({ work: 0, size: 0 });
  });

  it('does not remember without end what it compiled', () => {
    // A thousand were remembered, whatever they kept: 2.7 GB of the biggest ones.
    const big = (i: number) => `${scattered(6_000)}${i}`;
    const first = compileRegex(big(0), PLAIN);
    expect(compileRegex(big(0), PLAIN)).toBe(first);
    for (let i = 1; i <= 60; i += 1) compileRegex(big(i), PLAIN);
    expect(compileRegex(big(0), PLAIN)).not.toBe(first);
    expect(compileRegex(big(0), PLAIN).test('x丂0')).toBe(true);
  });

  it('is little too for what counts for long, which RE2 takes seconds for', () => {
    for (const pattern of ['a.{1,200}x', '.{1,1000}x', '\\W?\\S{0,80}X', '(\\w+ ){1,1000}x']) {
      expect(regexWork(pattern, PLAIN)).toBeLessThan(MOST_REGEX_WORK / 5);
    }
  });

  it.each([
    ['(?:.{0,999}a?){1}'.repeat(12)],
    ['(a?b?c?d?){1,250}'],
    ['a?'.repeat(400)],
    ['\\b'.repeat(20_000)],
    ['漢'.repeat(20_000)],
    ['(?:' + '\\b'.repeat(900) + '){1000}'],
  ])('is too much when nobody would write it: %.20s', (pattern) => {
    expect(regexWork(pattern, PLAIN)).toBe(Number.POSITIVE_INFINITY);
    expect(refusal(pattern)).toEqual(['regex:too-much', pattern.slice(0, 200)]);
  });

  it('ends with parentheses without end', () => {
    const inside = (depth: number) => `${'('.repeat(depth)}a${')'.repeat(depth)}`;
    expect(compileRegex(inside(100), PLAIN).test('a')).toBe(true);
    expect(refusal(inside(101))?.[0]).toBe('regex:not-re2');
    expect(refusal('('.repeat(60_000))?.[0]).toBe('regex:not-re2');
  });

  /**
   * RE2 took a second with the worst line that was found for one of these, and 24 with one for
   * `.{1,1000}x`. All of them with ten lines each are done here in less than that.
   */
  it('is the same for any text, so nobody can write a line that keeps the server busy', () => {
    const more = ['a.{1,200}x', '.{1,1000}x', '\\W?\\S{0,80}X'].map((pattern) => ({
      pattern,
      flags: PLAIN,
    }));
    for (const { pattern, flags } of [...ofTheRules, ...more]) {
      const regex = compileRegex(pattern, flags);
      for (let seed = 1; seed <= 10; seed += 1) {
        const text = hostileText(pattern, seed);
        expect(text).toHaveLength(MAX_MATCH_LENGTH);
        regex.test(text);
        regex.find(text);
      }
    }
  }, 20_000);
});
