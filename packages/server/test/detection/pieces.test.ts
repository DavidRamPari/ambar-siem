import { describe, expect, it } from 'vitest';
import { applyWindash, lowerTokens, parseSigmaString } from '../../src/detection/sigma/pattern.js';
import { piecesOfPattern, piecesOfRegex } from '../../src/detection/sigma/pieces.js';
import { compileRegex, type RegexFlags } from '../../src/detection/sigma/regex.js';

const NO_FLAGS = { ignoreCase: false, multiline: false, dotAll: false };
const IGNORE_CASE = { ...NO_FLAGS, ignoreCase: true };

describe('piecesOfPattern', () => {
  const pieces = (text: string) => piecesOfPattern(lowerTokens(parseSigmaString(text)), false);

  it('takes the longest text between the wildcards', () => {
    expect(pieces('Trojan*FOUND')).toEqual(['trojan']);
    expect(pieces('*/config/keystore/*.js*')).toEqual(['/config/keystore/']);
    expect(pieces('a?b*cd*')).toBeNull();
    expect(pieces('*')).toBeNull();
  });

  it('does not join what is on both sides of a dash of |windash', () => {
    expect(piecesOfPattern(applyWindash(parseSigmaString(' -enc ')), false)).toEqual(['enc ']);
  });

  it('gives none for a |cased text that lower-casing could change', () => {
    expect(piecesOfPattern(parseSigmaString('*ABC*de'), true)).toEqual(['abc']);
    expect(piecesOfPattern(parseSigmaString('*ΣΑΣ*'), true)).toBeNull();
  });
});

describe('piecesOfRegex', () => {
  const piecesOf = (pattern: string, flags: RegexFlags) =>
    piecesOfRegex(compileRegex(pattern, flags).tree);

  it.each<[string, readonly string[] | null]>([
    ['ping\\s+-n.{6,64}echo EEEE\\s?>\\s?', ['echo eeee']],
    ['\\\\AppData\\\\Local\\\\Temp\\\\dat[0-9A-Z]{4}\\.tmp', ['\\appdata\\local\\temp\\dat']],
    ['/mail/tmp/[a-zA-Z0-9]{3}[0-9]{3}\\.tar\\.gz', ['/mail/tmp/']],
    // One of several: a piece of each, or nothing.
    ['(foo|bar)+', ['foo', 'bar']],
    ['(foo|b.r)', null],
    ['foo|barbar', ['foo', 'barbar']],
    ['(?:foo|bar)barbar', ['barbar']],
    // What may be missing is not asked for, nor joined with what is next to it.
    ['abcd?efg', ['abc']],
    ['abcd*efg', ['abc']],
    ['abcd{0,3}ef', ['abc']],
    ['abc(defgh)?', ['abc']],
    ['abcd+efg', ['abcd']],
    ['abcd{2,}', ['abcd']],
    // A brace that repeats nothing is a brace.
    ['${env:', ['${env:'.slice(1)]],
    ['a{,3}b', ['a{,3}b']],
    // Classes, their first bracket and their names.
    ['[^]abc]defg', ['defg']],
    ['[[:alpha:]\\]x]defg', ['defg']],
    ['\\p{Greek}abc\\pLde', ['abc']],
    ['^abc$', ['abc']],
    ['(?P<name>abcd)', ['abcd']],
    ['(?<name>abcd)', ['abcd']],
    ['[a-f0-9]{64}', null],
    ['', null],
    // However a character is written.
    ['\\x41bc\\u{64}ef', ['abcdef']],
    ['\\Qa.b.c\\Edef', ['a.b.cdef']],
    ['[Rr][Uu][Nn]dll\\.', ['rundll.']],
    ['abc[dé]efg', ['abc']],
  ])('%s', (pattern, expected) => {
    expect(piecesOf(pattern, NO_FLAGS)).toEqual(expected);
  });

  it('leaves out the s when case does not matter, for ſ is one of them', () => {
    expect(compileRegex('shutdown', IGNORE_CASE).test('\u017fhutdown')).toBe(true);
    expect('\u017fhutdown'.toLowerCase().includes('shutdown')).toBe(false);
    expect(piecesOf('shutdown', IGNORE_CASE)).toEqual(['hutdown']);
    expect(piecesOf('(?i)shutdown', NO_FLAGS)).toEqual(['hutdown']);
    expect(piecesOf('(?si:shutdown)', NO_FLAGS)).toEqual(['hutdown']);
    expect(piecesOf('shutdown', NO_FLAGS)).toEqual(['shutdown']);
    // The lower case of the kelvin sign is a k.
    expect(compileRegex('kelvin', IGNORE_CASE).test('\u212aelvin')).toBe(true);
    expect('\u212aelvin'.toLowerCase()).toBe('kelvin');
    expect(piecesOf('kelvin', IGNORE_CASE)).toEqual(['kelvin']);
  });

  it('gives texts that are in whatever the expression matches', () => {
    let state = Number(process.env['PIECES_SEED'] ?? 20261223);
    const next = (below: number) => {
      state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff;
      return (state >> 8) % below;
    };
    const pick = <T>(list: readonly T[]): T => list[next(list.length)] as T;
    const ATOMS: ReadonlyArray<readonly [pattern: string, texts: readonly string[]]> = [
      ...['a', 'B', 'c', 's', 'S', 'k', '-', '/', ' ', '{', '}'].map(
        (c) => [c, [c]] as [string, string[]],
      ),
      ['\\.', ['.']],
      ['\\\\', ['\\']],
      ['\\(', ['(']],
      ['\\|', ['|']],
      ['é', ['é']],
      ['.', ['a', 'z', '|']],
      ['\\d', ['0', '7']],
      ['\\s', [' ', '\t']],
      ['[ab]', ['a', 'b']],
      ['[^)\\]]', ['a', '(', 'é']],
      ['[]|]', [']', '|']],
      ['\\b', ['']],
    ];
    /** An expression and a text that it matches, made together. */
    const make = (depth: number): [string, string] => {
      let pattern = '';
      let text = '';
      for (let i = 1 + next(6); i > 0; i -= 1) {
        if (next(3) === 0) {
          const word = pick(['cmd', 'Kis', 'xSyz', 'a/b-c', 'No']);
          pattern += word;
          text += word;
        }
        const nested = depth > 0 && next(4) === 0;
        let one: [string, () => string];
        if (nested) {
          const options = Array.from({ length: 1 + next(3) }, () => make(depth - 1));
          const chosen = pick(options)[1];
          const open = pick(['(', '(?:', '(?P<n' + String(state) + '>']);
          one = [`${open}${options.map(([p]) => p).join('|')})`, () => chosen];
        } else {
          const [atom, texts] = pick(ATOMS);
          one = [atom, () => pick(texts)];
        }
        const [suffix, least, most] = pick([
          ['', 1, 1],
          ['', 1, 1],
          ['', 1, 1],
          ['?', 0, 1],
          ['*', 0, 3],
          ['+', 1, 3],
          ['{2}', 2, 2],
          ['{1,3}?', 1, 3],
          ['{0,2}', 0, 2],
        ] as const);
        // Nothing can be repeated of a place, and a brace after a brace would be read with it.
        const plain = one[0] === '\\b' || one[0] === '{' || one[0] === '}';
        pattern += plain ? one[0] : one[0] + suffix;
        const times = plain ? 1 : least + next(most - least + 1);
        for (let t = 0; t < times; t += 1) text += one[1]();
      }
      return [pattern, text];
    };
    let matched = 0;
    let known = 0;
    for (let round = 0; round < 2_000; round += 1) {
      const [pattern, text] = make(2);
      const ignoreCase = next(2) === 0;
      const flags = ignoreCase ? IGNORE_CASE : NO_FLAGS;
      const pieces = piecesOf(pattern, flags);
      const re = compileRegex(pattern, flags);
      // In capitals, with the two letters beyond ASCII that are an s and a k.
      const value = ignoreCase
        ? text.toUpperCase().replaceAll('S', '\u017f').replaceAll('K', '\u212a')
        : text;
      for (const tried of [text, value, `x${text}y`]) {
        if (!re.test(tried)) continue;
        matched += 1;
        if (pieces === null) continue;
        known += 1;
        const lower = tried.toLowerCase();
        expect(
          pieces.some((piece) => lower.includes(piece)),
          `${pattern} matches ${JSON.stringify(tried)}: ${JSON.stringify(pieces)}`,
        ).toBe(true);
      }
    }
    // Most of the texts match (a place can fail), and many of the expressions say something.
    expect(matched).toBeGreaterThan(3_000);
    expect(known).toBeGreaterThan(1_000);
  });
});
