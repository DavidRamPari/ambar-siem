import { describe, expect, it, vi } from 'vitest';
import {
  compileExpression,
  memoryApart,
  memoryRestarts,
  TooMuchError,
  type Expression,
} from '../../src/detection/sigma/re2.js';

/** Letters at random, the same ones for the same seed. */
function word(length: number, seed: number): string {
  let state = seed;
  return Array.from({ length }, () => {
    state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff;
    return 'abcdefghij'.charAt((state >> 8) % 10);
  }).join('');
}

/** Compiles long expressions, each of which takes a tenth of the memory or so, and uses them. */
function longExpressions(count: number, from: number): Array<[string, Expression]> {
  return Array.from({ length: count }, (_, i) => {
    const text = word(6000, from + i);
    const expression = compileExpression(`${text}$`, 'u');
    expect(expression.use((re) => re.test(`zz${text}`))).toBe(true);
    return [text, expression];
  });
}

describe('the memory of RE2', () => {
  it('starts again when it is full, and every expression goes on', () => {
    // The module writes in the standard error output that it has no more.
    const said = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const first = compileExpression('whoami|ipconfig', 'ui');
    const long = longExpressions(20, 1);
    expect(memoryRestarts()).toBeGreaterThan(0);
    for (const [text, expression] of long) {
      expect(expression.use((re) => re.test(`zz${text}`))).toBe(true);
      expect(expression.use((re) => re.test(`zz${text}k`))).toBe(false);
    }
    expect(first.use((re) => re.test('C:\\Windows\\WHOAMI.exe'))).toBe(true);
    expect(said).toHaveBeenCalled();
    said.mockRestore();
  }, 60_000);

  it('says what RE2 does not take, without starting again', () => {
    const before = memoryRestarts();
    expect(() => compileExpression('(?=a)b', 'u')).toThrow(SyntaxError);
    expect(() => compileExpression('(a)\\1', 'u')).toThrow(SyntaxError);
    expect(memoryRestarts()).toBe(before);
  });

  it('takes any text', () => {
    const before = memoryRestarts();
    const expression = compileExpression('a.*b', 'u');
    expect(expression.use((re) => re.test('a\0b'))).toBe(true);
    expect(expression.use((re) => re.test('\ud800 a, \udc00 b'))).toBe(true);
    expect(expression.use((re) => re.test('😀'.repeat(4096)))).toBe(false);
    expect(memoryRestarts()).toBe(before);
  });
});

describe('a memory apart', () => {
  it('leaves the one of the rules as it was, even when it is filled', () => {
    const said = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const before = memoryRestarts();
    const apart = memoryApart();
    expect(apart.taken()).toBe(0);
    apart.run(() => longExpressions(1, 100));
    const one = apart.taken();
    expect(one).toBeGreaterThan(1024 * 1024);
    apart.run(() => longExpressions(1, 200));
    expect(apart.taken()).toBeGreaterThan(one);
    apart.run(() => longExpressions(15, 300));
    expect(apart.taken()).toBe(Number.POSITIVE_INFINITY);
    expect(memoryRestarts()).toBe(before);
    said.mockRestore();
  }, 60_000);

  it('takes no expression that goes over its limits', () => {
    const bytes = 512 * 1024;
    const apart = memoryApart({ bytes, ms: 60_000 });
    const small = apart.run(() => compileExpression('whoami', 'u'));
    expect(() => apart.run(() => longExpressions(1, 400))).toThrow(TooMuchError);
    expect(apart.run(() => small.use((re) => re.test('x whoami')))).toBe(true);
    // What RE2 does not take is said as in any other memory.
    expect(() => apart.run(() => compileExpression('(', 'u'))).toThrow(SyntaxError);
    // One that takes long and leaves nothing behind.
    const quick = memoryApart({ bytes, ms: 1 });
    expect(() => quick.run(() => compileExpression('\\w{1,900}x', 'u'))).toThrow(TooMuchError);
  });

  it('is left when something fails in it', () => {
    const apart = memoryApart();
    expect(() => apart.run(() => compileExpression('(', 'u'))).toThrow(SyntaxError);
    const expression = compileExpression('only-outside', 'u');
    expect(compileExpression('only-outside', 'u')).toBe(expression);
    expect(apart.run(() => compileExpression('only-outside', 'u'))).not.toBe(expression);
  });
});
