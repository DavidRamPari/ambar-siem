/** What the events of a rule say (S21, `saidByDetection`): what PostgreSQL may look for. */
import { describe, expect, it } from 'vitest';
import { saidByDetection } from '../../src/detection/sigma/compile.js';
import type { Said } from '../../src/detection/sigma/modifiers.js';

/** `a & (b | c*)`: a pattern as it is written in a rule, `~` for a dash of any kind. */
function written(said: Said | null): string | null {
  if (said === null) return null;
  if (said.kind !== 'like') {
    const parts = said.parts.map((part) =>
      part.kind === 'like' ? written(part) : `(${written(part) ?? ''})`,
    );
    return parts.join(said.kind === 'and' ? ' & ' : ' | ');
  }
  return said.pattern
    .map((token) => {
      if (token.kind === 'text') return token.text;
      return token.kind === 'any' ? '*' : token.kind === 'one' ? '?' : '~';
    })
    .join('');
}
const said = (detection: Record<string, unknown>) => written(saidByDetection(detection));
const ofSelection = (selection: unknown) => said({ selection, condition: 'selection' });

describe('what the events of a rule say', () => {
  it('is every field of a selection, and one of the values of each', () => {
    expect(ofSelection({ Image: 'C:\\a.exe', EventID: 1 })).toBe('C:\\a.exe & 1');
    expect(ofSelection({ EventID: [4624, 4625], LogonType: 10 })).toBe('(4624 | 4625) & 10');
    expect(ofSelection({ 'CommandLine|contains|all': ['-enc', 'x y'] })).toBe('*-enc* & *x y*');
    expect(ofSelection({ 'Image|endswith': '\\cmd.exe', 'User|startswith': 'NT' })).toBe(
      '*\\cmd.exe & NT*',
    );
  });

  it('is one of the maps of a list, and one of its keywords', () => {
    expect(ofSelection([{ a: 'x', b: 'y' }, { c: 'z' }])).toBe('(x & y) | z');
    expect(ofSelection(['Failed password', 'root*'])).toBe('*Failed password* | *root*');
  });

  it('follows the condition, and what must not be there says nothing', () => {
    const parts = { one: { a: 'x' }, two: { b: 'y' }, filter: { c: 'z' } };
    const of = (condition: string | string[]) => said({ ...parts, condition });
    expect(of('one and two and not filter')).toBe('x & y');
    expect(of('one or two')).toBe('x | y');
    expect(of('(one or two) and filter')).toBe('(x | y) & z');
    expect(of('1 of them')).toBe('x | y | z');
    expect(of('all of them')).toBe('x & y & z');
    expect(of(['one', 'two'])).toBe('x | y');
    expect(of('not filter')).toBeNull();
    // Whatever it says, an event that has no `c: z` matches.
    expect(of('one or not filter')).toBeNull();
  });

  it('is unknown for what is not a text, and then of a list', () => {
    expect(ofSelection({ 'a|re': '^x+$' })).toBeNull();
    expect(ofSelection({ 'a|cidr': '10.0.0.0/8' })).toBeNull();
    expect(ofSelection({ 'a|gte': 500 })).toBeNull();
    expect(ofSelection({ 'a|exists': true })).toBeNull();
    expect(ofSelection({ 'a|fieldref': 'b' })).toBeNull();
    expect(ofSelection({ a: null })).toBeNull();
    // The others of the same selection are still there; those of the same list are not enough.
    expect(ofSelection({ 'a|re': '^x+$', b: 'y' })).toBe('y');
    expect(ofSelection({ a: ['x', null] })).toBeNull();
  });

  it('is what a modifier makes of a value', () => {
    expect(ofSelection({ 'a|windash|contains': '-f x' })).toBe('*~f x*');
    const base64 = ofSelection({ 'a|base64offset|contains': 'http://' })?.split(' | ');
    expect(base64).toHaveLength(3);
    expect(base64?.[0]).toBe('*aHR0cDovL*');
    // The bytes of UTF-16 are no text that an event says.
    expect(ofSelection({ 'a|wide|base64offset|contains': 'http://' })).not.toBeNull();
    expect(ofSelection({ 'a|cased': 'AbC' })).toBe('AbC');
  });
});
