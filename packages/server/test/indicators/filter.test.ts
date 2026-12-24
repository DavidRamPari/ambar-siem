/** Whether a value may be in a list, from memory (S27, ARCHITECTURE §5.13). */
import { describe, expect, it } from 'vitest';
import { IndicatorFilter } from '../../src/indicators/filter.js';
import { candidatesOf } from '../../src/indicators/matcher.js';

const filterOf = (...values: Array<[kind: 'address' | 'domain' | 'file', value: string]>) => {
  const filter = new IndicatorFilter(values.length);
  for (const [kind, value] of values) filter.add({ kind, value });
  return filter;
};

/** The same numbers in every run. */
function randomNumbers(seed: number): (below: number) => number {
  let state = seed;
  return (below) => {
    state = (Math.imul(state, 1_103_515_245) + 12_345) & 0x7fffffff;
    return Math.floor((state / 0x80000000) * below);
  };
}

describe('the filter', () => {
  it('knows an address and the networks that it is in, the narrowest first', () => {
    const filter = filterOf(
      ['address', '81.2.69.142'],
      ['address', '81.2.69.0/24'],
      ['address', '81.0.0.0/8'],
      ['address', '2a02:6b8::/32'],
    );
    expect(filter.networksOf('81.2.69.142')).toEqual([32, 24, 8]);
    expect(filter.networksOf('81.2.69.1')).toEqual([24, 8]);
    expect(filter.networksOf('81.3.0.1')).toEqual([8]);
    expect(filter.networksOf('82.2.69.142')).toEqual([]);
    expect(filter.networksOf('2a02:6b8:ffff::1')).toEqual([32]);
    expect(filter.networksOf('2a02:6b9::1')).toEqual([]);
    expect(filter.networksOf('not an address')).toEqual([]);
  });

  it('knows a name and those that are under it, and nothing that only ends the same', () => {
    const filter = filterOf(['domain', 'evil.example'], ['domain', 'c2.evil.example']);
    expect(filter.domainsOf('evil.example')).toEqual(['evil.example']);
    expect(filter.domainsOf('a.c2.evil.example')).toEqual(['c2.evil.example', 'evil.example']);
    expect(filter.domainsOf('notevil.example')).toEqual([]);
    expect(filter.domainsOf('evil.example.com')).toEqual([]);
    expect(filter.domainsOf('example')).toEqual([]);
    expect(filter.domainsOf('')).toEqual([]);
  });

  it('does not take one kind for another', () => {
    const hash = 'ab'.repeat(16);
    const filter = filterOf(['file', hash]);
    expect(filter.hasFile(hash)).toBe(true);
    expect(filter.hasFile('cd'.repeat(16))).toBe(false);
    expect(filter.domainsOf(hash)).toEqual([]);
  });

  it('has every one that was added, also when they are more than were expected', () => {
    const random = randomNumbers(27);
    const part = () => random(256);
    const addresses = Array.from(
      { length: 20_000 },
      () => `${1 + random(220)}.${part()}.${part()}.${part()}`,
    );
    const names = Array.from(
      { length: 20_000 },
      (_, n) => `${random(1e9).toString(36)}-${n}.example`,
    );
    const filter = new IndicatorFilter(10);
    for (const value of addresses) filter.add({ kind: 'address', value });
    for (const value of names) filter.add({ kind: 'domain', value });
    expect(filter.size).toBe(new Set(addresses).size + names.length);
    expect(addresses.every((address) => filter.networksOf(address).includes(32))).toBe(true);
    expect(names.every((name) => filter.domainsOf(name).length === 1)).toBe(true);
    // And of as many that were not, none: two of 64 bits would have to be the same.
    const others = Array.from({ length: 20_000 }, (_, n) => `other-${n}.invalid`);
    expect(others.some((name) => filter.domainsOf(name).length > 0)).toBe(false);
  });

  it('takes 16 MB for a million, and says nothing of who has none', () => {
    expect(new IndicatorFilter(1_000_000).bytes).toBe(16 * 1024 * 1024);
    expect(candidatesOf(new IndicatorFilter(), { fields: {}, srcIp: '81.2.69.142' })).toEqual([]);
  });

  it('takes a name of the longest that there can be as quickly as any', () => {
    const filter = filterOf(['domain', 'evil.example']);
    const long = `${'a.'.repeat(120)}evil.example`;
    expect(filter.domainsOf(long)).toEqual(['evil.example']);
  });
});
