import { describe, expect, it } from 'vitest';
import { distance, suggest } from '../../src/detection/suggest.js';

describe('distance', () => {
  it('counts the letters to change, to add, to remove and to swap', () => {
    expect(distance('contains', 'contains')).toBe(0);
    expect(distance('contain', 'contains')).toBe(1);
    expect(distance('conttains', 'contains')).toBe(1);
    expect(distance('cantains', 'contains')).toBe(1);
    expect(distance('cnotains', 'contains')).toBe(1);
    expect(distance('', 'abc')).toBe(3);
    expect(distance('abc', '')).toBe(3);
    expect(distance('kitten', 'sitting')).toBe(3);
  });

  it('is the same both ways', () => {
    for (const [a, b] of [
      ['Image', 'ParentImage'],
      ['selection', 'selecton'],
      ['CommandLine', 'CommnadLine'],
    ] as const) {
      expect(distance(a, b)).toBe(distance(b, a));
    }
  });
});

describe('suggest', () => {
  const fields = ['Image', 'ParentImage', 'CommandLine', 'DestinationIp'];

  it('gives the closest word, whatever its case', () => {
    expect(suggest('comandline', fields)).toBe('CommandLine');
    expect(suggest('Imgae', fields)).toBe('Image');
    expect(suggest('IMAGE', fields)).toBe('Image');
  });

  it('gives none when none is close', () => {
    expect(suggest('DestinationPort', fields)).toBeNull();
    expect(suggest('User', fields)).toBeNull();
    expect(suggest('', fields)).toBeNull();
    expect(suggest('x', ['ab'])).toBeNull();
    expect(suggest('a'.repeat(101), ['a'.repeat(100)])).toBeNull();
  });

  it('gives the first of those that are as close', () => {
    expect(suggest('param3', ['param1', 'param2'])).toBe('param1');
  });
});
