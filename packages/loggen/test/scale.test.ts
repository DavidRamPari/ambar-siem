import { describe, expect, it } from 'vitest';
import { generate } from '../src/generate.js';
import { atSite, deliveries, type Delivery, type ScaleOptions } from '../src/scale.js';

const HOUR_MS = 60 * 60 * 1000;
const START_MS = Date.parse('2026-10-20T00:00:00Z');
const run = (options: Partial<ScaleOptions>): Delivery[] => [
  ...deliveries({ seed: 42, days: 1, sites: 1, startMs: START_MS, ...options }),
];
const lineCount = (list: readonly Delivery[]) => list.reduce((sum, d) => sum + d.lines.length, 0);

describe('atSite', () => {
  it('gives a site its own host names and internal network, in text of the same length', () => {
    const line = '2026-10-20T10:00:00 web-01 sshd[1]: from 10.20.0.5 on WS-0142$ to 110.20.0.5';
    expect(atSite(line, 3)).toBe(
      '2026-10-20T10:00:00 web-31 sshd[1]: from 10.23.0.5 on WS-3142$ to 110.20.0.5',
    );
    expect(atSite(line, 0)).toBe(line);
  });
});

describe('deliveries', () => {
  const oneSite = run({});

  it('hands over every line of the day, one file and hour at a time, hour by hour', () => {
    const { lines } = generate({ seed: 42, days: 1, startMs: START_MS, small: false });
    expect(lineCount(oneSite)).toBe(lines.length);
    expect(new Set(oneSite.flatMap((d) => d.lines))).toEqual(new Set(lines.map((l) => l.text)));

    const hours = oneSite.map((d) => d.hourMs);
    expect(hours).toEqual([...hours].sort((a, b) => a - b));
    expect(hours.every((hour) => hour % HOUR_MS === 0)).toBe(true);
    const keys = oneSite.map((d) => `${d.hourMs}/${d.host}/${d.source}`);
    expect(new Set(keys).size).toBe(keys.length);
  });

  it('is the same run for the same options', () => {
    expect(run({})).toEqual(oneSite);
  });

  it('adds the hosts of each site and writes new lines every day', () => {
    const two = run({ days: 2, sites: 2 });
    expect(new Set(two.map((d) => d.host)).size).toBe(14);
    expect(two.some((d) => d.host === 'web-11')).toBe(true);
    const lines = two.flatMap((d) => d.lines);
    // Two access log lines of the same second can be equal; a repeated day would halve it.
    expect(new Set(lines).size / lines.length).toBeGreaterThan(0.99);
    expect(two.at(-1)?.hourMs).toBe(START_MS + 47 * HOUR_MS);
  });

  it.each([
    [{ days: 0 }, 'days'],
    [{ sites: 11 }, 'sites'],
    [{ startMs: START_MS + 1 }, 'whole hour'],
    [{ seed: 0xffffffff }, 'seed'],
  ])('refuses %j', (options, message) => {
    expect(() => run(options)).toThrow(message);
  });
});
