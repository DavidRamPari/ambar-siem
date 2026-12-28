/** The parts that correlations are made of since S24: percentiles, the agenda, saved windows. */
import { describe, expect, it } from 'vitest';
import { Agenda } from '../../src/detection/correlation/agenda.js';
import { SilenceState, WindowState } from '../../src/detection/correlation/closing.js';
import { windowsOf } from '../../src/detection/correlation/index.js';
import { KEPT_NUMBERS, numberOf, Numbers } from '../../src/detection/correlation/numbers.js';
import { MAX_KEPT } from '../../src/detection/correlation/settings.js';
import {
  makeRoom,
  MAX_GROUPS_PER_CORRELATION,
  type CorrelationMatch,
} from '../../src/detection/correlation/state.js';
import { MAX_STEPS, PARTS, TallyState } from '../../src/detection/correlation/tally.js';
import { correlationRule, ruleSetFrom, sigmaRule } from './helpers.js';

const RULE_ID = '47b3bbd4-1bf7-48cc-84ab-995362aaa75a';
const MINUTE = 60_000;

function windows(correlation: Record<string, unknown>) {
  const ruleSet = ruleSetFrom({
    'centinela/a.yml': sigmaRule({
      id: RULE_ID,
      detection: { s: { 'event.action': 'a' }, condition: 's' },
    }),
    'correlation/x.yml': correlationRule({
      name: 'x',
      correlation: { rules: [RULE_ID], 'group-by': ['user'], timespan: '10m', ...correlation },
    }),
  });
  const [compiled] = ruleSet.correlations;
  if (!compiled) throw new Error('the correlation was not compiled');
  return windowsOf(compiled);
}

const match = (time: number, user = 'ana', bytes = '1'): CorrelationMatch => ({
  ruleId: RULE_ID,
  time,
  value: (field) => ({ user, bytes })[field],
  events: [{ id: `${user} ${time}`, ts: new Date(time).toISOString(), time, host: 'h' }],
});

const KINDS: Array<[string, Record<string, unknown>]> = [
  ['a match', { type: 'event_count', condition: { gte: 500 } }],
  ['a sum', { type: 'value_sum', condition: { gte: 1e9, field: 'bytes' } }],
  ['a window', { type: 'value_percentile', condition: { gt: 5, percentile: 90, field: 'bytes' } }],
  ['a silence', { type: 'event_count', condition: { eq: 0 } }],
];

describe('the number that a field says', () => {
  it.each([
    ['12', 12],
    [' -0.5 ', -0.5],
    ['+3.', 3],
    ['.25', 0.25],
    ['1e3', 1000],
    ['007', 7],
    [`0.${'0'.repeat(300)}1`, 1e-301],
    [`9${'0'.repeat(500)}`, Number.MAX_SAFE_INTEGER],
    ['-1e999', -Number.MAX_SAFE_INTEGER],
  ])('%s is %d', (text, number) => {
    expect(numberOf(text)).toBe(number);
  });

  it.each([undefined, '', ' ', '-', '.', 'e5', '1e', '0x10', '1,5', '1 2', 'NaN', 'Infinity'])(
    '%s is none',
    (text) => {
      expect(numberOf(text)).toBeNull();
    },
  );

  it('is read once, however long the text that is not one (S18-S31 review)', () => {
    // As long as a field can be. Each of these took from 10 to 38 ms: the digits before a
    // dot that is not there were tried as two runs, cut at every place.
    const nines = (count: number) => '9'.repeat(count);
    const texts = [
      `${nines(8191)}x`,
      `${nines(4000)}.${nines(4190)}x`,
      `${nines(4000)}e${nines(4190)}x`,
      `-${nines(8190)}-`,
    ];
    const started = performance.now();
    for (let times = 0; times < 50; times += 1) {
      for (const text of texts) expect(numberOf(text)).toBeNull();
    }
    expect(performance.now() - started).toBeLessThan(500);
    expect(numberOf(nines(8192))).toBe(Number.MAX_SAFE_INTEGER);
    expect(numberOf(`${nines(4000)}.${nines(4191)}`)).toBe(Number.MAX_SAFE_INTEGER);
    expect(numberOf(`1.${nines(8000)}e-3`)).toBe(0.002);
  });
});

describe('percentiles', () => {
  const POINTS = [0, 1, 5, 25, 50, 75, 95, 99, 99.9, 100];
  /** Numbers in orders that are known to be hard, and one like the sizes of web responses. */
  const orders: Record<string, (i: number, n: number) => number> = {
    'going up': (i) => i,
    'going down': (i, n) => n - i,
    'from both ends': (i, n) => (i % 2 === 0 ? i : 2 * n - i),
    'mixed up': (i, n) => (i * 7_919) % n,
    'a few big ones': (i) => 1 / (1 - ((i * 0.618_033_988_75) % 1)),
    'all the same': () => 5,
  };

  it('are exact up to a thousand numbers', () => {
    const numbers = new Numbers();
    for (let i = KEPT_NUMBERS; i > 0; i -= 1) numbers.add(i);
    expect(numbers.percentile(0)).toBe(1);
    expect(numbers.percentile(50)).toBe(500.5);
    expect(numbers.percentile(90)).toBeCloseTo(900.1, 9);
    expect(numbers.percentile(100)).toBe(1000);
  });

  it.each(Object.keys(orders))('are within one percent of 200,000 numbers %s', (name) => {
    const count = 200_000;
    const all = Array.from({ length: count }, (_, i) => orders[name]?.(i, count) ?? 0);
    const numbers = new Numbers();
    for (const number of all) numbers.add(number);
    const sorted = all.toSorted((a, b) => a - b);
    for (const p of POINTS) {
      const place = (p / 100) * (count - 1);
      const low = sorted[Math.max(0, Math.floor(place - count / 100))] ?? NaN;
      const high = sorted[Math.min(count - 1, Math.ceil(place + count / 100))] ?? NaN;
      const answer = numbers.percentile(p);
      expect(answer, `percentile ${p}`).toBeGreaterThanOrEqual(low);
      expect(answer, `percentile ${p}`).toBeLessThanOrEqual(high);
    }
    const levels = numbers.export();
    expect(levels.flat().length).toBeLessThan(10 * KEPT_NUMBERS);
    expect(levels.reduce((sum, level, n) => sum + level.length * 2 ** n, 0)).toBe(count);
  });
});

describe('the agenda', () => {
  it('gives each one at its time, whatever moved meanwhile', () => {
    let state = 7;
    const random = (n: number) => {
      state = (state * 48_271) % 2_147_483_647;
      return state % n;
    };
    const times = new Map<string, number>();
    const agenda = new Agenda((name) => times.get(name) ?? Infinity);
    let now = 0;
    const taken: string[] = [];
    const first = () => [...times].sort(([a, at], [b, bt]) => at - bt || (a < b ? -1 : 1))[0];
    for (let step = 0; step < 20_000; step += 1) {
      const name = `n${random(200)}`;
      const what = random(10);
      if (what < 7) {
        times.set(name, now + random(1000));
        agenda.note(name);
      } else if (what < 8) {
        times.delete(name);
        // Told or not, it is not given any more.
        if (step % 2 === 0) agenda.forget(name);
      } else {
        const expected = first();
        expect(agenda.next).toBe(expected?.[1] ?? Infinity);
        expect(agenda.take()).toBe(expected?.[0]);
        if (expected) {
          times.delete(expected[0]);
          now = Math.max(now, expected[1]);
          taken.push(expected[0]);
        }
      }
    }
    expect(taken.length).toBeGreaterThan(3000);
    agenda.clear();
    expect(agenda.next).toBe(Infinity);
    expect(agenda.take()).toBeUndefined();
  });

  it('keeps few notes more than the ones it was not told to forget (S18-S31 review)', () => {
    const times = new Map<string, number>();
    const agenda = new Agenda((name) => times.get(name) ?? Infinity);
    const name = (i: number) => `n${String(i).padStart(6, '0')}`;
    // A hundred at a time, each before the others and all at the same time.
    for (let i = 500_000; i > 0; i -= 1) {
      times.set(name(i), 10);
      agenda.note(name(i));
      times.delete(name(i + 100));
      agenda.forget(name(i + 100));
    }
    expect(agenda.size).toBeLessThanOrEqual(2 * 100 + 1024);
    for (let i = 1; i <= 100; i += 1) {
      expect(agenda.next).toBe(10);
      expect(agenda.take()).toBe(name(i));
    }
    expect(agenda.take()).toBeUndefined();
    expect(agenda.size).toBe(0);
    // One that was forgotten and came back, at the same time or at another, is given once.
    times.set('a', 5);
    agenda.note('a');
    agenda.forget('a');
    agenda.note('a');
    times.set('b', 7);
    agenda.note('b');
    agenda.forget('b');
    times.set('b', 3);
    agenda.note('b');
    expect([agenda.take(), agenda.take(), agenda.take()]).toEqual(['b', 'a', undefined]);
  });
});

describe('a sum of what comes long after something newer (S80)', () => {
  it('is apart from the one of now, and begins again from what is older still', () => {
    const DAY = 24 * 60 * MINUTE;
    const state = windows({ type: 'value_sum', condition: { gte: 100, field: 'bytes' } });
    const fired: number[] = [];
    const add = (time: number, bytes: string) => {
      for (const firing of state.add(match(time, 'ana', bytes), 9 * DAY)) fired.push(firing.time);
    };
    add(9 * DAY, '60');
    for (const day of [5, 2]) {
      // Of each day 60 is not enough, and with 40 more it is.
      add(day * DAY, '60');
      expect(fired).toEqual([]);
      add(day * DAY + MINUTE, '40');
      expect(fired.splice(0)).toEqual([day * DAY + MINUTE]);
    }
    add(9 * DAY + 1, '39');
    expect(fired).toEqual([]);
    add(9 * DAY + 2, '1');
    expect(fired).toEqual([9 * DAY + 2]);
    // The one that fired is still of now: what is older does not take its place.
    add(DAY, '60');
    add(9 * DAY + 3, '60');
    add(DAY + MINUTE, '40');
    expect(fired).toEqual([9 * DAY + 2, DAY + MINUTE]);
  });
});

describe('many matches of one group', () => {
  it('are joined, and leave the sum at most a five hundredth of the timespan late', () => {
    const { rule } = windows({ type: 'value_sum', condition: { gte: 1e12, field: 'bytes' } });
    const state = new TallyState(rule);
    const timespan = 10 * MINUTE;
    for (let time = 1; time <= 3 * timespan; time += 50) state.add(match(time));
    const [group] = state.export() as Array<{ steps: { matches: number; sum: number }[] }>;
    expect(group?.steps.length).toBeLessThanOrEqual(MAX_STEPS);
    const kept = group?.steps.reduce((sum, step) => sum + step.sum, 0) ?? 0;
    const inWindow = timespan / 50;
    expect(kept).toBeGreaterThanOrEqual(inWindow);
    expect(kept).toBeLessThanOrEqual(inWindow * (1 + 1 / PARTS) + 1);
  });
});

describe.each(KINDS)('the windows that %s decides', (_kind, correlation) => {
  it('can be saved and read, and are the same', () => {
    const state = windows(correlation);
    for (let i = 0; i < 1500; i += 1) {
      state.add(match(i * 1000, `u${i % 7}`, String((i * 31) % 97)));
    }
    expect(state.groupCount).toBe(7);
    const saved: unknown = JSON.parse(JSON.stringify(state.export()));
    const other = windows(correlation);
    other.read(saved)();
    expect(other.groupCount).toBe(7);
    expect(other.nextEnd).toBe(state.nextEnd);
    expect(other.export()).toEqual(state.export());
    // Nothing is shared between the two.
    for (let i = 1500; i < 1600; i += 1) state.add(match(i * 1000, `u${i % 7}`));
    expect(JSON.parse(JSON.stringify(other.export()))).toEqual(saved);
  });

  it('are not replaced by something else', () => {
    const state = windows(correlation);
    state.add(match(0));
    const before = state.export();
    for (const wrong of [null, {}, [1], [{ values: ['ana'] }], [{ values: 'ana' }]]) {
      expect(() => state.read(wrong)).toThrow();
    }
    expect(state.export()).toEqual(before);
  });

  it('leaves out the saved groups of another shape of rule', () => {
    const state = windows(correlation);
    state.add(match(0));
    const other = windows({ ...correlation, 'group-by': ['user', 'bytes'] });
    other.read(state.export())();
    expect(other.groupCount).toBe(0);
  });

  it('are at most a hundred thousand groups', () => {
    const state = windows(correlation);
    for (let i = 0; i < MAX_GROUPS_PER_CORRELATION + 10; i += 1) state.add(match(i, `u${i}`));
    expect(state.groupCount).toBe(MAX_GROUPS_PER_CORRELATION);
    const [oldest] = state.export() as Array<{ values: string[] }>;
    expect(oldest?.values).toEqual(['u10']);
    // The agenda does not stop at the ones that left.
    if (state.nextEnd !== Infinity) {
      const firings = Array.from({ length: 20 }, () => state.end());
      expect(firings.filter((firing) => firing !== null).length).toBeLessThanOrEqual(20);
      expect(state.groupCount).toBe(MAX_GROUPS_PER_CORRELATION - 20);
    }
    state.clear();
    expect(state.groupCount).toBe(0);
    expect(state.nextEnd).toBe(Infinity);
  });
});

describe.each(KINDS.slice(2))('the agenda of what %s decides (S18-S31 review)', (_kind, rule) => {
  it('keeps no note of the groups that left for the new ones', () => {
    const state = windows(rule);
    if (!(state instanceof WindowState || state instanceof SilenceState)) {
      throw new Error('time does not decide this one');
    }
    // All at one time of the detector's clock, and each name before the ones there are: the
    // note of a group that left is never the first one, which is where the agenda looks.
    const many = 4 * MAX_GROUPS_PER_CORRELATION;
    for (let i = many; i > 0; i -= 1) state.add(match(0, `u${String(i).padStart(7, '0')}`));
    expect(state.groupCount).toBe(MAX_GROUPS_PER_CORRELATION);
    expect(state.notes).toBeLessThan(2.1 * MAX_GROUPS_PER_CORRELATION);
    // The ones that stayed are still decided, each once and the lowest name first.
    const [, lowest] = state.export() as Array<{ values: string[] }>;
    expect(lowest?.values).toEqual(['u0099999']);
    let decided = 0;
    while (state.nextEnd !== Infinity) {
      state.end();
      decided += 1;
    }
    expect(decided).toBe(MAX_GROUPS_PER_CORRELATION);
    expect(state.groupCount).toBe(0);
    expect(state.notes).toBe(0);
  });
});

describe('room for one more group (S18-S31 review)', () => {
  it('is made as fast after many have left as after the first', () => {
    const groups = new Map<string, number>();
    for (let i = 0; i < MAX_GROUPS_PER_CORRELATION; i += 1) groups.set(`g${i}`, i);
    const left = 1.5 * MAX_GROUPS_PER_CORRELATION;
    const started = performance.now();
    for (let i = MAX_GROUPS_PER_CORRELATION; i < MAX_GROUPS_PER_CORRELATION + left; i += 1) {
      makeRoom(groups);
      groups.set(`g${i}`, i);
    }
    const took = performance.now() - started;
    expect(groups.size).toBe(MAX_GROUPS_PER_CORRELATION);
    expect(groups.keys().next().value).toBe(`g${left}`);
    // A map keeps the places of what it lost for a while: looking for its first entry from
    // the beginning each time took 10 seconds here, and a tenth of a second does.
    expect(took).toBeLessThan(2000);
  });

  it('goes on after the map was emptied, and takes the oldest of the ones that came back', () => {
    const groups = new Map<string, number>();
    const fill = (from: number) => {
      for (let i = from; i < from + MAX_GROUPS_PER_CORRELATION + 3; i += 1) {
        makeRoom(groups);
        groups.set(`g${i}`, i);
      }
    };
    fill(0);
    expect(groups.keys().next().value).toBe('g3');
    groups.clear();
    fill(1000);
    expect(groups.keys().next().value).toBe('g1003');
    // One that left by itself and came back is as new as any other.
    groups.delete('g1003');
    groups.set('g1003', 0);
    makeRoom(groups);
    expect(groups.has('g1003')).toBe(true);
    expect(groups.has('g1004')).toBe(false);
    expect(groups.size).toBe(MAX_GROUPS_PER_CORRELATION - 1);
  });
});

it('a group keeps a thousand matches one by one', () => {
  const state = windows({ type: 'event_count', condition: { gte: MAX_KEPT } });
  for (let i = 1; i < MAX_KEPT; i += 1) expect(state.add(match(i))).toEqual([]);
  expect(state.add(match(MAX_KEPT))).toHaveLength(1);
  // It begins again: as many more are needed for the next one.
  for (let i = 1; i < MAX_KEPT; i += 1) expect(state.add(match(MAX_KEPT + i))).toEqual([]);
  expect(state.add(match(2 * MAX_KEPT))).toHaveLength(1);
});
