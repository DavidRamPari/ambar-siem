/**
 * What a correlation can ask for since S24 (ARCHITECTURE §6): every operator and every type of
 * the Sigma specification 2.1.0, decided by a match, by the end of a window or by a silence.
 */
import type { NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { MAX_KEPT } from '../../src/detection/correlation/settings.js';
import { createEngine } from '../../src/detection/engine.js';
import type { AlertCandidate } from '../../src/pipeline/types.js';
import { at, correlationRule, makeEvent, ruleSetFrom, sigmaRule } from './helpers.js';

const of = (action: string, name = action) =>
  sigmaRule({ name, detection: { s: { 'event.action': action }, condition: 's' } });
const RULES = {
  'centinela/a.yml': of('a'),
  'centinela/b.yml': of('b'),
  'centinela/c.yml': of('c'),
};

/** The engine for one correlation, `x`, and what it says of it. */
function engineFor(correlation: Record<string, unknown>, more: Record<string, string> = {}) {
  const ruleSet = ruleSetFrom({
    ...RULES,
    ...more,
    'correlation/x.yml': correlationRule({
      name: 'x',
      correlation: { rules: ['a'], 'group-by': ['user.name'], timespan: '10m', ...correlation },
    }),
  });
  const record = ruleSet.rules.find((rule) => rule.meta.name === 'x');
  expect(record?.meta.unsupportedReason).toBeNull();
  const engine = createEngine(ruleSet);
  const own = (candidates: AlertCandidate[]) =>
    candidates.filter((candidate) => candidate.rule.id === record?.meta.id);
  return {
    engine,
    /** The alerts of `x` that an event raises. */
    process: (event: NormalizedEvent, time?: number) => own(engine.process(event, time)),
    /** The ones that the time raises when it gets there, in seconds. */
    until: (seconds: number) => own(engine.flush(new Date(at(seconds)))),
  };
}

const event = (
  seconds: number,
  { action = 'a', user = 'ana', ...fields }: Record<string, string | number> = {},
) =>
  makeEvent({ ts: at(seconds), user: String(user), fields: { 'event.action': action, ...fields } });

/** The seconds at which each alert of `x` was last seen, for events of `a` at these seconds. */
function seenAt(correlation: Record<string, unknown>, seconds: readonly number[], end: number) {
  const { process, until } = engineFor(correlation);
  const candidates = [...seconds.flatMap((second) => process(event(second))), ...until(end)];
  return candidates.map(({ lastSeen }) => (Date.parse(lastSeen) - Date.parse(at(0))) / 1000);
}

const T = 600;
/** When what ended at `seconds` is decided. */
const decided = (seconds: number) => seconds + 60;

describe('the number of events', () => {
  const counting = (condition: Record<string, number>) => ({ type: 'event_count', condition });
  const events = (n: number) => Array.from({ length: n }, (_, i) => i);

  it.each([
    [{ gt: 2 }, [3, 4]],
    [{ gte: 3 }, [3, 4]],
    [{ lt: 3 }, [1, 2]],
    [{ lte: 3 }, [1, 2, 3]],
    [{ eq: 3 }, [3]],
    [{ neq: 3 }, [1, 2, 4]],
    [{ gte: 2, lte: 3 }, [2, 3]],
    [{ gt: 1, lt: 4, neq: 3 }, [2]],
  ])('%j holds for these counts in a window: %j', (condition, counts) => {
    const found = [1, 2, 3, 4].filter(
      (n) => seenAt(counting(condition), events(n), decided(T)).length > 0,
    );
    expect(found).toEqual(counts);
  });

  it('fires with the third event when it asks for three or more, and at the end otherwise', () => {
    const atOnce = engineFor(counting({ gte: 3 }));
    expect(events(3).flatMap((s) => atOnce.process(event(s)))).toHaveLength(1);
    const waits = engineFor(counting({ gte: 3, lte: 5 }));
    expect(events(3).flatMap((s) => waits.process(event(s)))).toEqual([]);
    expect(waits.until(decided(T) - 1)).toEqual([]);
    expect(waits.until(decided(T))).toHaveLength(1);
  });

  it('counts more than it keeps one by one', () => {
    const many = engineFor(counting({ gte: 2 * MAX_KEPT }));
    const step = T / (2 * MAX_KEPT);
    for (let i = 1; i < 2 * MAX_KEPT; i += 1) {
      expect(many.process(event(i * step))).toEqual([]);
    }
    const [alert] = many.process(event(T));
    expect(alert?.eventIds).toHaveLength(100);
    expect(alert?.lastSeen).toBe(at(T));
  });

  it('forgets what left the window, also when it keeps them joined', () => {
    const many = engineFor(counting({ gt: 1.5 * MAX_KEPT }));
    const step = (2 * T) / (3 * MAX_KEPT);
    // Three quarters of what it takes are always in the window, for five timespans.
    for (let i = 0; i < 7.5 * MAX_KEPT; i += 1) {
      expect(many.process(event(i * step * (4 / 3)))).toEqual([]);
    }
  });
});

describe('a window', () => {
  const FEW = { type: 'event_count', condition: { lt: 3 } };

  it('begins with the first match and lasts a timespan, both ends included', () => {
    expect(seenAt(FEW, [0, 1, T], decided(T))).toEqual([]);
    expect(seenAt(FEW, [0, 1, T + 1], decided(T))).toEqual([1]);
  });

  it('is followed by another one that begins with the next match', () => {
    // [0, 600] has three. The next one begins at 700 and has two, and nothing comes later.
    expect(seenAt(FEW, [0, 1, 2, 700, 701], 700 + decided(T))).toEqual([701]);
  });

  it('says it once when a group has too few and then nothing', () => {
    expect(seenAt(FEW, [0], 100 * T)).toEqual([0]);
  });

  it('counts a timespan with nothing after one that had enough', () => {
    expect(seenAt(FEW, [0, 1, 2], decided(2 * T) - 1)).toEqual([]);
    expect(seenAt(FEW, [0, 1, 2], 100 * T)).toEqual([2 * T]);
  });

  it('does not when nothing would not hold', () => {
    const some = { type: 'event_count', condition: { gte: 1, lt: 3 } };
    expect(seenAt(some, [0, 1, 2], 100 * T)).toEqual([]);
  });

  it('is of its group', () => {
    const { process, until } = engineFor(FEW);
    for (const s of [0, 1, 2]) process(event(s, { user: 'ana' }));
    process(event(3, { user: 'eva' }));
    expect(until(decided(3 + T)).map(({ groupKey }) => groupKey)).toEqual(['user.name=eva']);
  });

  it('links its events, the newest hundred', () => {
    const { process, until } = engineFor({ type: 'event_count', condition: { neq: 0 } });
    const events = Array.from({ length: 250 }, (_, i) => event(i));
    for (const one of events) process(one);
    const [alert] = until(decided(T));
    expect(alert?.eventIds).toEqual(events.slice(-100).map(({ id }) => id));
    expect(alert).toMatchObject({ firstSeen: at(150), lastSeen: at(249) });
    expect(alert).not.toHaveProperty('silentSince');
  });

  it('waits a minute for the events that arrive late, and a timespan when that is less', () => {
    const { process, until } = engineFor(FEW);
    process(event(0));
    process(event(T - 1));
    // Another machine is ahead.
    process(event(T + 50, { user: 'eva' }));
    expect(process(event(T))).toEqual([]);
    expect(until(decided(T))).toEqual([]);

    const short = { ...FEW, timespan: '10s' };
    expect(seenAt(short, [0], 19)).toEqual([]);
    expect(seenAt(short, [0], 20)).toEqual([0]);
  });

  it('has a match that is older than the first one that arrived', () => {
    const { process, until } = engineFor(FEW);
    process(event(30));
    process(event(0));
    process(event(T + 1));
    // It begins at 0, so the one at 601 is of the next window.
    expect(until(30 + decided(T)).map(({ lastSeen }) => lastSeen)).toEqual([at(30)]);
  });

  it('is decided by the time of its own events when they are far behind', () => {
    const { process } = engineFor(FEW);
    const hour = 3600;
    process(event(10 * hour, { user: 'eva' }));
    // What a machine kept while it was cut off, sent at once.
    const held = [0, 1, 2, 700, 1500, 1501, 1502].flatMap((s) => process(event(s)));
    expect(held.map(({ lastSeen }) => lastSeen)).toEqual([at(700)]);
  });
});

describe('a silence', () => {
  const NONE = { type: 'event_count', condition: { eq: 0 } };

  it('is a whole timespan with nothing after the last match', () => {
    const { process, until } = engineFor(NONE);
    const events = [event(0), event(T), event(1000)];
    for (const one of events) expect(process(one)).toEqual([]);
    expect(until(1000 + decided(T) - 1)).toEqual([]);
    const [alert] = until(1000 + decided(T));
    expect(alert).toMatchObject({
      groupKey: 'user.name=ana',
      eventIds: [events[2]?.id],
      firstSeen: at(1000),
      silentSince: at(1000),
      lastSeen: at(1000 + T),
      host: 'bastion-01',
      entities: { users: ['ana'] },
    });
  });

  it('fires once, and again only after the group has come back', () => {
    expect(seenAt(NONE, [0], 100 * T)).toEqual([T]);
    expect(seenAt(NONE, [0, 5000], 100 * T)).toEqual([T, 5000 + T]);
  });

  it('is not of a group that never was there', () => {
    expect(seenAt(NONE, [], 100 * T)).toEqual([]);
  });

  it('is told by the events of the others, before what they do', () => {
    const { process } = engineFor({ ...NONE, rules: ['a', 'b'] });
    process(event(0, { user: 'ana' }));
    process(event(300, { user: 'eva' }));
    const alerts = process(event(5000, { user: 'eva', action: 'b' }));
    expect(alerts.map(({ groupKey }) => groupKey)).toEqual(['user.name=ana', 'user.name=eva']);
  });

  it('is told by the events of the group itself when they are far behind', () => {
    const { process } = engineFor(NONE);
    process(event(100_000, { user: 'eva' }));
    expect(process(event(0))).toEqual([]);
    expect(process(event(5000)).map(({ lastSeen }) => lastSeen)).toEqual([at(T)]);
  });

  it('is not of a machine that is always late', () => {
    const { process, until } = engineFor(NONE);
    const alerts = Array.from({ length: 60 }, (_, minute) => [
      ...process(event(7200 + 60 * minute, { user: 'eva' })),
      ...process(event(60 * minute)),
    ]).flat();
    expect(alerts).toEqual([]);
    // Both stop, and both are told a timespan after the last event of each one arrived.
    expect(until(7200 + 60 * 59 + decided(T))).toHaveLength(2);
  });

  it('is put off by a match that arrives late', () => {
    const { process, until } = engineFor(NONE);
    process(event(0));
    process(event(T + 40, { user: 'eva' }));
    process(event(T - 10));
    expect(until(2 * T)).toEqual([]);
  });

  it('is not of a rule that was disabled meanwhile, nor of one whose events were', () => {
    for (const name of ['x', 'a', 'b']) {
      const { engine, process, until } = engineFor({ ...NONE, rules: ['a', 'b'] });
      const id = engine.rules().find((rule) => rule.name === name)?.id ?? '';
      process(event(0));
      engine.setRuleEnabled(id, false);
      // What the other one says does not count alone.
      process(event(10, { action: name === 'a' ? 'b' : 'a' }));
      expect(until(10 * T), name).toEqual([]);
      engine.setRuleEnabled(id, true);
      expect(until(20 * T), name).toEqual([]);
      process(event(20 * T));
      expect(until(30 * T), name).toHaveLength(1);
    }
  });

  it('is not of a rule that is disabled when the server starts again', () => {
    const before = engineFor(NONE);
    before.process(event(0));
    const saved = before.engine.snapshot();
    const after = createEngine(before.engine.ruleSet);
    const id = after.rules().find((rule) => rule.name === 'x')?.id ?? '';
    after.setRuleEnabled(id, false);
    after.restore(saved);
    expect(after.flush(new Date(at(100 * T)))).toEqual([]);
  });

  it('can be of any of several rules, or of the values of a field', () => {
    const any = engineFor({ type: 'temporal', rules: ['a', 'b'], condition: { lt: 1 } });
    any.process(event(0, { action: 'a' }));
    any.process(event(500, { action: 'b' }));
    expect(any.until(500 + decided(T))).toHaveLength(1);
    const values = engineFor({ type: 'value_count', condition: { lte: 0, field: 'port' } });
    values.process(event(0, { port: 22 }));
    // It has no port, so it is not a match of this correlation.
    values.process(event(500));
    expect(values.until(decided(T))).toHaveLength(1);
  });
});

describe('numbers', () => {
  const on = (type: string, condition: Record<string, unknown>) => ({
    type,
    condition: { field: 'bytes', ...condition },
  });
  /** Whether the correlation holds for these values, one each second. */
  const holds = (correlation: Record<string, unknown>, values: readonly (string | number)[]) => {
    const { process, until } = engineFor(correlation);
    const alerts = values.flatMap((bytes, i) => process(event(i, { bytes })));
    return [...alerts, ...until(decided(T) + values.length)].length > 0;
  };

  it('adds them up, and fires with the one that reaches the number', () => {
    const { process } = engineFor(on('value_sum', { gt: 1_000_000 }));
    expect(process(event(0, { bytes: 600_000 }))).toEqual([]);
    expect(process(event(1, { bytes: '400000' }))).toEqual([]);
    const [alert] = process(event(2, { bytes: 1 }));
    expect(alert?.eventIds).toHaveLength(3);
    // The window is a new one.
    expect(process(event(3, { bytes: 600_000 }))).toEqual([]);
  });

  it('takes from the sum what leaves the window', () => {
    const { process } = engineFor(on('value_sum', { gte: 100 }));
    process(event(0, { bytes: 60 }));
    process(event(300, { bytes: 30 }));
    expect(process(event(T + 1, { bytes: 40 }))).toEqual([]);
    expect(process(event(T + 2, { bytes: 30 }))).toHaveLength(1);
  });

  it.each<[string, Record<string, unknown>, number[], boolean]>([
    ['value_sum', { lt: 10 }, [4, 5], true],
    ['value_sum', { lt: 10 }, [4, 6], false],
    ['value_avg', { gt: 500 }, [400, 601], true],
    ['value_avg', { gt: 500 }, [400, 600], false],
    ['value_avg', { gte: 1, lt: 2 }, [1, 2], true],
    ['value_median', { gte: 5 }, [1, 5, 100], true],
    ['value_median', { gt: 5 }, [1, 5, 100], false],
    ['value_median', { eq: 3 }, [1, 5, 1, 5], true],
    [
      'value_percentile',
      { percentile: 95, gt: 94 },
      Array.from({ length: 101 }, (_, i) => i),
      true,
    ],
    [
      'value_percentile',
      { percentile: 95, gt: 95 },
      Array.from({ length: 101 }, (_, i) => i),
      false,
    ],
    ['value_percentile', { percentile: 0, eq: 7 }, [9, 7, 8], true],
    ['value_percentile', { percentile: 100, eq: 9 }, [9, 7, 8], true],
    ['value_percentile', { percentile: 25, eq: 1.75 }, [1, 2, 3, 4], true],
  ])('%s %j of %j: %s', (type, condition, values, expected) => {
    expect(holds(on(type, condition), values)).toBe(expected);
  });

  it('leaves out what is not a number, and the events without the field', () => {
    const { process, until } = engineFor(on('value_avg', { eq: 10 }));
    for (const [i, bytes] of [
      '-',
      '',
      '0x20',
      '1,000',
      'NaN',
      'Infinity',
      '10',
      ' 1e1 ',
    ].entries()) {
      process(event(i, { bytes }));
    }
    process(event(9));
    const [alert] = until(decided(T) + 10);
    expect(alert?.eventIds).toHaveLength(2);
  });

  it('counts a number that is too big as the biggest, so it cannot hide', () => {
    const { process } = engineFor(on('value_sum', { gt: 1e9 }));
    expect(process(event(0, { bytes: `1${'0'.repeat(400)}` }))).toHaveLength(1);
  });
});

describe('the rules of a temporal one', () => {
  const run = (correlation: Record<string, unknown>, actions: string) => {
    const { process, until } = engineFor({ rules: ['a', 'b', 'c'], ...correlation });
    const alerts = [...actions].map((action, i) => process(event(i, { action })).length);
    return { alerts, atTheEnd: until(decided(T) + actions.length).length };
  };

  it('can be some of them', () => {
    const two = { type: 'temporal', condition: { gte: 2 } };
    expect(run(two, 'aaca').alerts).toEqual([0, 0, 1, 0]);
    expect(run({ type: 'temporal', condition: { eq: 1 } }, 'aaa').atTheEnd).toBe(1);
    expect(run({ type: 'temporal', condition: { eq: 1 } }, 'aba').atTheEnd).toBe(0);
  });

  it('can be some of them, in their order', () => {
    const two = { type: 'temporal_ordered', condition: { gte: 2 } };
    expect(run(two, 'cba').alerts).toEqual([0, 0, 0]);
    expect(run(two, 'cbac').alerts).toEqual([0, 0, 0, 1]);
    const three = { type: 'temporal_ordered', condition: { gt: 2 } };
    expect(run(three, 'abacbc').alerts).toEqual([0, 0, 0, 1, 0, 0]);
  });

  it('can be one rule more than once, with an event for each time', () => {
    const again = { type: 'temporal_ordered', rules: ['a', 'b', 'a'], condition: { gte: 3 } };
    expect(run(again, 'aba').alerts).toEqual([0, 0, 1]);
    expect(run({ ...again, rules: ['a', 'a'], condition: { gte: 2 } }, 'aa').alerts).toEqual([
      0, 1,
    ]);
  });

  it('links the events of the sequence, not earlier noise', () => {
    const { process } = engineFor({
      type: 'temporal_ordered',
      rules: ['a', 'b', 'c'],
      condition: { gte: 2 },
    });
    const events = ['c', 'b', 'b', 'c'].map((action, i) => event(i, { action }));
    const alerts = events.flatMap((one) => process(one));
    expect(alerts.map(({ eventIds }) => eventIds)).toEqual([[events[2]?.id, events[3]?.id]]);
  });
});

describe('aliases', () => {
  it('group by what each rule calls the same thing', () => {
    const { process } = engineFor({
      type: 'temporal',
      rules: ['a', 'b'],
      'group-by': ['ip'],
      aliases: { ip: { a: 'destination.ip', b: 'source.ip' } },
    });
    process(event(0, { action: 'a', 'destination.ip': '192.0.2.1', 'source.ip': '192.0.2.9' }));
    expect(process(event(1, { action: 'b', 'source.ip': '192.0.2.7' }))).toEqual([]);
    const [alert] = process(event(2, { action: 'b', 'source.ip': '192.0.2.1' }));
    expect(alert?.groupKey).toBe('ip=192.0.2.1');
  });

  it('count what each rule calls the same thing', () => {
    const { process } = engineFor({
      type: 'value_count',
      rules: ['a', 'b'],
      condition: { gte: 2, field: 'who' },
      aliases: { who: { a: 'login', b: 'account' } },
    });
    const events = [
      event(0, { action: 'a', login: 'ana', account: 'eva' }),
      event(1, { action: 'b', login: 'eva', account: 'ana' }),
      event(2, { action: 'b', account: 'eva' }),
    ];
    expect(events.map((one) => process(one).length)).toEqual([0, 0, 1]);
  });

  it('two fields count as one value', () => {
    const { process } = engineFor({
      type: 'value_count',
      condition: { gte: 3, field: ['host.name', 'port'] },
    });
    const alerts = [22, 80, 22, null, 443].map(
      (port, i) => process(event(i, port === null ? {} : { port })).length,
    );
    expect(alerts).toEqual([0, 0, 0, 0, 1]);
  });
});

describe('chained', () => {
  const silence = correlationRule({
    name: 'silence',
    correlation: {
      type: 'event_count',
      rules: ['a'],
      'group-by': ['user.name'],
      timespan: '10m',
      condition: { eq: 0 },
    },
  });

  it('a silence can be a step of another one, at the time it was complete', () => {
    const { process } = engineFor(
      { type: 'temporal_ordered', rules: ['silence', 'b'], timespan: '5m' },
      { 'correlation/silence.yml': silence },
    );
    const last = event(0);
    process(last);
    const after = event(T + 299, { action: 'b' });
    const [alert] = process(after);
    expect(alert).toMatchObject({ eventIds: [last.id, after.id], lastSeen: at(T + 299) });
    process(event(5000));
    expect(process(event(5000 + T + 301, { action: 'b' }))).toEqual([]);
  });

  it('what several rules waited for comes in the order in which it ended', () => {
    const waiting = (name: string, timespan: string) =>
      correlationRule({
        name,
        correlation: {
          type: 'event_count',
          rules: ['a'],
          'group-by': ['user.name'],
          timespan,
          condition: { eq: 0 },
        },
      });
    const ruleSet = ruleSetFrom({
      ...RULES,
      'correlation/long.yml': waiting('long', '30m'),
      'correlation/short.yml': waiting('short', '10m'),
    });
    const engine = createEngine(ruleSet);
    engine.process(event(0, { user: 'ana' }));
    engine.process(event(100, { user: 'eva' }));
    const told = engine.flush(new Date(at(10_000)));
    expect(told.map(({ rule, groupKey }) => [rule.title, groupKey])).toEqual([
      ['Correlation short', 'user.name=ana'],
      ['Correlation short', 'user.name=eva'],
      ['Correlation long', 'user.name=ana'],
      ['Correlation long', 'user.name=eva'],
    ]);
  });

  it('what time decides is given in turn to what counts it', () => {
    const { process, until } = engineFor(
      { type: 'event_count', rules: ['silence'], timespan: '1d', condition: { gte: 2 } },
      { 'correlation/silence.yml': silence },
    );
    const first = event(0);
    const second = event(5000);
    process(first);
    process(second);
    const [alert] = until(5000 + decided(T));
    // The last thing that happened is that nothing did.
    expect(alert).toMatchObject({
      eventIds: [first.id, second.id],
      silentSince: at(5000),
      lastSeen: at(5000 + T),
    });
  });
});
