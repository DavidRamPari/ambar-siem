/**
 * Correlation semantics (ARCHITECTURE §6) with hand-built event streams: thresholds at
 * their boundaries, window expiry, group isolation, ordered and unordered temporal rules,
 * chaining, `generate`, late events and eviction.
 */
import type { NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { windowsOf } from '../../src/detection/correlation/index.js';
import { CorrelationState } from '../../src/detection/correlation/state.js';
import { createEngine } from '../../src/detection/engine.js';
import type { AlertCandidate } from '../../src/pipeline/types.js';
import { at, correlationRule, makeEvent, ruleSetFrom, sigmaRule } from './helpers.js';

const RULES = {
  'centinela/auth_failure.yml': sigmaRule({
    name: 'fail',
    detection: { s: { 'event.action': 'ssh_login', 'event.outcome': 'failure' }, condition: 's' },
  }),
  'centinela/auth_success.yml': sigmaRule({
    name: 'ok',
    detection: { s: { 'event.action': 'ssh_login', 'event.outcome': 'success' }, condition: 's' },
  }),
  'centinela/marker_a.yml': sigmaRule({
    name: 'a',
    detection: { s: { 'event.action': 'a' }, condition: 's' },
  }),
  'centinela/marker_b.yml': sigmaRule({
    name: 'b',
    detection: { s: { 'event.action': 'b' }, condition: 's' },
  }),
  'correlation/brute.yml': correlationRule({
    name: 'brute',
    correlation: {
      type: 'event_count',
      rules: ['fail'],
      'group-by': ['source.ip', 'host.name'],
      timespan: '5m',
      condition: { gte: 10 },
      generate: false,
    },
  }),
  'correlation/brute_gt.yml': correlationRule({
    name: 'brute-gt',
    correlation: {
      type: 'event_count',
      rules: ['fail'],
      'group-by': ['source.ip'],
      timespan: '5m',
      condition: { gt: 20 },
    },
  }),
  'correlation/spray.yml': correlationRule({
    name: 'spray',
    correlation: {
      type: 'value_count',
      rules: ['fail'],
      'group-by': ['source.ip'],
      timespan: '10m',
      condition: { gte: 10, field: 'user.name' },
      generate: false,
    },
  }),
  'correlation/success_after_brute.yml': correlationRule({
    name: 'brute-success',
    level: 'critical',
    correlation: {
      type: 'temporal_ordered',
      rules: ['brute', 'ok'],
      'group-by': ['source.ip'],
      timespan: '30m',
      generate: false,
    },
  }),
  'correlation/a_then_b.yml': correlationRule({
    name: 'a-then-b',
    correlation: {
      type: 'temporal_ordered',
      rules: ['a', 'b'],
      'group-by': ['user.name'],
      timespan: '10m',
      generate: true,
    },
  }),
  'correlation/a_and_b.yml': correlationRule({
    name: 'a-and-b',
    correlation: {
      type: 'temporal',
      rules: ['a', 'b'],
      'group-by': ['user.name'],
      timespan: '10m',
      generate: true,
    },
  }),
};

const ruleSet = ruleSetFrom(RULES);
const idOf = (name: string) => {
  const id = ruleSet.rules.find((r) => r.meta.name === name)?.meta.id;
  if (!id) throw new Error(`no rule ${name}`);
  return id;
};
const nameOf = new Map(ruleSet.rules.map((r) => [r.meta.id, r.meta.name]));

function run(events: NormalizedEvent[]) {
  const engine = createEngine(ruleSet);
  const candidates: AlertCandidate[] = events.flatMap((event) => engine.process(event));
  const last = events[events.length - 1];
  if (last) candidates.push(...engine.flush(new Date(last.ts)));
  const of = (name: string) => candidates.filter((c) => c.rule.id === idOf(name));
  return { candidates, of, names: candidates.map((c) => nameOf.get(c.rule.id)) };
}

const failed = (seconds: number, ip = '203.0.113.45', user = 'root', host = 'bastion-01') =>
  makeEvent({
    ts: at(seconds),
    srcIp: ip,
    user,
    host,
    fields: { 'event.action': 'ssh_login', 'event.outcome': 'failure' },
  });
const accepted = (seconds: number, ip = '203.0.113.45', user = 'deploy') =>
  makeEvent({
    ts: at(seconds),
    srcIp: ip,
    user,
    fields: { 'event.action': 'ssh_login', 'event.outcome': 'success' },
  });
const marker = (action: 'a' | 'b', seconds: number, user = 'ana') =>
  makeEvent({ ts: at(seconds), user, fields: { 'event.action': action } });

const range = (n: number, f: (i: number) => NormalizedEvent) =>
  Array.from({ length: n }, (_, i) => f(i));

describe('event_count', () => {
  it('does not fire at threshold − 1 and fires once at the threshold (gte)', () => {
    expect(run(range(9, (i) => failed(i))).of('brute')).toHaveLength(0);
    const { of } = run(range(10, (i) => failed(i)));
    expect(of('brute')).toHaveLength(1);
  });

  it('gt needs one more match than the threshold', () => {
    expect(run(range(20, (i) => failed(i))).of('brute-gt')).toHaveLength(0);
    expect(run(range(21, (i) => failed(i))).of('brute-gt')).toHaveLength(1);
  });

  it('links the contributing events oldest first and keys the alert by group', () => {
    const events = range(10, (i) => failed(i));
    const [candidate] = run(events).of('brute');
    expect(candidate).toMatchObject({
      groupKey: 'source.ip=203.0.113.45,host.name=bastion-01',
      dedupKey: `${idOf('brute')}|source.ip=203.0.113.45,host.name=bastion-01`,
      firstSeen: events[0]?.ts,
      lastSeen: events[9]?.ts,
      host: 'bastion-01',
      entities: { ips: ['203.0.113.45'], users: ['root'], hosts: ['bastion-01'] },
    });
    expect(candidate?.eventIds).toEqual(events.map((e) => e.id));
    expect(candidate?.rule).toMatchObject({
      type: 'correlation',
      level: 'high',
      techniques: ['T1110.001'],
    });
  });

  it('counts the window inclusively: [t − timespan, t]', () => {
    const inside = [...range(9, (i) => failed(i)), failed(300)];
    expect(run(inside).of('brute')).toHaveLength(1);
    const outside = [...range(9, (i) => failed(i)), failed(300.001)];
    expect(run(outside).of('brute')).toHaveLength(0);
  });

  it('forgets matches that leave the window', () => {
    const events = [...range(5, (i) => failed(i)), ...range(5, (i) => failed(400 + i))];
    expect(run(events).of('brute')).toHaveLength(0);
  });

  it('clears the window after firing, so the next alert needs a fresh window', () => {
    expect(run(range(19, (i) => failed(i))).of('brute')).toHaveLength(1);
    expect(run(range(20, (i) => failed(i))).of('brute')).toHaveLength(2);
  });

  it('keeps groups apart', () => {
    const twoIps = range(18, (i) => failed(i, i % 2 === 0 ? '203.0.113.45' : '203.0.113.46'));
    expect(run(twoIps).of('brute')).toHaveLength(0);
    const twoHosts = range(18, (i) =>
      failed(i, '203.0.113.45', 'root', i % 2 === 0 ? 'bastion-01' : 'bastion-02'),
    );
    expect(run(twoHosts).of('brute')).toHaveLength(0);
  });

  it('does not keep apart what only differs in its capitals (S63)', () => {
    // Whoever tries decides how to write a name, and for Windows all of these are one.
    const written = ['web-01', 'WEB-01', 'Web-01'];
    const events = range(10, (i) => failed(i, '203.0.113.45', 'root', written[i % 3]));
    const [fired, ...others] = run(events).of('brute');
    expect(others).toEqual([]);
    // It is named as it was first seen, and with everything that it was called.
    expect(fired?.groupKey).toBe('source.ip=203.0.113.45,host.name=web-01');
    expect(fired?.entities.hosts).toEqual(expect.arrayContaining(written));
  });

  it('ignores events missing a group-by field', () => {
    const noIp = range(12, (i) =>
      makeEvent({
        ts: at(i),
        user: 'root',
        fields: { 'event.action': 'ssh_login', 'event.outcome': 'failure' },
      }),
    );
    expect(run(noIp).of('brute')).toHaveLength(0);
  });

  it('accepts events up to 60 s older than the group’s newest, and older ones do not count with them', () => {
    const late = [...range(8, (i) => failed(100 + i)), failed(200), failed(141)];
    expect(run(late).of('brute')).toHaveLength(1);
    const tooLate = [...range(8, (i) => failed(100 + i)), failed(200), failed(139)];
    expect(run(tooLate).of('brute')).toHaveLength(0);
  });
});

describe('value_count', () => {
  it('counts distinct values of condition.field in the window', () => {
    expect(
      run(range(9, (i) => failed(i * 30, '198.51.100.23', `user${i}`))).of('spray'),
    ).toHaveLength(0);
    const { of } = run(range(10, (i) => failed(i * 30, '198.51.100.23', `user${i}`)));
    expect(of('spray')).toHaveLength(1);
    expect(of('spray')[0]?.entities.users).toHaveLength(10);
    expect(of('spray')[0]?.groupKey).toBe('source.ip=198.51.100.23');
  });

  it('does not count the same value twice', () => {
    const events = range(50, (i) => failed(i * 5, '198.51.100.23', i % 2 === 0 ? 'root' : 'admin'));
    expect(run(events).of('spray')).toHaveLength(0);
  });

  it('counts the ways to write one value as one (S63)', () => {
    const written = [
      'root',
      'ROOT',
      'Root',
      'rOOT',
      'roOt',
      'rooT',
      'RoOt',
      'rOoT',
      'ROot',
      'roOT',
    ];
    expect(new Set(written).size).toBe(10);
    const events = range(10, (i) => failed(i, '198.51.100.23', written[i]));
    expect(run(events).of('spray')).toHaveLength(0);
  });

  it('counts only values inside the window', () => {
    const events = range(10, (i) => failed(i * 70, '198.51.100.23', `user${i}`));
    expect(run(events).of('spray')).toHaveLength(0);
  });
});

describe('temporal and temporal_ordered', () => {
  it('temporal fires for every referenced rule in any order', () => {
    expect(run([marker('a', 0), marker('b', 60)]).of('a-and-b')).toHaveLength(1);
    expect(run([marker('b', 0), marker('a', 60)]).of('a-and-b')).toHaveLength(1);
  });

  it('temporal_ordered fires only in the listed order', () => {
    expect(run([marker('a', 0), marker('b', 60)]).of('a-then-b')).toHaveLength(1);
    expect(run([marker('b', 0), marker('a', 60)]).of('a-then-b')).toHaveLength(0);
  });

  it('temporal_ordered links the events of the sequence, not earlier noise', () => {
    const events = [marker('b', 0), marker('a', 30), marker('b', 60)];
    const [candidate] = run(events).of('a-then-b');
    expect(candidate?.eventIds).toEqual([events[1]?.id, events[2]?.id]);
  });

  it('both need every step within the timespan', () => {
    expect(run([marker('a', 0), marker('b', 601)]).of('a-then-b')).toHaveLength(0);
    expect(run([marker('a', 0), marker('b', 601)]).of('a-and-b')).toHaveLength(0);
    expect(run([marker('a', 0), marker('b', 600)]).of('a-then-b')).toHaveLength(1);
  });

  it('keep groups apart', () => {
    expect(run([marker('a', 0, 'ana'), marker('b', 60, 'bob')]).of('a-and-b')).toHaveLength(0);
  });

  describe('with rules that match the same event (S57)', () => {
    const steps = (type: string, rules: string[], more: object = {}) =>
      ruleSetFrom({
        'centinela/any.yml': sigmaRule({
          name: 'any',
          detection: { s: { 'event.outcome': 'failure' }, condition: 's' },
        }),
        'centinela/root.yml': sigmaRule({
          name: 'root',
          detection: { s: { 'event.outcome': 'failure', 'user.name': 'root' }, condition: 's' },
        }),
        'correlation/x.yml': correlationRule({
          name: 'x',
          correlation: { type, rules, 'group-by': ['source.ip'], timespan: '10m', ...more },
        }),
      });
    /** The events of each alert of the correlation, by their place in the list. */
    const alertsOf = (ruleSet: ReturnType<typeof ruleSetFrom>, users: string[]) => {
      const events = users.map((user, i) =>
        makeEvent({
          ts: at(i),
          srcIp: '203.0.113.45',
          user,
          fields: { 'event.outcome': 'failure', 'user.name': user },
        }),
      );
      const engine = createEngine(ruleSet);
      return events
        .flatMap((event) => engine.process(event))
        .filter(({ rule }) => rule.type === 'correlation')
        .map(({ eventIds }) => eventIds.map((id) => events.findIndex((event) => event.id === id)));
    };

    it('a step is another event than the one before, whichever the rules are', () => {
      for (const rules of [
        ['any', 'root'],
        ['root', 'any'],
      ]) {
        const ordered = steps('temporal_ordered', rules);
        expect(alertsOf(ordered, ['root']), String(rules)).toEqual([]);
        expect(alertsOf(ordered, ['root', 'root']), String(rules)).toEqual([[0, 1]]);
        // With a number, the steps that it counts are different events too.
        const numbered = steps('temporal_ordered', rules, { condition: { gte: 2 } });
        expect(alertsOf(numbered, ['root']), String(rules)).toEqual([]);
        expect(alertsOf(numbered, ['root', 'root']), String(rules)).toEqual([[0, 1]]);
      }
      expect(alertsOf(steps('temporal_ordered', ['any', 'root']), ['ana', 'root'])).toEqual([
        [0, 1],
      ]);
      expect(alertsOf(steps('temporal_ordered', ['root', 'any']), ['ana', 'root'])).toEqual([]);
      // Which rules matched is all that the other type asks, and one event has both.
      expect(alertsOf(steps('temporal', ['any', 'root']), ['root'])).toEqual([[0]]);
    });

    it('what raised an alert does not begin the next one', () => {
      // `ana` and then `root`: the second event ends the alert with the first of its two matches
      // or with the last one, by the order of the rules, and is in it either way.
      for (const rules of [
        ['any', 'root'],
        ['root', 'any'],
      ]) {
        const both = steps('temporal', rules);
        expect(alertsOf(both, ['root', 'ana', 'ana']), String(rules)).toEqual([[0]]);
        expect(alertsOf(both, ['ana', 'root', 'ana']), String(rules)).toEqual([[0, 1]]);
        expect(alertsOf(both, ['ana', 'root', 'ana', 'root']), String(rules)).toEqual([
          [0, 1],
          [2, 3],
        ]);
      }
    });
  });
});

describe('chaining (centinela-ssh-bruteforce-success semantics)', () => {
  it('fires after a brute force and then a success from the same source', () => {
    const events = [...range(10, (i) => failed(i)), accepted(120)];
    const { of } = run(events);
    expect(of('brute')).toHaveLength(1);
    const [chained] = of('brute-success');
    expect(chained).toBeDefined();
    expect(chained?.rule.level).toBe('critical');
    expect(chained?.groupKey).toBe('source.ip=203.0.113.45');
    expect(chained?.eventIds).toEqual(events.map((e) => e.id));
  });

  it('does not fire after two failures and a success (a staff typo)', () => {
    const { names } = run([
      failed(0, '10.20.1.5', 'ana'),
      failed(5, '10.20.1.5', 'ana'),
      accepted(10, '10.20.1.5', 'ana'),
    ]);
    expect(names).toEqual([]);
  });

  it('does not fire for a success before the brute force, or from another source', () => {
    expect(
      run([accepted(0), ...range(10, (i) => failed(10 + i))]).of('brute-success'),
    ).toHaveLength(0);
    expect(
      run([...range(10, (i) => failed(i)), accepted(60, '203.0.113.99')]).of('brute-success'),
    ).toHaveLength(0);
  });

  it('does not fire when the success comes after the timespan', () => {
    expect(
      run([...range(10, (i) => failed(i)), accepted(9 + 1801)]).of('brute-success'),
    ).toHaveLength(0);
  });

  it('counts the inner firing at the time of its last event', () => {
    // Brute force ends at t=9 s; success at t=9+1800 s is exactly 30 minutes later.
    expect(
      run([...range(10, (i) => failed(i)), accepted(9 + 1800)]).of('brute-success'),
    ).toHaveLength(1);
  });
});

describe('generate (D-010)', () => {
  it('generate: false silences the referenced Sigma rules only', () => {
    const { names } = run([...range(10, (i) => failed(i)), accepted(120)]);
    expect(names).not.toContain('fail');
    expect(names).not.toContain('ok');
    expect(names).toContain('brute');
    expect(names).toContain('brute-success');
  });

  it('generate: true keeps the referenced Sigma rules alerting', () => {
    const { names } = run([marker('a', 0), marker('b', 60)]);
    // Sigma rules first (path order), then correlations in dependency and path order.
    expect(names).toEqual(['a', 'b', 'a-and-b', 'a-then-b']);
  });

  it('generate defaults to false', () => {
    // `fail` feeds brute and spray (generate: false) and brute-gt (no generate).
    expect(ruleSet.rules.find((r) => r.meta.name === 'fail')?.meta.buildingBlock).toBe(true);
    expect(ruleSet.rules.find((r) => r.meta.name === 'a')?.meta.buildingBlock).toBe(false);
  });
});

describe('generate beside the correlation, where the specification has it (S57)', () => {
  const fails = sigmaRule({
    name: 'fails',
    detection: { s: { 'event.action': 'fails' }, condition: 's' },
  });
  const many = (within?: boolean) =>
    correlationRule({
      name: 'many',
      correlation: {
        type: 'event_count',
        rules: ['fails'],
        'group-by': ['host.name'],
        timespan: '5m',
        condition: { gte: 10 },
        ...(within === undefined ? {} : { generate: within }),
      },
    });
  const load = (correlation: string) => {
    const { rules } = ruleSetFrom({ 'a/fails.yml': fails, 'a/many.yml': correlation });
    const named = (name: string) => rules.find(({ meta }) => meta.name === name)?.meta;
    return { isQuiet: named('fails')?.buildingBlock, many: named('many') };
  };

  it.each([
    ['nowhere', undefined, undefined, true],
    ['beside', undefined, 'true', false],
    ['inside', true, undefined, false],
    ['false beside', undefined, 'false', true],
    ['in both, and only one is true', false, 'true', false],
    ['in both, and only the other is true', true, 'false', false],
  ])('is read %s', (_where, inside, beside, isQuiet) => {
    const text = many(inside) + (beside === undefined ? '' : `generate: ${beside}\n`);
    expect(load(text)).toMatchObject({ isQuiet, many: { supported: true } });
  });

  it('makes the rule unsupported when it is neither yes nor no', () => {
    expect(load(`${many()}generate: sometimes\n`).many).toMatchObject({
      supported: false,
      unsupportedReason: 'correlation:invalid (generate: true or false)',
    });
  });
});

describe('what comes long after something newer of its group (S80)', () => {
  const DAY = 86_400;
  /** An attack that gets in: ten failures, a minute later the password, and the next day more. */
  const attack = (day: number) => [
    ...range(10, (i) => failed(day * DAY + i * 5)),
    accepted(day * DAY + 100, '203.0.113.45', 'root'),
    ...range(4, (i) => failed((day + 1) * DAY - 100 + i)),
  ];
  const daysOf = (candidates: readonly AlertCandidate[]) =>
    candidates.map(({ firstSeen, lastSeen }) => [firstSeen, lastSeen]);

  it('raises what it does in order, whichever file goes first', () => {
    const inOrder = run([...attack(1), ...attack(8), ...attack(15)]);
    expect(inOrder.of('brute')).toHaveLength(3);
    expect(inOrder.of('brute-success')).toHaveLength(3);
    // The newest goes first, and then each one is older than all that came before it.
    const newestFirst = run([...attack(15), ...attack(8), ...attack(1)]);
    for (const rule of ['brute', 'brute-success']) {
      expect(daysOf(newestFirst.of(rule)).reverse()).toEqual(daysOf(inOrder.of(rule)));
    }
    const eachWay = run([...attack(8), ...attack(15), ...attack(1)]);
    expect(eachWay.of('brute-success')).toHaveLength(3);
  });

  it('does not count with what is of now, which goes on as if it had not come', () => {
    const now = range(12, (i) => failed(30 * DAY + i));
    const old = range(12, (i) => failed(DAY + i));
    // One of each in turn, as when somebody uploads a log while the attack goes on.
    const mixed = now.flatMap((event, i) => [event, old[i] ?? event]);
    const { of } = run(mixed);
    expect(of('brute')).toHaveLength(2);
    expect(daysOf(of('brute'))).toEqual([
      [at(30 * DAY), at(30 * DAY + 9)],
      [at(DAY), at(DAY + 9)],
    ]);
    // Nine of each are eighteen that no window has.
    const few = [...now.slice(0, 9), ...old.slice(0, 9)];
    expect(run(few).of('brute')).toHaveLength(0);
  });

  it('is saved with the windows of now, and goes on after a restart', () => {
    const before = createEngine(ruleSet);
    for (const event of [failed(30 * DAY), ...range(6, (i) => failed(DAY + i))]) {
      expect(before.process(event)).toEqual([]);
    }
    const saved: unknown = JSON.parse(JSON.stringify(before.snapshot()));
    const after = createEngine(ruleSet);
    after.restore(saved);
    expect(after.snapshot()).toEqual(before.snapshot());
    const raised = range(4, (i) => failed(DAY + 6 + i)).flatMap((event) => after.process(event));
    expect(raised.map(({ rule }) => nameOf.get(rule.id))).toEqual(['brute']);
    expect(raised[0]?.eventIds).toHaveLength(10);
  });

  it('is forgotten a timespan after the last of it, by the clock of the detector', () => {
    const correlation = ruleSet.correlations.find((c) => c.meta.name === 'brute');
    if (!correlation) throw new Error('missing');
    const windows = windowsOf(correlation);
    const match = (time: number) => ({
      ruleId: idOf('fail'),
      time,
      value: (field: string) => ({ 'source.ip': '203.0.113.1', 'host.name': 'h' })[field],
      events: [{ id: `e-${time}`, ts: new Date(time).toISOString(), time, host: 'h' }],
    });
    const now = 30 * DAY * 1000;
    windows.add(match(now), now);
    windows.add(match(0), now);
    expect(windows.groupCount).toBe(2);
    windows.evict(now + correlation.timespanMs);
    expect(windows.groupCount).toBe(2);
    windows.evict(now + correlation.timespanMs + 1);
    expect(windows.groupCount).toBe(0);
    windows.add(match(now), now);
    windows.add(match(0), now);
    windows.clear();
    expect(windows.groupCount).toBe(0);
  });
});

describe('state', () => {
  it('evicts a group once the watermark passes its newest match plus the timespan', () => {
    const correlation = ruleSet.correlations.find((c) => c.meta.name === 'brute');
    if (!correlation) throw new Error('missing');
    const state = new CorrelationState(correlation);
    const match = (time: number, ip: string) => ({
      ruleId: idOf('fail'),
      time,
      value: (field: string) => ({ 'source.ip': ip, 'host.name': 'h' })[field],
      events: [{ id: `e-${ip}-${time}`, ts: new Date(time).toISOString(), time, host: 'h' }],
    });
    state.add(match(0, '203.0.113.1'));
    state.add(match(200_000, '203.0.113.2'));
    expect(state.groupCount).toBe(2);
    state.evict(300_000);
    expect(state.groupCount).toBe(2);
    state.evict(300_001);
    expect(state.groupCount).toBe(1);
    state.evict(500_001);
    expect(state.groupCount).toBe(0);
  });

  it('counts the timespan of a late match from the clock it was evaluated at', () => {
    const correlation = ruleSet.correlations.find((c) => c.meta.name === 'brute');
    if (!correlation) throw new Error('missing');
    const state = new CorrelationState(correlation);
    const match = (time: number) => ({
      ruleId: idOf('fail'),
      time,
      value: (field: string) => ({ 'source.ip': '203.0.113.1', 'host.name': 'h' })[field],
      events: [{ id: `e-${time}`, ts: new Date(time).toISOString(), time, host: 'h' }],
    });
    const clock = 3_600_000; // the detector is an hour ahead of this machine's events
    state.add(match(0), clock);
    // Counted from the match's own time the group would be gone at once.
    state.evict(clock);
    state.evict(clock + correlation.timespanMs);
    expect(state.groupCount).toBe(1);
    // Its next match, a second later by its own clock, finds the window open.
    state.add(match(1_000), clock + 60_000);
    expect(state.export()[0]).toMatchObject({ newest: 1_000, seen: clock + 60_000 });
    expect(state.export()[0]?.entries).toHaveLength(2);
    state.evict(clock + 60_000 + correlation.timespanMs + 1);
    expect(state.groupCount).toBe(0);
  });

  it('the engine sweeps expired groups as event time advances and on flush', () => {
    const engine = createEngine(ruleSet);
    for (let i = 0; i < 5; i += 1) engine.process(failed(i));
    engine.flush(new Date(at(10_000)));
    // A fresh burst after the flush starts from an empty window.
    const candidates = range(9, (i) => failed(10_000 + i)).flatMap((e) => engine.process(e));
    expect(candidates.filter((c) => c.rule.id === idOf('brute'))).toHaveLength(0);
    expect(engine.watermark).toBe(Date.parse(at(10_008)));
  });
});

describe('an event that two rules of one correlation match', () => {
  // "Counts events occurring in the given time frame specified by the referred Sigma rule or
  // rules" (Sigma, Event Count): an event is one, however many of the listed rules match it.
  const failure = { 'event.outcome': 'failure' };
  const count = { rules: ['any-failure', 'root-failure'], timespan: '5m' };
  const overlapping = ruleSetFrom({
    'centinela/any_failure.yml': sigmaRule({
      name: 'any-failure',
      detection: { s: failure, condition: 's' },
    }),
    'centinela/root_failure.yml': sigmaRule({
      name: 'root-failure',
      detection: { s: { ...failure, 'user.name': 'root' }, condition: 's' },
    }),
    'correlation/two.yml': correlationRule({
      name: 'two',
      correlation: {
        ...count,
        type: 'event_count',
        'group-by': ['source.ip'],
        condition: { gte: 2 },
      },
    }),
    'correlation/one.yml': correlationRule({
      name: 'one',
      correlation: {
        ...count,
        type: 'event_count',
        'group-by': ['source.ip'],
        condition: { eq: 1 },
      },
    }),
    'correlation/sum.yml': correlationRule({
      name: 'sum',
      correlation: {
        ...count,
        type: 'value_sum',
        'group-by': ['source.ip'],
        condition: { field: 'bytes', gte: 1000 },
      },
    }),
    'correlation/average.yml': correlationRule({
      name: 'average',
      correlation: {
        ...count,
        type: 'value_avg',
        'group-by': ['source.ip'],
        condition: { field: 'bytes', gte: 500 },
      },
    }),
    'correlation/both.yml': correlationRule({
      name: 'both',
      correlation: { ...count, type: 'temporal', 'group-by': ['source.ip'] },
    }),
    'correlation/aliased.yml': correlationRule({
      name: 'aliased',
      correlation: {
        ...count,
        type: 'event_count',
        'group-by': ['who'],
        condition: { gte: 2 },
        aliases: { who: { 'any-failure': 'source.ip', 'root-failure': 'host.name' } },
      },
    }),
  });
  const fired = (events: NormalizedEvent[]) => {
    const engine = createEngine(overlapping);
    const candidates = events.flatMap((event) => engine.process(event));
    candidates.push(...engine.flush(new Date(at(3600))));
    const name = new Map(overlapping.rules.map(({ meta }) => [meta.id, meta.name]));
    return candidates
      .filter(({ rule }) => rule.type === 'correlation')
      .map(({ rule, groupKey, eventIds }) => `${name.get(rule.id)} ${groupKey} ${eventIds.length}`)
      .sort();
  };
  const byRoot = (seconds: number, bytes: number, host = 'bastion-01') =>
    makeEvent({
      ts: at(seconds),
      srcIp: '203.0.113.45',
      user: 'root',
      host,
      fields: { ...failure, bytes },
    });

  it('counts it once, and adds its number once', () => {
    // One failure of root is one event: not two of them, and not 1,200 bytes.
    expect(fired([byRoot(0, 600)])).toEqual([
      'average source.ip=203.0.113.45 1',
      'both source.ip=203.0.113.45 1',
      'one source.ip=203.0.113.45 1',
    ]);
  });

  it('two such events are two', () => {
    expect(fired([byRoot(0, 600), byRoot(10, 300)])).toEqual([
      // Each rule says who in another field, so each one counts the two events in its own
      // group: the address for one, the host for the other.
      'aliased who=203.0.113.45 2',
      'aliased who=bastion-01 2',
      // Which rules matched is what a temporal one asks, and one event has both.
      'both source.ip=203.0.113.45 1',
      'both source.ip=203.0.113.45 1',
      'two source.ip=203.0.113.45 2',
    ]);
  });

  it('once in a group, also when its rules read the group in different fields', () => {
    // The host is called as the address, so both rules put the event in the same group.
    const aliased = fired([byRoot(0, 600, '203.0.113.45')]).filter((one) => one.startsWith('ali'));
    expect(aliased).toEqual([]);
  });
});
