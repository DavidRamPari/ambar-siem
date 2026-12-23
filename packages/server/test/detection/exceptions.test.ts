/** Exceptions in the engine (S26): what they leave out, until when, and what they never touch. */
import type { ExceptionCondition, FieldValue } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createEngine } from '../../src/detection/engine.js';
import { EventView } from '../../src/detection/event-view.js';
import { conditionsTest, type ExceptionInForce } from '../../src/detection/exceptions.js';
import { correlationRule, makeEvent, ruleSetFrom, sigmaRule } from './helpers.js';

const START = Date.parse('2026-12-01T10:00:00Z');
const MINUTE = 60_000;
const NEVER = Date.parse('2027-12-01T00:00:00Z');

const holds = (conditions: ExceptionCondition[], fields: Record<string, FieldValue>) =>
  conditionsTest(conditions)(new EventView({ message: '', fields }));

const one = (field: string, kind: ExceptionCondition['kind'], ...values: string[]) => [
  { field, kind, values },
];

describe('the conditions of an exception', () => {
  it.each<[ExceptionCondition['kind'], string, FieldValue, boolean]>([
    ['is', '/usr/bin/rsync', '/usr/bin/rsync', true],
    ['is', '/USR/bin/rsync', '/usr/bin/RSYNC', true],
    ['is', '/usr/bin/rsync', '/usr/bin/rsync2', false],
    ['is', '4625', 4625, true],
    ['is', 'true', true, true],
    ['is', 'a', null, false],
    ['starts', 'C:\\Windows\\', 'c:\\windows\\system32\\cmd.exe', true],
    ['starts', 'C:\\Windows\\', 'D:\\C:\\Windows\\', false],
    ['ends', '\\cmd.exe', 'C:\\Windows\\System32\\cmd.exe', true],
    ['ends', '\\cmd.exe', 'C:\\cmd.exe.txt', false],
    ['contains', 'backup', 'nightly-BACKUP-2', true],
    ['contains', 'backup', 'back up', false],
    // What an exception looks for is what it says: these are no wildcards.
    ['is', 'a*', 'abc', false],
    ['is', 'a*', 'a*', true],
    ['contains', '??.', 'ab.', false],
    ['contains', '\\*\\', 'C:\\*\\x', true],
    ['network', '10.0.0.0/24', '10.0.0.7', true],
    ['network', '10.0.0.0/24', '10.0.1.7', false],
    ['network', '10.0.0.7', '10.0.0.7', true],
    ['network', '10.0.0.7', '10.0.0.70', false],
    ['network', '10.0.0.0/24', '::ffff:10.0.0.7', true],
    ['network', '2001:db8::/32', '2001:db8::1', true],
    ['network', '2001:db8::1', '2001:DB8:0::1', true],
    ['network', '10.0.0.0/24', '2001:db8::1', false],
    ['network', '10.0.0.0/24', 'localhost', false],
  ])('%s %j, and the event says %j: %s', (kind, wanted, said, expected) => {
    expect(holds(one('f', kind, wanted), { f: said })).toBe(expected);
  });

  it('one value of a condition is enough, and all the conditions have to hold', () => {
    const both = [
      ...one('user.name', 'is', 'backup', 'root'),
      ...one('host.name', 'starts', 'db-'),
    ];
    expect(holds(both, { 'user.name': 'root', 'host.name': 'db-01' })).toBe(true);
    expect(holds(both, { 'user.name': 'ana', 'host.name': 'db-01' })).toBe(false);
    expect(holds(both, { 'user.name': 'root', 'host.name': 'web-01' })).toBe(false);
    expect(holds(both, { 'user.name': 'root' })).toBe(false);
  });

  it('without conditions it holds for nothing', () => {
    expect(holds([], { f: 'a' })).toBe(false);
  });

  it('finds a field without regard to upper and lower case, as rules do', () => {
    expect(holds(one('commandline', 'is', 'id'), { CommandLine: 'id' })).toBe(true);
  });
});

const FAILED = '11111111-1111-4111-8111-111111111111';
const OPENED = '22222222-2222-4222-8222-222222222222';
const BRUTE = '33333333-3333-4333-8333-333333333333';
const CHAIN = '44444444-4444-4444-8444-444444444444';
const SILENT = '55555555-5555-4555-8555-555555555555';

const action = (name: string) => ({ s: { 'event.action': name }, condition: 's' });

const ruleSet = () =>
  ruleSetFrom({
    'centinela/failed.yml': sigmaRule({ id: FAILED, level: 'low', detection: action('failed') }),
    'centinela/opened.yml': sigmaRule({ id: OPENED, level: 'low', detection: action('opened') }),
    'correlation/brute.yml': correlationRule({
      id: BRUTE,
      name: 'brute',
      correlation: {
        type: 'event_count',
        rules: [FAILED],
        generate: true,
        'group-by': ['source.ip', 'host.name'],
        timespan: '10m',
        condition: { gte: 3 },
      },
    }),
    'correlation/chain.yml': correlationRule({
      id: CHAIN,
      name: 'chain',
      correlation: {
        type: 'temporal_ordered',
        rules: ['brute', OPENED],
        generate: true,
        'group-by': ['source.ip'],
        timespan: '10m',
      },
    }),
    'correlation/silent.yml': correlationRule({
      id: SILENT,
      name: 'silent',
      correlation: {
        type: 'event_count',
        rules: [OPENED],
        generate: true,
        'group-by': ['host.name'],
        timespan: '1h',
        condition: { eq: 0 },
      },
    }),
  });

let ids = 0;
const exception = (
  ruleId: string | null,
  conditions: ExceptionCondition[],
  until = NEVER,
): ExceptionInForce => ({ id: `exception ${(ids += 1)}`, ruleId, conditions, until });

const event = (name: string, minute: number, { ip = '10.0.0.9', host = 'web-01' } = {}) =>
  makeEvent({
    ts: new Date(START + minute * MINUTE).toISOString(),
    srcIp: ip,
    host,
    fields: { 'event.action': name },
  });

function run(
  exceptions: ExceptionInForce[],
  events: ReturnType<typeof event>[],
  until = START + 20 * MINUTE,
) {
  const engine = createEngine(ruleSet());
  engine.setExceptions(exceptions);
  const candidates = events.flatMap((e) => engine.process(e));
  candidates.push(...engine.flush(new Date(until)));
  return { engine, raised: candidates.map((c) => c.rule.id), leftOut: engine.takeLeftOut() };
}

describe('exceptions in the engine', () => {
  const failures = [0, 1, 2].map((minute) => event('failed', minute));

  it('leave out what they say of their rule, and count it', () => {
    const own = exception(FAILED, one('source.ip', 'is', '10.0.0.9'));
    const { raised, leftOut } = run([own], [...failures, event('failed', 3, { ip: '10.0.0.8' })]);
    expect(raised).toEqual([BRUTE, FAILED]);
    expect(leftOut).toEqual([{ exceptionId: own.id, times: 3, last: '2026-12-01T10:02:00.000Z' }]);
  });

  it('do not touch the correlations that use the rule', () => {
    const { raised } = run([exception(FAILED, one('host.name', 'is', 'web-01'))], failures);
    expect(raised).toEqual([BRUTE]);
  });

  it('of a correlation look at what its events have in common', () => {
    const own = exception(BRUTE, [
      ...one('source.ip', 'network', '10.0.0.0/24'),
      ...one('host.name', 'is', 'web-01'),
    ]);
    const { raised, leftOut } = run([own], failures);
    expect(raised).toEqual([FAILED, FAILED, FAILED]);
    expect(leftOut).toEqual([{ exceptionId: own.id, times: 1, last: '2026-12-01T10:02:00.000Z' }]);
    const elsewhere = failures.map((e) => ({ ...e, host: 'db-01' }));
    const moved = elsewhere.map((e) => ({ ...e, fields: { ...e.fields, 'host.name': 'db-01' } }));
    expect(run([own], moved).raised).toContain(BRUTE);
  });

  it('of a correlation do not touch the ones that go on from it', () => {
    const { raised } = run(
      [exception(BRUTE, one('source.ip', 'is', '10.0.0.9'))],
      [...failures, event('opened', 4)],
    );
    expect(raised).not.toContain(BRUTE);
    expect(raised).toContain(CHAIN);
  });

  it('never make a silence out of what they leave out', () => {
    const opened = [0, 30, 60, 90].map((minute) => event('opened', minute));
    const own = exception(OPENED, one('host.name', 'is', 'web-01'));
    const { raised } = run([own], opened, START + 100 * MINUTE);
    expect(raised).toEqual([]);
    // It does fall silent afterwards, and an exception of the one that waits for it can say so.
    const later = START + 200 * MINUTE;
    expect(run([own], opened, later).raised).toEqual([SILENT]);
    const silence = exception(SILENT, one('host.name', 'is', 'web-01'));
    expect(run([own, silence], opened, later).raised).toEqual([]);
  });

  it('for every rule are for every rule', () => {
    const every = exception(null, one('source.ip', 'is', '10.0.0.9'));
    const { raised, leftOut } = run([every], [...failures, event('opened', 4)]);
    // Three failures, a brute force, an opened session and what goes on from the brute force.
    expect(raised).toEqual([]);
    expect(leftOut).toEqual([
      { exceptionId: every.id, times: 6, last: '2026-12-01T10:04:00.000Z' },
    ]);
  });

  it('for every rule do not count what a rule that raises no alerts of its own finds', () => {
    const engine = createEngine(
      ruleSetFrom({
        'centinela/failed.yml': sigmaRule({ id: FAILED, detection: action('failed') }),
        'correlation/brute.yml': correlationRule({
          id: BRUTE,
          name: 'brute',
          correlation: {
            type: 'event_count',
            rules: [FAILED],
            'group-by': ['source.ip'],
            timespan: '10m',
            condition: { gte: 3 },
          },
        }),
      }),
    );
    const every = exception(null, one('source.ip', 'is', '10.0.0.9'));
    engine.setExceptions([every]);
    expect(failures.flatMap((e) => engine.process(e))).toEqual([]);
    expect(engine.takeLeftOut()).toMatchObject([{ exceptionId: every.id, times: 1 }]);
  });

  it('count what two of them leave out once, for the one of the rule', () => {
    const every = exception(null, one('source.ip', 'is', '10.0.0.9'));
    const own = exception(FAILED, one('source.ip', 'is', '10.0.0.9'));
    expect(run([every, own], failures).leftOut).toEqual([
      { exceptionId: own.id, times: 3, last: '2026-12-01T10:02:00.000Z' },
      { exceptionId: every.id, times: 1, last: '2026-12-01T10:02:00.000Z' },
    ]);
  });

  it('end at their time by the time of the events', () => {
    const own = exception(FAILED, one('host.name', 'is', 'web-01'), START + MINUTE);
    // One a moment before the end, one at the end, and one that arrives later and is older.
    const before = event('failed', 0.999);
    const { raised, leftOut } = run([own], [before, event('failed', 1), event('failed', 0.5)]);
    expect(raised).toEqual([FAILED, BRUTE]);
    expect(leftOut[0]?.times).toBe(2);
  });

  it('go by the time at which an event from the future is detected', () => {
    const engine = createEngine(ruleSet());
    engine.setExceptions([exception(FAILED, one('host.name', 'is', 'web-01'), START + MINUTE)]);
    expect(engine.process(event('failed', 60), START)).toEqual([]);
    expect(engine.process(event('failed', 60), START + 2 * MINUTE)).toHaveLength(1);
  });

  it('take the place of the ones there were, and what those left out is still told', () => {
    const engine = createEngine(ruleSet());
    const own = exception(FAILED, one('host.name', 'is', 'web-01'));
    engine.setExceptions([own]);
    expect(engine.process(event('failed', 0))).toEqual([]);
    engine.setExceptions([]);
    expect(engine.process(event('failed', 1))).toHaveLength(1);
    expect(engine.takeLeftOut()).toEqual([
      { exceptionId: own.id, times: 1, last: '2026-12-01T10:00:00.000Z' },
    ]);
    expect(engine.takeLeftOut()).toEqual([]);
  });

  it('leave out and do not count what happened before they are asked to count', () => {
    const engine = createEngine(ruleSet());
    const own = exception(FAILED, one('host.name', 'is', 'web-01'));
    engine.setExceptions([own], START + 2 * MINUTE);
    expect(failures.flatMap((e) => engine.process(e)).map((c) => c.rule.id)).toEqual([BRUTE]);
    expect(engine.takeLeftOut()).toEqual([
      { exceptionId: own.id, times: 1, last: '2026-12-01T10:02:00.000Z' },
    ]);
  });
});

describe('the level that is chosen for a rule', () => {
  it('is the one of its alerts, and the rule says which one it had', () => {
    const engine = createEngine(ruleSet());
    const level = () => engine.process(event('failed', 0))[0]?.rule.level;
    const meta = (id: string) => engine.rules().find((rule) => rule.id === id);
    expect(level()).toBe('low');
    expect(meta(FAILED)).not.toHaveProperty('authorLevel');

    expect(engine.setRuleLevel(FAILED.toUpperCase(), 'critical')).toBe(true);
    expect(level()).toBe('critical');
    expect(meta(FAILED)).toMatchObject({ level: 'critical', authorLevel: 'low' });
    expect(meta(OPENED)).toMatchObject({ level: 'low' });

    expect(engine.setRuleLevel(FAILED, null)).toBe(true);
    expect(level()).toBe('low');
    expect(meta(FAILED)).not.toHaveProperty('authorLevel');
  });

  it('that its author gave it is no change', () => {
    const engine = createEngine(ruleSet());
    engine.setRuleLevel(FAILED, 'low');
    expect(engine.rules().find((rule) => rule.id === FAILED)).not.toHaveProperty('authorLevel');
  });

  it('is also that of a correlation', () => {
    const engine = createEngine(ruleSet());
    engine.setRuleLevel(BRUTE, 'medium');
    const raised = [0, 1, 2].flatMap((minute) => engine.process(event('failed', minute)));
    expect(raised.find((c) => c.rule.id === BRUTE)?.rule.level).toBe('medium');
  });

  it('of a rule that is not there cannot be chosen', () => {
    const engine = createEngine(ruleSet());
    expect(engine.setRuleLevel('66666666-6666-4666-8666-666666666666', 'high')).toBe(false);
  });
});
