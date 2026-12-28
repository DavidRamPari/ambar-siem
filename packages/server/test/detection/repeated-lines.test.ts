/**
 * The lines that rsyslog folds (S75). Ubuntu has `$RepeatedMsgReduction on` in `rsyslog.conf`: a
 * line that is the same as the one before is not written, and what comes after says how many there
 * were. An SSH connection that tries six passwords leaves two lines that say `Failed password`, so
 * whoever tried them one connection after another was never seen (unseen review).
 */
import { join } from 'node:path';
import type { NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { timesOf } from '../../src/detection/correlation/state.js';
import { createEngine } from '../../src/detection/engine.js';
import { loadRuleSet } from '../../src/detection/index.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';
import { at, correlationRule, makeEvent, ruleSetFrom, sigmaRule } from './helpers.js';

const T0 = Date.parse('2026-12-27T19:00:00Z');
const rules = loadRuleSet(join(repoRoot, 'rules'));
const parser = createParserRegistry().get('linux_auth');

/** What OpenSSH 9.6p1 and rsyslog 8.2312 write of a connection with six wrong passwords. */
const connection = (start: number, port: number): Array<[number, string]> => {
  const failed = `Failed password for ana from 203.0.113.45 port ${port} ssh2`;
  return [
    [start + 2, failed],
    [start + 16, `message repeated 5 times: [ ${failed}]`],
    [
      start + 16,
      `Disconnecting authenticating user ana 203.0.113.45 port ${port}: Too many authentication failures [preauth]`,
    ],
  ];
};

function read([seconds, message]: readonly [number, string]): NormalizedEvent {
  const ts = new Date(T0 + seconds * 1000).toISOString();
  const result = parser?.parse(`${ts} web-01 sshd[28277]: ${message}`, {
    source: 'linux_auth',
    host: 'web-01',
    receivedAt: new Date(T0 + 3_600_000),
    timezone: 'UTC',
  });
  if (!result?.ok) throw new Error(`unparsed: ${message}`);
  return { ...makeEvent({ ts }), ...result.event };
}

describe('a line that rsyslog folded', () => {
  it('counts for the lines that it stands for', () => {
    const engine = createEngine(rules);
    const lines = [0, 17, 34, 51].flatMap((start, i) => connection(start, 40_000 + i));
    const alerts = lines.map(read).flatMap((event) => engine.process(event));
    const brute = alerts.filter(
      ({ rule }) => rule.title === 'SSH brute force from a single source',
    );
    // Twenty-four wrong passwords in 68 seconds: twice ten.
    expect(brute).toHaveLength(2);
    expect(brute[0]).toMatchObject({
      groupKey: 'source.ip=203.0.113.45,host.name=web-01',
      firstSeen: new Date(T0 + 2000).toISOString(),
      lastSeen: new Date(T0 + 33_000).toISOString(),
    });
    // The alert has the lines that there are.
    expect(brute[0]?.eventIds).toHaveLength(4);
  });

  it('is not ten accounts because it says ten times', () => {
    const engine = createEngine(rules);
    const folded = read([
      1,
      'message repeated 40 times: [ Failed password for ana from 203.0.113.45 port 40000 ssh2]',
    ]);
    const titles = engine.process(folded).map(({ rule }) => rule.title);
    expect(titles).toEqual(['SSH brute force from a single source']);
  });

  it.each([
    [null, 1],
    [0, 1],
    [1, 1],
    [2, 2],
    [7.9, 7],
    ['5', 1],
    [1000, 1000],
    [999_999_999_999_999, 1000],
  ])('says %s and counts for %d', (said, times) => {
    expect(timesOf({ fields: { 'syslog.repeat_count': said } })).toBe(times);
  });
});

/** Every type that counts or adds up, with an event that says 4 times and one that says nothing. */
describe('what a folded line counts for', () => {
  const run = (correlation: Record<string, unknown>, folded: readonly number[]) => {
    const engine = createEngine(
      ruleSetFrom({
        'centinela/a.yml': sigmaRule({
          name: 'a',
          detection: { s: { 'event.action': 'a' }, condition: 's' },
        }),
        'correlation/x.yml': correlationRule({
          name: 'x',
          correlation: { rules: ['a'], 'group-by': ['user.name'], timespan: '10m', ...correlation },
        }),
      }),
    );
    const events = folded.map((times, i) =>
      makeEvent({
        ts: at(i),
        user: 'ana',
        fields: { 'event.action': 'a', bytes: i, 'syslog.repeat_count': times },
      }),
    );
    const alerts = events.flatMap((event) => {
      const saved: unknown = JSON.parse(JSON.stringify(engine.snapshot()));
      engine.restore(saved);
      return engine.process(event);
    });
    return [...alerts, ...engine.flush(new Date(at(3600)))].length;
  };
  const bytes = { field: 'bytes' };

  it.each([
    ['event_count', { gte: 5 }, [4, 1], 1],
    ['event_count', { gte: 6 }, [4, 1], 0],
    // More than are kept one by one.
    ['event_count', { gte: 1500 }, [900, 600], 1],
    ['event_count', { gte: 1501 }, [900, 600], 0],
    ['event_count', { gte: 1, lte: 4 }, [4], 1],
    ['event_count', { gte: 1, lte: 4 }, [4, 1], 0],
    // Its number, as many times: 0 × 4 + 1 × 3 + 2 × 1.
    ['value_sum', { gte: 5, ...bytes }, [4, 3, 1], 1],
    ['value_sum', { gte: 6, ...bytes }, [4, 3, 1], 0],
    ['value_avg', { lte: 0.63, ...bytes }, [4, 3, 1], 1],
    ['value_median', { eq: 0.5, ...bytes }, [4, 3, 1], 1],
    // A value is one however many times it is said.
    ['value_count', { gte: 3, ...bytes }, [4, 3], 0],
    ['value_count', { gte: 2, ...bytes }, [4, 3], 1],
  ])('%s %o of %o is %d', (type, condition, folded, alerts) => {
    expect(run({ type, condition }, folded)).toBe(alerts);
  });
});
