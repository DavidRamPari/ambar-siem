/** What the rules have to look at, given who sends what (S29, ARCHITECTURE §5.11). */
import { join } from 'node:path';
import { coverageResponseSchema, type Feed } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createCoverageReader, type Sender } from '../../src/detection/coverage.js';
import { loadRuleSet } from '../../src/detection/index.js';
import type { RuleSet } from '../../src/detection/rules/ruleset.js';
import { repoRoot } from '../../src/paths.js';
import { correlationRule, ruleSetFrom, sigmaRule } from './helpers.js';

const PROCESSES = { product: 'windows', category: 'process_creation' };
const SECURITY = { product: 'windows', service: 'security' };
const DNS = { product: 'windows', category: 'dns_query' };
const detection = { s: { a: 'b' }, condition: 's' };

const ID = {
  process: '0f6c3f5e-1d2b-4c3a-9e8f-0000000000a1',
  security: '0f6c3f5e-1d2b-4c3a-9e8f-0000000000a2',
  dns: '0f6c3f5e-1d2b-4c3a-9e8f-0000000000a3',
  sshd: '0f6c3f5e-1d2b-4c3a-9e8f-0000000000a4',
  either: '0f6c3f5e-1d2b-4c3a-9e8f-0000000000a5',
  both: '0f6c3f5e-1d2b-4c3a-9e8f-0000000000a6',
};

const small = ruleSetFrom({
  'sigma/process.yml': sigmaRule({
    ...{ id: ID.process, name: 'process', logsource: PROCESSES, detection },
    tags: ['attack.execution', 'attack.t1059'],
  }),
  'sigma/security.yml': sigmaRule({
    ...{ id: ID.security, name: 'security', logsource: SECURITY, detection },
    tags: ['attack.persistence', 'attack.t1136'],
  }),
  'sigma/dns.yml': sigmaRule({
    ...{ id: ID.dns, name: 'dns', logsource: DNS, detection },
    tags: ['attack.command-and-control', 'attack.t1071', 'attack.execution', 'attack.t1059'],
  }),
  'sigma/sshd.yml': sigmaRule({ id: ID.sshd, name: 'sshd', detection }),
  'correlation/either.yml': correlationRule({
    ...{ id: ID.either, name: 'either' },
    correlation: {
      type: 'event_count',
      rules: ['process', 'dns'],
      'group-by': ['host.name'],
      timespan: '5m',
      condition: { gte: 5 },
    },
  }),
  'correlation/both.yml': correlationRule({
    ...{ id: ID.both, name: 'both' },
    correlation: {
      type: 'temporal',
      rules: ['process', 'security'],
      'group-by': ['host.name'],
      timespan: '5m',
    },
  }),
});

const machine = (host: string, ...arrivals: string[]): Sender => ({
  host,
  byHand: false,
  arrivals,
});

function read(ruleSet: RuleSet, senders: readonly Sender[], off: readonly string[] = []) {
  const coverage = createCoverageReader(ruleSet)(senders);
  const rules = ruleSet.rules.map(({ meta }) => ({ ...meta, enabled: !off.includes(meta.id) }));
  return {
    waits: (id: string) => coverage.waits(id),
    waitingByTechnique: coverage.waitingByTechnique(rules),
    summary: coverage.summary(rules),
  };
}

const waiting = (senders: readonly Sender[]) => {
  const coverage = read(small, senders);
  return Object.entries(ID).flatMap(([name, id]) => (coverage.waits(id) ? [name] : []));
};

describe('a rule', () => {
  it('waits while nothing that it looks at arrives', () => {
    expect(waiting([])).toEqual(Object.keys(ID));
    expect(waiting([machine('pc-1', 'windows_security windows|security|')])).toEqual([
      ...['process', 'dns', 'sshd', 'either', 'both'],
    ]);
  });

  it('does not mind who sends it', () => {
    for (const feed of ['windows_sysmon', 'windows_security']) {
      expect(waiting([machine('pc-1', `${feed} windows||process_creation`)])).not.toContain(
        'process',
      );
    }
  });

  it('that counts what others match needs one of them, and one that waits for all, all', () => {
    const processes = 'windows_sysmon windows||process_creation';
    expect(waiting([machine('pc-1', processes)])).toEqual(['security', 'dns', 'sshd', 'both']);
    expect(
      waiting([machine('pc-1', processes), machine('pc-2', 'windows_security windows|security|')]),
    ).toEqual(['dns', 'sshd']);
  });

  it('that waits for two of its three rules needs the logs of two, and not of one', () => {
    // With the logs of one it was said to have something to look at, and nothing could trigger it.
    const two = (type: string, rules: string[]) =>
      ruleSetFrom({
        'sigma/process.yml': sigmaRule({
          id: ID.process,
          name: 'process',
          logsource: PROCESSES,
          detection,
        }),
        'sigma/security.yml': sigmaRule({
          id: ID.security,
          name: 'security',
          logsource: SECURITY,
          detection,
        }),
        'sigma/dns.yml': sigmaRule({ id: ID.dns, name: 'dns', logsource: DNS, detection }),
        'correlation/two.yml': correlationRule({
          ...{ id: ID.both, name: 'two' },
          correlation: {
            ...{ type, rules, 'group-by': ['host.name'], timespan: '5m' },
            condition: { gte: 2 },
          },
        }),
      });
    const processes = machine('pc-1', 'windows_sysmon windows||process_creation');
    const security = machine('pc-2', 'windows_security windows|security|');
    for (const type of ['temporal', 'temporal_ordered']) {
      const rules = two(type, ['process', 'security', 'dns']);
      expect(rules.rule(ID.both)?.meta.supported).toBe(true);
      expect([type, read(rules, [processes]).waits(ID.both)]).toEqual([type, true]);
      expect([type, read(rules, [processes, security]).waits(ID.both)]).toEqual([type, false]);
    }
    // In a sequence one rule can be two of the steps, and then its logs are enough.
    const twice = two('temporal_ordered', ['process', 'process', 'dns']);
    expect(read(twice, [processes]).waits(ID.both)).toBe(false);
    expect(read(twice, [security]).waits(ID.both)).toBe(true);
  });

  it('for an antivirus is ready when Defender says that it is alive', () => {
    const rules = ruleSetFrom({
      'sigma/av.yml': sigmaRule({ id: ID.dns, logsource: { category: 'antivirus' }, detection }),
    });
    expect(read(rules, []).waits(ID.dns)).toBe(true);
    const alive = machine('pc-1', 'windows_channels windows|windefend|');
    expect(read(rules, [alive]).waits(ID.dns)).toBe(false);
  });

  it('that cannot run does not wait', () => {
    const rules = ruleSetFrom({
      'sigma/x.yml': sigmaRule({ id: ID.dns, detection: { s: { 'a|nope': 1 }, condition: 's' } }),
    });
    expect(rules.rule(ID.dns)?.meta.supported).toBe(false);
    expect(read(rules, []).waits(ID.dns)).toBe(false);
  });
});

describe('what to connect', () => {
  const feeds = (senders: readonly Sender[], off?: readonly string[]) =>
    new Map(read(small, senders, off).summary.feeds.map((one) => [one.feed, one]));

  it('is what more rules wait for first, with what each would let them see', () => {
    const { summary } = read(small, []);
    expect(coverageResponseSchema.parse(summary)).toEqual({
      rules: { enabled: 6, waiting: 6 },
      // Those above, and the ones that the helpers give to a rule and to a correlation.
      techniques: { withRules: 5, seen: 0 },
      feeds: [
        {
          feed: 'windows_sysmon',
          ...{ rules: 2, waiting: 2, techniques: 2, arrives: false },
          machines: { sending: 0, without: 0 },
          missing: [
            { logsource: DNS, rules: 1 },
            { logsource: PROCESSES, rules: 1 },
          ],
        },
        {
          feed: 'windows_security',
          ...{ rules: 2, waiting: 2, techniques: 2, arrives: false },
          machines: { sending: 0, without: 0 },
          missing: [
            { logsource: SECURITY, rules: 1 },
            { logsource: PROCESSES, rules: 1 },
          ],
        },
        {
          feed: 'linux_logs',
          ...{ rules: 1, waiting: 1, techniques: 1, arrives: false },
          machines: { sending: 0, without: 0 },
          missing: [{ logsource: { product: 'linux', service: 'sshd' }, rules: 1 }],
        },
      ],
      unknown: 0,
    });
  });

  it('counts the machines that send it, and those of the same system that do not', () => {
    const now = feeds([
      machine('pc-1', 'windows_sysmon windows||process_creation'),
      machine('pc-1', 'windows_security windows|security|'),
      machine('pc-2', 'windows_security windows|security|'),
      machine('srv-1', 'linux_logs linux|sshd|'),
    ]);
    expect(now.get('windows_sysmon')).toMatchObject({
      ...{ arrives: true, waiting: 1, techniques: 1 },
      machines: { sending: 1, without: 1 },
      // It arrives, and nobody has sent this of it.
      missing: [{ logsource: DNS, rules: 1 }],
    });
    expect(now.get('windows_security')?.machines).toEqual({ sending: 2, without: 0 });
    expect(now.get('linux_logs')?.machines).toEqual({ sending: 1, without: 0 });
  });

  it('counts a technique only while no rule can see it', () => {
    // T1059 is also of the rule about DNS, which goes on waiting.
    const now = feeds([machine('pc-1', 'windows_security windows||process_creation')]);
    expect(now.get('windows_sysmon')).toMatchObject({ waiting: 1, techniques: 1 });
    const { waitingByTechnique } = read(small, [
      machine('pc-1', 'windows_security windows||process_creation'),
    ]);
    expect(waitingByTechnique.get('T1059')).toBe(1);
    expect(waitingByTechnique.get('T1071')).toBe(1);
  });

  it('leaves out the rules that are off, and what no rule looks at', () => {
    expect([...feeds([], [ID.sshd]).keys()]).toEqual(['windows_sysmon', 'windows_security']);
    expect(read(small, [], [ID.sshd]).summary.rules).toEqual({ enabled: 5, waiting: 5 });
  });

  it('knows a file that somebody uploads from a machine that sends', () => {
    const uploaded = { ...machine('srv-1', 'linux_logs linux|sshd|'), byHand: true };
    expect(feeds([uploaded]).get('linux_logs')).toMatchObject({
      ...{ arrives: true, waiting: 0 },
      machines: { sending: 0, without: 0 },
    });
  });

  it('says of how many machines it is not known yet', () => {
    const unknown = { host: 'pc-1', byHand: false, arrivals: null };
    const uploaded = { host: 'pc-2', byHand: true, arrivals: null };
    expect(read(small, [unknown, unknown, uploaded]).summary.unknown).toBe(1);
    expect(read(small, [machine('pc-1')]).summary.unknown).toBe(0);
  });
});

describe('the rules of the repository', () => {
  const ruleSet = loadRuleSet(join(repoRoot, 'rules'));
  const all = read(ruleSet, []);

  it('all have something to connect', () => {
    const feeds = new Map(all.summary.feeds.map((one) => [one.feed, one]));
    expect(all.summary.rules.waiting).toBe(all.summary.rules.enabled);
    expect([...feeds.keys()].sort()).toEqual(
      [
        ...['fortigate', 'mikrotik', 'linux_logs', 'linux_sysmon', 'm365'],
        ...['threat_lists', 'web_access'],
        ...['windows_channels', 'windows_powershell', 'windows_security', 'windows_sysmon'],
      ].sort(),
    );
    const everything = [...feeds.values()].flatMap(({ feed, missing }) =>
      missing.map(({ logsource: { product = '', service = '', category = '' } }) =>
        `${feed} ${product}|${service}|${category}`.toLowerCase(),
      ),
    );
    const { summary } = read(ruleSet, [machine('all', ...everything)]);
    expect(summary.rules.waiting).toBe(0);
    expect(summary.techniques.seen).toBe(summary.techniques.withRules);
  });

  it('say first what more of them wait for', () => {
    const fromMore = (counts: number[]) => counts.every((n, i) => n <= (counts[i - 1] ?? n));
    expect(fromMore(all.summary.feeds.map(({ waiting: count }) => count))).toBe(true);
    for (const { feed, missing } of all.summary.feeds) {
      expect(fromMore(missing.map(({ rules }) => rules)), feed).toBe(true);
    }
    expect(all.summary.feeds[0]?.missing[0]).toMatchObject({ logsource: PROCESSES });
  });

  it('are mostly about Windows, and most of those about Sysmon', () => {
    const count = (feed: Feed) => all.summary.feeds.find((one) => one.feed === feed)?.rules ?? 0;
    expect(all.summary.feeds[0]?.feed).toBe('windows_sysmon');
    expect(count('windows_sysmon')).toBeGreaterThan(all.summary.rules.enabled / 2);
  });
});
