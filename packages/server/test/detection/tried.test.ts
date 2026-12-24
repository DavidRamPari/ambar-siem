import type { NormalizedEvent } from '@centinela/shared';
import { join } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { checkRule } from '../../src/detection/check.js';
import { loadRuleSet, type RuleSet } from '../../src/detection/index.js';
import { closeness, createTrial, type Trial } from '../../src/detection/tried.js';
import { repoRoot } from '../../src/paths.js';

const event = (fields: NormalizedEvent['fields'], over: Partial<NormalizedEvent> = {}) =>
  ({
    id: '01930f6e-8a4b-7c2d-9e1f-000000000001',
    ts: '2026-12-23T12:00:00.000Z',
    ingestedAt: '2026-12-23T12:00:00.000Z',
    source: 'sysmon',
    host: 'ws-1',
    category: 'process',
    action: 'process_started',
    outcome: 'unknown',
    message: 'a program began',
    fields,
    logsources: [{ product: 'windows', category: 'process_creation' }],
    ...over,
  }) satisfies NormalizedEvent;

describe('trying an event with a rule', () => {
  let ruleSet: RuleSet;
  beforeAll(() => {
    ruleSet = loadRuleSet(join(repoRoot, 'rules'));
  });

  function trialOf(detection: string): Trial {
    const text = `title: x\nid: 11111111-1111-4111-8111-111111111111\nlogsource:\n    product: windows\n    category: process_creation\ndetection:\n${detection}\nlevel: low\n`;
    const { loaded, problems } = checkRule(text, { ruleSet });
    const trial = loaded && createTrial(loaded.record);
    if (!trial) throw new Error(JSON.stringify(problems));
    return trial;
  }

  it('says of each thing what the event has there', () => {
    const { look } = trialOf(`    selection:
        Image|endswith: '\\powershell.exe'
        CommandLine|contains: ' -enc '
    filter:
        User|contains: 'SYSTEM'
    condition: selection and not filter`);
    expect(
      look(event({ Image: 'C:\\x\\powershell.exe', CommandLine: 'powershell -file a' })),
    ).toMatchObject({
      matched: false,
      otherLogs: false,
      parts: [
        {
          name: 'selection',
          matched: false,
          leavesOut: false,
          items: [
            { key: 'Image|endswith', matched: true, said: 'C:\\x\\powershell.exe' },
            { key: 'CommandLine|contains', matched: false, said: 'powershell -file a' },
          ],
        },
        {
          name: 'filter',
          matched: false,
          leavesOut: true,
          items: [{ key: 'User|contains', matched: false, said: null }],
        },
      ],
    });
    const all = { Image: 'C:\\x\\powershell.exe', CommandLine: 'powershell -enc AA' };
    expect(look(event(all)).matched).toBe(true);
    const left = look(event({ ...all, User: 'NT AUTHORITY\\SYSTEM' }));
    expect(left.matched).toBe(false);
    expect(left.parts[1]).toMatchObject({ matched: true, leavesOut: true });
  });

  it('shows the alternative that comes closest', () => {
    const { look } = trialOf(`    selection:
        - Image: 'a'
          User: 'b'
        - Image: 'c'
          User: 'd'
    condition: selection`);
    expect(look(event({ Image: 'x', User: 'd' })).parts[0]?.items).toEqual([
      { key: 'Image', matched: false, said: 'x' },
      { key: 'User', matched: true, said: 'd' },
    ]);
  });

  it('knows what is left out under a not of a not, and in a list', () => {
    const { look } = trialOf(`    one:
        Image: 'a'
    two:
        Image: 'b'
    filter_x:
        User: 'c'
    condition: not (not one or two) and not 1 of filter_*`);
    expect(
      look(event({ Image: 'a' })).parts.map(({ name, leavesOut }) => [name, leavesOut]),
    ).toEqual([
      ['one', false],
      ['two', true],
      ['filter_x', true],
    ]);
    expect(look(event({ Image: 'a' })).matched).toBe(true);
  });

  it('looks for words in the whole line, and cuts what is too long', () => {
    const { look } = trialOf(`    words:
        - 'began'
    condition: words`);
    const [part] = look(event({}, { message: `a program began ${'x'.repeat(500)}` })).parts;
    expect(part?.items).toEqual([
      {
        key: 'keywords',
        matched: true,
        said: expect.stringMatching(/^a program began x{224}…$/) as string,
      },
    ]);
  });

  it('does not match an event of other logs, and says so', () => {
    const { look, looksAt } = trialOf(`    selection:
        Image: 'a'
    condition: selection`);
    const other = event({ Image: 'a' }, { logsources: [{ product: 'linux', service: 'sshd' }] });
    expect(looksAt(other)).toBe(false);
    expect(look(other)).toMatchObject({
      matched: false,
      otherLogs: true,
      parts: [{ matched: true }],
    });
  });

  it('knows which of two events comes closer', () => {
    const { look } = trialOf(`    selection:
        Image|endswith: '\\cmd.exe'
        CommandLine|contains: 'whoami'
    filter:
        User: 'SYSTEM'
    condition: selection and not filter`);
    const far = look(event({ Image: 'x' }));
    const near = look(event({ Image: '\\cmd.exe' }));
    const filtered = look(event({ Image: '\\cmd.exe', User: 'SYSTEM' }));
    expect(closeness(near)).toBeGreaterThan(closeness(far));
    expect(closeness(near)).toBeGreaterThan(closeness(filtered));
  });

  it('is not for a correlation', () => {
    const many = ruleSet.correlations[0];
    const record = many && ruleSet.rule(many.meta.id);
    expect(record && createTrial(record)).toBeNull();
  });
});
