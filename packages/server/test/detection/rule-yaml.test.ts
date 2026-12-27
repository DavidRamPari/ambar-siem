/** How the text of a rule is read (S57): the numbers that begin with a zero are texts. */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { draftFromRule } from '../../src/detection/draft.js';
import { parseRuleYaml } from '../../src/detection/rules/ruleset.js';
import { repoRoot } from '../../src/paths.js';
import { matches, ruleSetFrom, sigmaRule } from './helpers.js';

const KEYBOARDS = 'sigma/windows/registry/registry_set/registry_set_susp_keyboard_layout_load.yml';

function read(value: string): unknown {
  const parsed = parseRuleYaml(`value: ${value}`);
  if ('error' in parsed) throw new Error(parsed.error);
  return (parsed.doc as { value: unknown }).value;
}

describe('the text of a rule', () => {
  it.each([
    ['00000429', '00000429'],
    ['007', '007'],
    ['-08', '-08'],
    ['00', '00'],
  ])('keeps the zeros of %s', (written, text) => {
    expect(read(written)).toBe(text);
  });

  it.each([
    ['0', 0],
    ['4625', 4625],
    ['-1', -1],
    ['+7', 7],
    ['0x1F', 31],
    ['0o17', 15],
    ['0.5', 0.5],
    ['1e3', 1000],
    ["'4625'", '4625'],
    ['true', true],
    ['null', null],
    ['2026-12-26', '2026-12-26'],
  ])('reads %s as any other YAML 1.2', (written, value) => {
    expect(read(written)).toBe(value);
  });
});

describe('a rule with one of them', () => {
  const source = readFileSync(join(repoRoot, 'rules', KEYBOARDS), 'utf8');

  it('looks for all of it', () => {
    const { detection } = (parseRuleYaml(source) as { doc: { detection: Record<string, unknown> } })
      .doc;
    const event = (details: string) => ({
      fields: {
        TargetObject: String.raw`HKU\S-1-5-21\Keyboard Layout\Preload\2`,
        Details: details,
      },
    });
    expect(matches(detection, event('00000429'))).toBe(true);
    expect(matches(detection, event('00050429'))).toBe(true);
    expect(matches(detection, event('0000042A'))).toBe(true);
    // The Persian keyboard is not whatever has a 429 in its number.
    expect(matches(detection, event('00004290'))).toBe(false);
  });

  it('has them in the draft that somebody makes of it', () => {
    const { rules } = ruleSetFrom({ [KEYBOARDS]: source });
    const [record] = rules;
    if (record === undefined) throw new Error('no rule');
    const draft = draftFromRule(record, {
      id: '6b1f2f0e-5a77-4a57-8f0a-1f1a5b2c3d4e',
      author: 'Ana',
      today: '2026-12-26',
      language: 'en',
    });
    expect(draft).toMatch(/- 00000429\b/);
    expect(draft).toMatch(/- 00050429\b/);
  });

  it('can compare one with a number', () => {
    const early = { selection: { 'ts|hour|lt': '08' }, condition: 'selection' };
    expect(sigmaRule({ detection: early })).toContain('ts|hour|lt: "08"');
    const text = sigmaRule({ detection: early }).replace('"08"', '08');
    expect(ruleSetFrom({ 'centinela/early.yml': text }).rules[0]?.meta).toMatchObject({
      supported: true,
    });
  });
});
