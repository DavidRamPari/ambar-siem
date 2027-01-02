import type { NormalizedEvent } from '@centinela/shared';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { beforeAll, describe, expect, it } from 'vitest';
import { readContentDir } from '../../src/content/validate.js';
import { fixtureFields } from '../../src/content/schema.js';
import { checkRule } from '../../src/detection/check.js';
import { draftFromEvent, draftFromRule, exampleDraft, quoted } from '../../src/detection/draft.js';
import { loadRuleSet, type RuleSet } from '../../src/detection/index.js';
import { parseRuleYaml } from '../../src/detection/rules/ruleset.js';
import {
  compilePattern,
  parseSigmaString,
  writeLiteral,
} from '../../src/detection/sigma/pattern.js';
import { createTrial } from '../../src/detection/tried.js';
import { repoRoot } from '../../src/paths.js';

const OPTIONS = {
  id: '77777777-1111-4111-8111-111111111111',
  author: 'david',
  today: '2026-12-23',
  language: 'en' as const,
};

const titled = (text: string) => text.replace(/^title:.*$/m, 'title: x');

function docOf(text: string): Record<string, unknown> {
  const parsed = parseRuleYaml(text);
  if ('error' in parsed) throw new Error(parsed.error);
  return parsed.doc as Record<string, unknown>;
}

/** Mulberry32: the same texts every time. */
function random(seed: number): () => number {
  let state = seed;
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe('what a value has to say in a rule', () => {
  const PIECES = [
    '\\',
    '*',
    '?',
    "'",
    '"',
    ' ',
    '\n',
    '\t',
    '#',
    ': ',
    '- ',
    '%',
    'ñ',
    '😀',
    'a',
    '0',
  ];

  it('is itself and nothing else, whatever it has', () => {
    const next = random(7);
    for (let i = 0; i < 3_000; i += 1) {
      const length = 1 + Math.floor(next() * 7);
      const text = Array.from({ length }, () => PIECES[Math.floor(next() * PIECES.length)]).join(
        '',
      );
      const matches = compilePattern(parseSigmaString(writeLiteral(text)));
      expect(matches(text)).toBe(true);
      expect(matches(`${text}x`)).toBe(false);
      expect(matches(`x${text}`)).toBe(false);
      expect(docOf(`value: ${quoted(text)}`)['value']).toBe(text);
    }
  });
});

describe('drafts', () => {
  let ruleSet: RuleSet;
  beforeAll(() => {
    ruleSet = loadRuleSet(join(repoRoot, 'rules'));
  });
  const errorsOf = (text: string) =>
    checkRule(text, { ruleSet }).problems.filter(({ severity }) => severity === 'error');

  it.each(['en', 'es'] as const)('says what to write without writing it (%s)', (language) => {
    const { loaded } = checkRule(titled(exampleDraft({ ...OPTIONS, language })), { ruleSet });
    // Whoever changes nothing but the title does not keep a hint as if it were theirs.
    expect(loaded?.record.meta).toMatchObject({
      title: 'x',
      description: null,
      falsepositives: [],
    });
  });

  it.each(['en', 'es'] as const)('has an example that only lacks a title (%s)', (language) => {
    const text = exampleDraft({ ...OPTIONS, language });
    expect(errorsOf(text).map(({ code, detail }) => [code, detail])).toEqual([
      ['missing', 'title'],
    ]);
    expect(checkRule(titled(text), { ruleSet }).problems).toEqual([]);
    expect(docOf(text)).toMatchObject({ id: OPTIONS.id, author: 'david', date: '2026-12-23' });
  });

  it('copies any rule of the repository with what it looks for', () => {
    const wrong = ruleSet.rules.flatMap((record) => {
      const text = draftFromRule(record, OPTIONS);
      if (text === null) return [`${record.meta.path}: no text`];
      const [before, after] = [docOf(record.source), docOf(text)];
      const lost = ['logsource', 'detection', 'correlation', 'tags', 'falsepositives', 'level'];
      const changed = lost.filter((key) => !isDeepStrictEqual(before[key], after[key]));
      const errors = record.meta.supported ? errorsOf(text) : [];
      return [...changed, ...errors.map(({ code }) => code)].map(
        (what) => `${record.meta.path}: ${what}`,
      );
    });
    expect(wrong).toEqual([]);
  });

  it('says whose rule it was, as the licence of SigmaHQ asks', () => {
    const record = ruleSet.rules.find(
      ({ meta }) => meta.origin === 'sigmahq' && meta.author !== null,
    );
    const text = record && draftFromRule(record, { ...OPTIONS, language: 'es' });
    const doc = docOf(text ?? '');
    expect(doc).toMatchObject({
      title: `${record?.meta.title} (copia)`,
      id: OPTIONS.id,
      author: `${record?.meta.author}, david`,
      license: 'DRL-1.1',
      status: 'experimental',
    });
    expect(doc['related']).toContainEqual({ id: record?.meta.id, type: 'derived' });
    expect(doc['references']).toContain(record?.meta.url);
    expect(checkRule(text ?? '', { ruleSet }).loaded?.record.meta).toMatchObject({
      origin: 'own',
      url: record?.meta.url,
      license: 'DRL-1.1',
    });
    // Without them it cannot be kept.
    const without = [
      (text ?? '').replace(`${record?.meta.author}, `, ''),
      (text ?? '').replace(/^license: .*\n/m, ''),
      (text ?? '').replace(record?.meta.url ?? '', 'https://example.com'),
    ];
    for (const one of without) {
      expect(one).not.toBe(text);
      expect(new Set(errorsOf(one).map(({ code }) => code))).toEqual(new Set(['attribution']));
    }
  });

  it('writes a rule that matches the event that it begins with', () => {
    const { entries } = readContentDir(join(repoRoot, 'content', 'sigma'));
    let tried = 0;
    const wrong: string[] = [];
    // One of each ten: they are of every kind of log.
    for (const [i, { content }] of entries.entries()) {
      if (i % 10 !== 0) continue;
      const compiled = ruleSet.rule(content.rule.id)?.compiled;
      const fixture = content.fixtures?.positive[0];
      if (compiled?.kind !== 'sigma' || fixture === undefined) continue;
      const event: NormalizedEvent = {
        id: '01930f6e-8a4b-7c2d-9e1f-000000000001',
        ts: '2026-12-23T12:00:00.000Z',
        ingestedAt: '2026-12-23T12:00:00.000Z',
        source: 'syslog',
        host: 'web-1',
        category: 'other',
        action: 'other',
        outcome: 'unknown',
        message: JSON.stringify(fixture.event),
        fields: fixtureFields(fixture.event),
        logsources: [compiled.logsource],
      };
      const { loaded, problems } = checkRule(titled(draftFromEvent(event, ruleSet, OPTIONS)), {
        ruleSet,
      });
      const trial = loaded && createTrial(loaded.record);
      tried += 1;
      if (!trial?.look(event).matched)
        wrong.push(`${content.rule.path}: ${JSON.stringify(problems)}`);
    }
    expect(tried).toBeGreaterThan(200);
    expect(wrong).toEqual([]);
  });

  // Two people wrote their first rule from an event (S92): one that did not say the account, and one
  // that asked for the answer of that day.
  describe('of what somebody saw', () => {
    const seen = (
      fields: NormalizedEvent['fields'],
      logsource: NormalizedEvent['logsources'][number],
      user?: string,
    ): NormalizedEvent => ({
      id: '01930f6e-8a4b-7c2d-9e1f-000000000001',
      ts: '2027-01-02T03:00:00.000Z',
      ingestedAt: '2027-01-02T03:00:00.000Z',
      source: 'journald',
      host: 'servidor-01',
      category: 'other',
      action: 'other',
      outcome: 'failure',
      message: 'what it said',
      logsources: [logsource],
      fields,
      ...(user === undefined ? {} : { user }),
    });
    const matches = (text: string, event: NormalizedEvent): boolean | undefined => {
      const { loaded } = checkRule(titled(text), { ruleSet });
      return (loaded && createTrial(loaded.record))?.look(event).matched;
    };

    it('begins with who did it', () => {
      const fields = {
        'event.action': 'sudo_not_in_sudoers',
        'process.name': 'sudo',
        'sudo.command': '/usr/bin/true',
        'sudo.reason': 'user NOT in sudoers',
        'user.name': 'respaldo',
      };
      const logsource = { product: 'linux', service: 'sudo' };
      const event = seen(fields, logsource, 'respaldo');
      const text = draftFromEvent(event, ruleSet, OPTIONS);
      expect(text).toMatch(/selection:\n {8}user\.name: 'respaldo'\n/);
      expect(matches(text, event)).toBe(true);
      expect(matches(text, seen({ ...fields, 'user.name': 'ana' }, logsource, 'ana'))).toBe(false);
    });

    it('does not ask for what a web server answered', () => {
      const logsource = { category: 'webserver' };
      const visit = (status: number, path = '/respaldo-viejo') =>
        seen({ 'cs-method': 'GET', 'cs-uri-stem': path, 'sc-status': status }, logsource);
      const text = draftFromEvent(visit(404), ruleSet, OPTIONS);
      expect(text).not.toMatch(/^ {8}(?:sc-status|cs-method)/m);
      expect(matches(text, visit(404))).toBe(true);
      expect(matches(text, visit(200))).toBe(true);
      expect(matches(text, visit(200, '/'))).toBe(false);
    });

    it('asks for the answer when there is nothing else', () => {
      const text = draftFromEvent(
        seen({ 'sc-status': 500 }, { category: 'webserver' }),
        ruleSet,
        OPTIONS,
      );
      expect(text).toContain('        sc-status: 500\n');
    });
  });
});
