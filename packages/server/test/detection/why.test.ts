/** Why a rule matched an event (S21b): the reasons, where they are in the event, and alerts. */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  alertWhySchema,
  type AlertWhy,
  type FieldValue,
  type MatchReason,
  type SaidPart,
} from '@centinela/shared';
import { beforeAll, describe, expect, it } from 'vitest';
import { failureKeys, failuresFileSchema, fixtureKey } from '../../src/content/failures.js';
import { loadRuleFolder } from '../../src/content/rules.js';
import { fixtureFields } from '../../src/content/schema.js';
import { readContentDir, validateContent } from '../../src/content/validate.js';
import { loadRuleSet } from '../../src/detection/index.js';
import type { RuleSet } from '../../src/detection/rules/ruleset.js';
import { ruleParts } from '../../src/detection/sigma/parts.js';
import { compileRegex } from '../../src/detection/sigma/regex.js';
import {
  compilePattern,
  locatePattern,
  parseSigmaString,
} from '../../src/detection/sigma/pattern.js';
import { excerpt, whyAlert, whyMatched } from '../../src/detection/why.js';
import { repoRoot } from '../../src/paths.js';
import { at, correlationRule, makeEvent, ruleSetFrom, sigmaRule } from './helpers.js';

/** `git -p [help]`: what matched in brackets, and how much is left out. */
function shown(parts: readonly SaidPart[] | null): string | null {
  if (parts === null) return null;
  return parts
    .map((part) => ('cut' in part ? `<${part.cut}>` : part.hit ? `[${part.text}]` : part.text))
    .join('');
}

const brief = ({ field, kind, wanted, said }: MatchReason) => [field, kind, wanted, shown(said)];

/** The reasons of a detection for an event with these fields, or this line. */
function why(
  detection: Record<string, unknown>,
  input: { fields?: Record<string, FieldValue>; message?: string },
) {
  const found = whyMatched(ruleParts({ condition: 'selection', ...detection }), {
    message: input.message ?? '',
    fields: input.fields ?? {},
  });
  return found && { ...found, reasons: found.reasons.map(brief) };
}

const field = (key: string, value: unknown, said: FieldValue) =>
  why({ selection: { [key]: value } }, { fields: { [key.split('|')[0] ?? key]: said } })?.reasons;

describe('locatePattern', () => {
  const locate = (pattern: string, value: string) =>
    locatePattern(parseSigmaString(pattern), value)?.map(([start, end]) => value.slice(start, end));

  it('says where each fixed part is', () => {
    expect(locate('*-p*help*', 'git -p help')).toEqual(['-p', 'help']);
    expect(locate('git*', 'git -p help')).toEqual(['git']);
    expect(locate('*help', 'help help')).toEqual(['help']);
    expect(locate('a?c', 'abc')).toEqual(['abc']);
    expect(locate('git*', 'sgit')).toBeUndefined();
  });

  it('agrees with compilePattern, which decides whether a rule matches', () => {
    // A small alphabet, so that parts repeat and overlap.
    let seed = 20261222;
    const next = (below: number) => {
      seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;
      return seed % below;
    };
    const word = (letters: string, length: number) =>
      Array.from({ length }, () => letters.charAt(next(letters.length))).join('');
    let matched = 0;
    for (let i = 0; i < 20_000; i += 1) {
      const pattern = word('ab*?', next(7));
      const value = word('ab', next(9));
      const tokens = parseSigmaString(pattern);
      const expected = compilePattern(tokens)(value);
      const spans = locatePattern(tokens, value);
      expect(spans !== null, `${pattern} on ${value}`).toBe(expected);
      if (spans === null) continue;
      matched += 1;
      // In order, one after the other.
      let end = 0;
      for (const [from, to] of spans) {
        expect(from, `${pattern} on ${value}`).toBeGreaterThanOrEqual(end);
        end = to;
      }
    }
    expect(matched).toBeGreaterThan(3_000);
  });
});

describe('CompiledRegex.find', () => {
  const plain = { ignoreCase: false, multiline: false, dotAll: false };

  it('counts places as JavaScript does, also after an emoji', () => {
    const value = '🔥🔥 curl http://x | sh';
    const span = compileRegex('curl.*sh', plain).find(value);
    expect(span && value.slice(...span)).toBe('curl http://x | sh');
    expect(compileRegex('wget', plain).find(value)).toBeNull();
  });
});

describe('excerpt', () => {
  it('keeps what matched, what is around it and how much it leaves out', () => {
    const value = `${'a'.repeat(200)}HIT${'b'.repeat(200)}`;
    const parts = excerpt(value, [[200, 203]]);
    expect(shown(parts)).toBe(`${'a'.repeat(60)}<80>${'a'.repeat(60)}[HIT]${'b'.repeat(60)}<140>`);
  });

  it('does not leave out a few characters', () => {
    const value = `${'a'.repeat(130)}HIT`;
    expect(shown(excerpt(value, [[130, 133]]))).toBe(`${'a'.repeat(130)}[HIT]`);
  });

  it('joins parts that overlap or touch', () => {
    const spans: Array<[number, number]> = [
      [2, 4],
      [0, 3],
      [4, 5],
    ];
    expect(shown(excerpt('abcdefg', spans))).toBe('[abcde]fg');
  });

  it('never cuts a character in two', () => {
    const value = '🔥'.repeat(200);
    for (const part of excerpt(value, [])) {
      // With `u`, half of a character is all that this matches.
      if ('text' in part) expect(part.text).not.toMatch(/[\uD800-\uDFFF]/u);
    }
  });

  it('shows the beginning when nothing stands out', () => {
    expect(shown(excerpt('x'.repeat(1_000), []))).toBe(`${'x'.repeat(240)}<760>`);
    expect(shown(excerpt('short', []))).toBe('short');
  });
});

describe('whyMatched', () => {
  it('explains the shell that git opens: the parent is the reason', () => {
    const found = why(
      {
        selection: {
          'ParentImage|endswith': '/git',
          'ParentCommandLine|contains|all': [' -p ', 'help'],
          'CommandLine|contains': ['bash 0<&1', 'dash 0<&1', 'sh 0<&1'],
        },
      },
      {
        fields: {
          ParentImage: '/usr/bin/git',
          ParentCommandLine: 'git -p help',
          CommandLine: 'sh -c exec sh 0<&1',
        },
      },
    );
    expect(found).toEqual({
      exceptions: false,
      reasons: [
        ['ParentImage', 'ends', ['/git'], '/usr/bin[/git]'],
        ['ParentCommandLine', 'contains', [' -p ', 'help'], 'git[ -p help]'],
        ['CommandLine', 'contains', ['sh 0<&1'], 'sh -c exec [sh 0<&1]'],
      ],
    });
  });

  it('is null when the rule does not match', () => {
    expect(why({ selection: { User: 'root' } }, { fields: { User: 'ana' } })).toBeNull();
  });

  it.each([
    ['User', 'ROOT', 'root', ['User', 'is', ['ROOT'], '[root]']],
    ['Image|startswith', '/tmp/', '/tmp/x', ['Image', 'starts', ['/tmp/'], '[/tmp/]x']],
    ['Image', '/opt/*/sh', '/opt/a/sh', ['Image', 'pattern', ['/opt/*/sh'], '[/opt/]a[/sh]']],
    ['Cmd|re', 'cu.l', 'a curl b', ['Cmd', 'regex', ['cu.l'], 'a [curl] b']],
    ['Ip|cidr', '10.0.0.0/8', '10.1.2.3', ['Ip', 'network', ['10.0.0.0/8'], '[10.1.2.3]']],
    ['Port|gte', 1024, 8080, ['Port', 'gte', ['1024'], '[8080]']],
    ['Cmd|windash|contains', '-enc', 'ps /enc x', ['Cmd', 'contains', ['/enc'], 'ps [/enc] x']],
    ['Cmd', '*', 'anything', ['Cmd', 'exists', [], 'anything']],
    ['Cmd|exists', true, 'anything', ['Cmd', 'exists', [], 'anything']],
  ])('%s: %s', (key, value, said, expected) => {
    expect(field(key, value, said)).toEqual([expected]);
  });

  it('names what is written in base64, which the event does not show as such', () => {
    const encoded = Buffer.from('xxIEX (New-Object').toString('base64');
    const [reason] =
      whyMatched(
        ruleParts({
          selection: { 'CommandLine|base64offset|contains': 'IEX (New' },
          condition: 'selection',
        }),
        { message: '', fields: { CommandLine: `powershell -e ${encoded}` } },
      )?.reasons ?? [];
    expect(reason).toMatchObject({ kind: 'contains', wanted: ['IEX (New'], encoding: 'base64' });
    expect(reason?.said?.some((part) => 'text' in part && part.hit)).toBe(true);
  });

  it('says that a field is not there', () => {
    expect(
      why({ selection: { Company: null, User: 'root' } }, { fields: { User: 'root' } })?.reasons,
    ).toEqual([
      ['Company', 'absent', [], null],
      ['User', 'is', ['root'], '[root]'],
    ]);
    expect(field('Company', '', '')).toEqual([['Company', 'absent', [], null]]);
  });

  it('tells null and the empty text apart where the rule does (S57)', () => {
    const detection = {
      gone: { Company: null, User: 'root' },
      empty: { Company: '' },
      condition: 'gone or empty',
    };
    const reasons = (fields: Record<string, string>) => why(detection, { fields })?.reasons;
    expect(reasons({ User: 'root', Company: '' })).toEqual([['Company', 'absent', [], null]]);
    expect(reasons({ User: 'root' })?.map(([name]) => name)).toEqual(['Company', 'User']);
  });

  it('says that two fields are the same', () => {
    expect(
      why({ selection: { 'User|fieldref': 'Owner' } }, { fields: { User: 'ana', Owner: 'ana' } })
        ?.reasons,
    ).toEqual([['User', 'same', ['Owner'], '[ana]']]);
  });

  it('looks for keywords in the whole line', () => {
    expect(
      why({ selection: ['promiscuous', 'xinetd'] }, { message: 'eth0: entered promiscuous mode' })
        ?.reasons,
    ).toEqual([[null, 'contains', ['promiscuous'], 'eth0: entered [promiscuous] mode']]);
  });

  it('gives only the selections that count', () => {
    const detection = {
      selection_a: { User: 'root' },
      selection_b: { Image: '/bin/sh' },
      selection_c: { Image: '/bin/bash' },
      condition: 'selection_a or 1 of selection_*',
    };
    expect(why(detection, { fields: { User: 'ana', Image: '/bin/sh' } })?.reasons).toEqual([
      ['Image', 'is', ['/bin/sh'], '[/bin/sh]'],
    ]);
  });

  it('gives the alternative that matched', () => {
    const selection = [{ Image: '/bin/sh', User: 'root' }, { Image: '/bin/sh' }];
    expect(why({ selection }, { fields: { Image: '/bin/sh', User: 'ana' } })?.reasons).toEqual([
      ['Image', 'is', ['/bin/sh'], '[/bin/sh]'],
    ]);
  });

  it('says that there are exceptions, and not which: the event is none of them', () => {
    const detection = {
      selection: { Image: '/bin/sh' },
      filter_main_root: { User: 'root' },
      condition: 'selection and not 1 of filter_main_*',
    };
    expect(why(detection, { fields: { Image: '/bin/sh', User: 'ana' } })).toEqual({
      reasons: [['Image', 'is', ['/bin/sh'], '[/bin/sh]']],
      exceptions: true,
    });
  });

  it('has no reason to give for a rule that takes everything but its exceptions', () => {
    const detection = { filter: { Image: '/bin/sh' }, condition: 'not filter' };
    expect(why(detection, { fields: { Image: '/bin/ls' } })).toEqual({
      reasons: [],
      exceptions: true,
    });
  });

  it('gives the first few of a list of values that are all there', () => {
    const values = Array.from({ length: 30 }, (_, i) => `v${String(i).padStart(2, '0')}`);
    const [reason] = field('Cmd|contains|all', values, values.join(' ')) ?? [];
    expect(reason?.[2]).toEqual(values.slice(0, 5));
  });

  it('explains a letter that changes length in lower case, without its place', () => {
    // 'İ' is one unit, and two in lower case.
    expect(field('Cmd|contains', 'curl', 'İ curl')).toEqual([
      ['Cmd', 'contains', ['curl'], 'İ curl'],
    ]);
  });
});

describe('what Sigma 2.1 adds', () => {
  const said = (key: string, value: unknown, text: FieldValue) =>
    field(key, value, text)?.map(([, kind, wanted]) => [kind, wanted]);

  it('is said as the rule asks for it', () => {
    expect(said('User|neq', ['root', 'ana'], 'bob')).toEqual([['not', ['root', 'ana']]]);
    expect(said('UtcTime|hour', [22, 23], '2026-12-23 22:15:19')).toEqual([['hour', ['22']]]);
    expect(said('UtcTime|hour|gte', 20, '2026-12-23 22:15:19')).toEqual([['hour', ['≥ 20']]]);
    expect(said('A|fieldref|contains', 'A', 'x')).toEqual([['contains-field', ['A']]]);
  });
});

describe('whyAlert', () => {
  const GIT_ID = '47b3bbd4-1bf7-48cc-84ab-995362aaa75a';
  const git = sigmaRule({
    id: GIT_ID,
    title: 'Shell from git',
    detection: { selection: { 'Image|endswith': '/sh' }, condition: 'selection' },
  });
  const burst = correlationRule({
    id: '6c1f0b6e-5f5a-4e61-9a0e-1f2b3c4d5e6f',
    name: 'burst',
    correlation: {
      type: 'value_count',
      rules: ['47b3bbd4-1bf7-48cc-84ab-995362aaa75a'],
      'group-by': ['source.ip', 'host.name'],
      timespan: '5m',
      condition: { gte: 4, field: 'user.name' },
    },
  });
  const set = ruleSetFrom({ 'centinela/git.yml': git, 'correlation/burst.yml': burst });
  const ask = (id: string, events: ReturnType<typeof makeEvent>[]): AlertWhy | null => {
    const record = set.rule(id);
    if (!record) throw new Error(`no rule ${id}`);
    return whyAlert(record, events, (ref) => set.rule(ref)?.meta.title);
  };

  it('explains the newest event that the rule matches', () => {
    const events = [
      makeEvent({ ts: at(0), fields: { Image: '/bin/sh' } }),
      makeEvent({ ts: at(1), fields: { Image: '/usr/bin/sh' } }),
      makeEvent({ ts: at(2), fields: { Image: '/usr/bin/id' } }),
    ];
    expect(ask('47b3bbd4-1bf7-48cc-84ab-995362aaa75a', events)).toMatchObject({
      type: 'sigma',
      eventId: events[1]?.id,
      reasons: [{ field: 'Image', kind: 'ends', wanted: ['/sh'] }],
    });
  });

  it('is null when the rule matches none of them any more', () => {
    const events = [makeEvent({ ts: at(0), fields: { Image: '/usr/bin/id' } })];
    expect(ask('47b3bbd4-1bf7-48cc-84ab-995362aaa75a', events)).toBeNull();
    expect(ask('47b3bbd4-1bf7-48cc-84ab-995362aaa75a', [])).toBeNull();
  });

  it('says what a correlation counts, and what its events have in common', () => {
    const events = [makeEvent({ ts: at(0), srcIp: '203.0.113.7', host: 'web-01' })];
    expect(ask('6c1f0b6e-5f5a-4e61-9a0e-1f2b3c4d5e6f', events)).toEqual({
      type: 'correlation',
      counts: 'value_count',
      limits: [{ is: 'gte', number: 4 }],
      percentile: null,
      valueField: 'user.name',
      withinMs: 5 * 60_000,
      silence: false,
      same: [
        { field: 'source.ip', value: '203.0.113.7' },
        { field: 'host.name', value: 'web-01' },
      ],
      rules: [{ id: '47b3bbd4-1bf7-48cc-84ab-995362aaa75a', title: 'Shell from git' }],
    });
  });

  it.each([
    [
      'a range',
      { type: 'event_count', condition: { lte: 5, gt: 2 } },
      {
        counts: 'event_count',
        limits: [
          { is: 'gt', number: 2 },
          { is: 'lte', number: 5 },
        ],
        silence: false,
      },
    ],
    [
      'a percentile',
      { type: 'value_percentile', condition: { gt: 0.5, field: 'bytes', percentile: 99 } },
      { counts: 'value_percentile', percentile: 99, valueField: 'bytes' },
    ],
    [
      'two fields as one value',
      { type: 'value_count', condition: { gt: 2, field: ['user.name', 'host.name'] } },
      { valueField: 'user.name + host.name' },
    ],
    ['every rule', { type: 'temporal' }, { counts: 'temporal', limits: [], valueField: null }],
    ['a silence', { type: 'event_count', condition: { lt: 1 } }, { silence: true }],
    [
      // Each rule calls it something else, and which one an event is of is not known here.
      'an alias',
      {
        type: 'temporal',
        'group-by': ['ip', 'host.name'],
        aliases: { ip: { [GIT_ID]: 'source.ip', other: 'destination.ip' } },
      },
      {
        same: [
          { field: 'ip', value: null },
          { field: 'host.name', value: 'web-01' },
        ],
      },
    ],
    [
      'an alias that is the same field in all',
      {
        type: 'temporal',
        'group-by': ['ip'],
        aliases: { ip: { [GIT_ID]: 'source.ip', other: 'source.ip' } },
      },
      { same: [{ field: 'ip', value: '203.0.113.7' }] },
    ],
  ])('says it of %s', (_label, correlation, expected) => {
    const other = sigmaRule({
      name: 'other',
      detection: { selection: { Image: 'x' }, condition: 'selection' },
    });
    const rule = correlationRule({
      name: 'x',
      correlation: { rules: [GIT_ID, 'other'], timespan: '1h', ...correlation },
    });
    const rules = ruleSetFrom({
      'a/git.yml': git,
      'a/other.yml': other,
      'correlation/x.yml': rule,
    });
    const record = rules.rules.find(({ meta }) => meta.name === 'x');
    expect(record?.meta.unsupportedReason).toBeNull();
    const events = [makeEvent({ ts: at(0), srcIp: '203.0.113.7', host: 'web-01' })];
    const why = record && whyAlert(record, events, (id) => rules.rule(id)?.meta.title);
    expect(why).toMatchObject(expected);
    expect(alertWhySchema.parse(why)).toEqual(why);
  });
});

/**
 * Every test event of the content packs that a rule matches. It is what tells whether the
 * reasons hold for the rules that there are, and not only for those above.
 */
describe.each(['sigma', 'centinela'])('the test events of content/%s', (pack) => {
  let set: RuleSet;
  let cases: Array<{ path: string; at: number; found: ReturnType<typeof whyMatched> }>;

  beforeAll(() => {
    set = loadRuleSet(join(repoRoot, 'rules'));
    const dir = join(repoRoot, 'content', pack);
    const known = failureKeys(
      failuresFileSchema.parse(JSON.parse(readFileSync(`${dir}-failures.json`, 'utf8')) as unknown),
    );
    const folder = loadRuleFolder(join(repoRoot, pack === 'sigma' ? 'rules/sigma' : 'rules'));
    const { evaluated } = validateContent(folder, readContentDir(dir));
    cases = evaluated.flatMap(({ ruleId, rulePath, fixtures }) => {
      const record = set.rule(ruleId);
      if (!record) return [];
      return fixtures
        .filter(({ kind, index, event }) => {
          return kind === 'positive' && !known.has(fixtureKey(ruleId, kind, index, event));
        })
        .map(({ index, event }) => {
          // As the fixtures are matched (`fixtureView`).
          const fields = fixtureFields(event);
          const message =
            typeof fields.message === 'string' ? fields.message : JSON.stringify(fields);
          const asked = whyAlert(
            record,
            [{ id: '01930f6e-8a4b-7c2d-9e1f-000000000001', message, fields }],
            () => undefined,
          );
          return { path: rulePath, at: index, found: asked?.type === 'sigma' ? asked : null };
        });
    });
  }, 60_000);

  it('have a reason, or the rule only has exceptions', () => {
    expect(cases.length).toBeGreaterThan(pack === 'sigma' ? 4_000 : 20);
    expect(cases.filter(({ found }) => found === null)).toEqual([]);
    const without = cases.filter(({ found }) => found?.reasons.length === 0);
    expect(without.every(({ found }) => found?.exceptions)).toBe(true);
    expect([...new Set(without.map(({ path }) => path))].length).toBeLessThanOrEqual(3);
  });

  it('have what the rule looks for, where it is marked', () => {
    const marked = ['is', 'contains', 'starts', 'ends', 'pattern', 'regex'];
    const wrong = cases.flatMap(({ path, at: index, found }) =>
      (found?.reasons ?? [])
        .filter(({ kind }) => marked.includes(kind))
        .filter(({ kind, wanted, encoding, said }) => {
          const hits = (said ?? []).flatMap((part) =>
            'text' in part && part.hit ? [part.text.toLowerCase()] : [],
          );
          if (hits.length === 0) return true;
          if (encoding !== null || kind === 'pattern' || kind === 'regex') return false;
          return wanted.some(
            (text) => text.length < 240 && !hits.some((hit) => hit.includes(text.toLowerCase())),
          );
        })
        .map((reason) => `${path} #${index}: ${JSON.stringify(brief(reason))}`),
    );
    expect(wrong).toEqual([]);
  });
});
