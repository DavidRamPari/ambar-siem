import type { RuleProblem } from '@centinela/shared';
import { join } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { checkRule, fieldsFor, logsourceIn } from '../../src/detection/check.js';
import { loadRuleSet, type RuleSet } from '../../src/detection/index.js';
import { OWN_FOLDER } from '../../src/detection/rules/meta.js';
import { addRules } from '../../src/detection/rules/ruleset.js';
import { repoRoot } from '../../src/paths.js';

const ID = '11111111-1111-4111-8111-111111111111';
const OTHER = '502b42de-4306-40b4-9596-6f590c81f073';

const GOOD = `title: Encoded PowerShell
id: ${ID}
status: experimental
description: PowerShell with an encoded command
author: David
date: 2026-12-23
tags:
    - attack.execution
    - attack.t1059.001
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image|endswith: '\\powershell.exe'
        CommandLine|contains: ' -enc '
    filter:
        User|contains: 'SYSTEM'
    condition: selection and not filter
level: high
`;

const CORRELATION = `title: Many
id: ${ID}
correlation:
    type: event_count
    rules:
        - centinela-ssh-auth-failure
    group-by:
        - source.ip
    timespan: 5m
    condition:
        gte: 10
level: high
`;

/** One of the texts with something else in it. */
function put(from: string, to: string, text = GOOD): string {
  if (!text.includes(from)) throw new Error(`there is no ${from}`);
  return text.replace(from, to);
}

type Short = [code: string, line: number | null, detail: string | null, suggestion: string | null];
const short = ({ code, line, detail, suggestion }: RuleProblem): Short => [
  code,
  line,
  detail,
  suggestion,
];

describe('checking a rule', () => {
  let ruleSet: RuleSet;
  beforeAll(() => {
    ruleSet = loadRuleSet(join(repoRoot, 'rules'));
  });

  const problems = (text: string, id?: string) => checkRule(text, { ruleSet, id }).problems;

  it('has nothing to say of a good one, and loads it', () => {
    const { problems: found, loaded } = checkRule(GOOD, { ruleSet });
    expect(found).toEqual([]);
    expect(loaded?.record.meta).toMatchObject({
      id: ID,
      title: 'Encoded PowerShell',
      origin: 'own',
      supported: true,
      techniques: ['T1059.001'],
    });
    // The rules that there were are the same.
    expect(ruleSet.rule(ID)).toBeUndefined();
  });

  it.each<[what: string, text: string, ...problem: Short]>([
    ['a tab', put('    selection:', '\tselection:'), 'yaml-tab', 14, 'selection:', null],
    [
      'something out of its place',
      put('        CommandLine|', '      CommandLine|'),
      'yaml-indent',
      16,
      "CommandLine|contains: ' -enc '",
      null,
    ],
    [
      'an asterisk that begins a value',
      put("' -enc '", '*-enc*'),
      'yaml-quotes',
      16,
      '*-enc*',
      null,
    ],
    [
      'a colon in the title',
      put('Encoded P', 'Encoded: P'),
      'yaml-quotes',
      1,
      'title: Encoded: PowerShell',
      null,
    ],
    [
      'a backslash in double quotes',
      put("'\\powershell.exe'", '"\\powershell.exe"'),
      'yaml-escape',
      15,
      'Image|endswith: "\\powershell.exe"',
      null,
    ],
    [
      'the same key twice',
      put('level: high', 'level: high\ntitle: x'),
      'yaml-repeated',
      21,
      'title: x',
      null,
    ],
    ['two rules', `${GOOD}---\n${GOOD}`, 'yaml-several', 21, null, null],
    ['no rule', 'hello', 'not-a-rule', null, null, null],
    ['no title', put('title: Encoded PowerShell\n', ''), 'missing', null, 'title', null],
    ['no level', put('level: high\n', ''), 'missing', null, 'level', null],
    ['another level', put('level: high', 'level: hihg'), 'level', 20, 'hihg', 'high'],
    ['an id that is not one', put(ID, 'abc'), 'id', 2, 'abc', null],
    ['a status of old rules', put('experimental', 'deprecated'), 'status', 3, 'deprecated', null],
    ['no detection', put('detection:', 'x:'), 'missing', null, 'detection', null],
    [
      'an empty selection',
      put("    filter:\n        User|contains: 'SYSTEM'", '    filter:'),
      'selection-empty',
      17,
      'filter',
      null,
    ],
    [
      'another modifier',
      put("|contains: ' -", "|contain: ' -"),
      'modifier',
      16,
      'contain',
      'contains',
    ],
    [
      'a selection that is not there',
      put('selection and', 'selecton and'),
      'condition-name',
      19,
      'selecton',
      'selection',
    ],
    [
      'a parenthesis open',
      put('and not filter', 'and (not filter'),
      'condition',
      19,
      'missing ")"',
      null,
    ],
    [
      'names that nothing has',
      put('selection and not filter', '1 of sel_*'),
      'condition-names',
      19,
      'sel_*',
      null,
    ],
    [
      'a count in the condition',
      put('selection and not filter', 'selection | count() > 5'),
      'condition-old',
      19,
      null,
      null,
    ],
    [
      'an expression with what RE2 has not',
      put("contains: ' -enc '", "re: '(?=x)'"),
      'regex',
      16,
      'invalid perl operator: (?=',
      null,
    ],
    [
      'a network that is not one',
      put("CommandLine|contains: ' -enc '", "SourceIp|cidr: '10.0.0.0/40'"),
      'network',
      16,
      '10.0.0.0/40',
      null,
    ],
  ])('says where there is %s', (_what, text, ...problem) => {
    const { problems: found, loaded } = checkRule(text, { ruleSet });
    expect(found.filter(({ severity }) => severity === 'error').map(short)).toContainEqual(problem);
    expect(loaded).toBeNull();
  });

  it.each<[what: string, text: string, ...problem: Short]>([
    ['a field', put('CommandLine|', 'ComandLine|'), 'field', 16, 'ComandLine', 'CommandLine'],
    [
      'a category of logs',
      put('category: process_creation', 'category: proces_creation'),
      'logsource',
      12,
      'proces_creation',
      'process_creation',
    ],
    [
      'a service',
      put('category: process_creation', 'service: securty'),
      'logsource',
      12,
      'securty',
      'security',
    ],
    ['a key', put('description:', 'descripton:'), 'key', 4, 'descripton', 'description'],
    [
      'a selection that is not used',
      put('selection and not filter', 'selection'),
      'selection-unused',
      17,
      'filter',
      null,
    ],
    [
      'a path without what comes before',
      put("Image|endswith: '\\powershell.exe'", "Image: '\\powershell.exe'"),
      'lint-partial-path',
      15,
      '\\powershell.exe',
      null,
    ],
  ])('says that %s is probably wrong, and lets it be', (_what, text, ...problem) => {
    const { problems: found, loaded } = checkRule(text, { ruleSet });
    expect(found.map(short)).toContainEqual(problem);
    expect(found.every(({ severity }) => severity === 'warning')).toBe(true);
    expect(loaded).not.toBeNull();
  });

  it('says all that is wrong at once, in the order of the text', () => {
    const text = put(
      'level: high',
      'level: hihg',
      put(ID, 'abc', put("contains: ' -", "contain: ' -")),
    );
    expect(problems(text).map(({ code, line }) => [code, line])).toEqual([
      ['id', 2],
      ['modifier', 16],
      ['level', 20],
    ]);
  });

  it('does not take the id of another rule, unless it is the one that is being changed', () => {
    const text = put(ID, OTHER);
    expect(problems(text).map(({ code }) => code)).toEqual(['id-taken']);
    expect(problems(text, OTHER)).toEqual([]);
    expect(problems(GOOD, OTHER).map(short)).toEqual([['id-changed', 2, OTHER, null]]);
  });

  it('knows what a part of a date can be', () => {
    const text = put("CommandLine|contains: ' -enc '", 'UtcTime|hour: 24');
    expect(problems(text).map(({ code, detail }) => [code, detail])).toContainEqual([
      'time',
      'hour: 24',
    ]);
  });

  describe('says that its expressions are too much', () => {
    const TOO_MUCH = [['too-much', 16]];
    const withExpressions = (...expressions: string[]) => {
      const list = expressions.map((expression) => `            - '${expression}'`);
      const text = put("contains: ' -enc '", `re:\n${list.join('\n')}`);
      return problems(text).map(({ code, line }) => [code, line]);
    };

    it.each(['(ab){1,1000}x', '(\\w+ ){1,1000}x', '.{1,1000}x', 'x.{1,200}y', '\\pL{1,900}'])(
      'with one that counts for long: %s',
      (expression) => {
        expect(withExpressions(expression)).toEqual(TOO_MUCH);
      },
    );

    it('with several that are not, each on its own', () => {
      expect(withExpressions('x.{1,60}y')).toEqual([]);
      expect(withExpressions('x.{1,60}y', 'y.{1,60}z')).toEqual(TOO_MUCH);
    });

    it('with one that is longer than anybody writes', () => {
      expect(withExpressions(`^${'a'.repeat(4_000)}`)).toEqual([]);
      expect(withExpressions(`^${'a'.repeat(4_001)}`)).toEqual(TOO_MUCH);
      expect(withExpressions('('.repeat(20_000))).toEqual(TOO_MUCH);
    });

    it('once, however many there are, and compiles none of them', () => {
      const many = Array.from({ length: 1_700 }, (_, i) => `\\w{1,900}b${i}`);
      expect(withExpressions(...many)).toEqual(TOO_MUCH);
    });

    it('unless the rule that it is made from has them', () => {
      const original = ruleSet.rules.find(({ meta }) =>
        meta.path.endsWith('posh_ps_copy_item_system_directory.yml'),
      );
      const { source = '', meta } = original ?? {};
      const mine = source.replace(meta?.id ?? '', ID);
      const isTooMuch = (text: string) => problems(text).some(({ code }) => code === 'too-much');
      expect(isTooMuch(mine)).toBe(true);
      const related = `related:\n    - id: ${meta?.id}\n      type: derived\n`;
      expect(isTooMuch(mine.replace(/^status:/m, `${related}status:`))).toBe(false);
      // What is new in it counts as in any other.
      const more = mine.replace(/^status:/m, `${related}status:`).replace('.{2,128}', '.{2,129}');
      expect(isTooMuch(more)).toBe(true);
    });

    it('unless it already costs so much, and no more', () => {
      const own = put("contains: ' -enc '", "re: 'x.{1,120}y'");
      const rules = addRules(ruleSet, [{ relPath: `${OWN_FOLDER}${ID}.yml`, text: own }]);
      const said = (text: string) =>
        checkRule(text, { ruleSet: rules, id: ID }).problems.map(({ code }) => code);
      expect(said(own.replace('level: high', 'level: low'))).toEqual([]);
      expect(said(own.replace('x.{1,120}y', 'xx.{1,119}y'))).toEqual([]);
      expect(said(own.replace('x.{1,120}y', 'x.{1,121}y'))).toEqual(['too-much']);
    });
  });

  it('does not end with parentheses without end, nor with a list without end', () => {
    const deep = `${'('.repeat(9_000)}selection${')'.repeat(9_000)}`;
    expect(problems(put('selection and not filter', deep)).map(({ code }) => code)).toEqual([
      'condition',
    ]);
    const aliases = `a: &a [x, x]\nb: &b [*a, *a]\nc: &c [*b, *b]\n${GOOD}`;
    expect(() => problems(aliases)).not.toThrow();
  });

  describe('of a correlation', () => {
    it('has nothing to say of a good one, and loads the rules that it looks at', () => {
      const { problems: found, loaded } = checkRule(CORRELATION, { ruleSet });
      expect(found).toEqual([]);
      expect(loaded?.ruleSet.rules.map(({ meta }) => meta.name ?? meta.title).sort()).toEqual([
        'Many',
        'centinela-ssh-auth-failure',
      ]);
    });

    it.each<[what: string, text: string, ...problem: Short]>([
      [
        'another type',
        put('event_count', 'event_cuont', CORRELATION),
        'correlation-type',
        4,
        'event_cuont',
        'event_count',
      ],
      [
        'another time',
        put('5m', '5 minutes', CORRELATION),
        'correlation-timespan',
        9,
        '5 minutes',
        null,
      ],
      [
        'a rule that is not there',
        put('ssh-auth-failure', 'ssh-auth-failur', CORRELATION),
        'correlation-rule',
        6,
        'centinela-ssh-auth-failur',
        'centinela-ssh-auth-failure',
      ],
      [
        'itself',
        put('centinela-ssh-auth-failure', ID, CORRELATION),
        'correlation-cycle',
        3,
        ID,
        null,
      ],
    ])('says where there is %s', (_what, text, ...problem) => {
      expect(problems(text).map(short)).toContainEqual(problem);
    });
  });

  it('agrees with the engine on every rule of the repository', () => {
    const differ = ruleSet.rules.flatMap(({ meta, source }) => {
      const { problems: found, loaded } = checkRule(source, { ruleSet, id: meta.id });
      const errors = found.filter(({ severity }) => severity === 'error');
      // The licence of SigmaHQ asks for something that its own rules do not need to say.
      const runs = errors.every(({ code }) => code === 'attribution');
      const said = errors.length > 0 || loaded !== null;
      return runs === meta.supported && said ? [] : [meta.path];
    });
    expect(differ).toEqual([]);
  }, 60_000);
});

describe('the logs of a rule', () => {
  it('are read from a text that is still wrong', () => {
    const logsource = { product: 'windows', category: 'process_creation' };
    expect(logsourceIn(GOOD)).toEqual(logsource);
    expect(logsourceIn(put('level: high', 'level: hihg'))).toEqual(logsource);
    expect(logsourceIn('hello')).toBeNull();
    expect(logsourceIn(CORRELATION)).toBeNull();
  });

  it('have the fields that more rules ask for first', () => {
    const ruleSet = loadRuleSet(join(repoRoot, 'rules'));
    const fields = fieldsFor(ruleSet, { product: 'windows', category: 'process_creation' });
    expect(fields.slice(0, 2)).toEqual(['CommandLine', 'Image']);
    expect(new Set(fields.map((field) => field.toLowerCase())).size).toBe(fields.length);
    expect(fieldsFor(ruleSet, { product: 'no-such-thing' })).toEqual([]);
  });
});
