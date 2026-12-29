/**
 * The repository's rules through the real loader: SigmaHQ compile rate and attribution,
 * the golden test over SigmaHQ's regression samples, Centinela's own rules exactly as
 * ARCHITECTURE §6.1 specifies, and the prefilter against exhaustive evaluation.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SOURCE_TYPES, ruleMetaSchema } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { CONTENT_FOLDERS } from '../../src/content/validate.js';
import { fixtureView, readContentDir } from '../../src/content/validate.js';
import { linuxWebEvents, windowsEvents } from '../../src/detection/bench.js';
import { createEngine } from '../../src/detection/engine.js';
import { loadRuleSet } from '../../src/detection/index.js';
import { buildRulePlan, selectRules } from '../../src/detection/prefilter.js';
import {
  evaluateRegression,
  PROCESS_CREATION_FOLDER,
  readRegressionSamples,
  summarizeRegressionFiles,
} from '../../src/detection/regression.js';
import { buildRulesReport, sigmaHqCompileRate } from '../../src/detection/report.js';
import { readSigmaCommit } from '../../src/detection/rules/loader.js';
import { EMERGING_THREATS, VENDORED_FOLDERS } from '../../src/detection/vendor/folders.js';
import { isGiven } from '../../src/parsers/given.js';
import { repoRoot } from '../../src/paths.js';
import { vendoredRules } from './helpers.js';

const rulesDir = join(repoRoot, 'rules');
const ruleSet = loadRuleSet(rulesDir);
const commit = readSigmaCommit(rulesDir);
const byName = (name: string) => ruleSet.rules.find((r) => r.meta.name === name)?.meta;

describe('vendored SigmaHQ rules', () => {
  it('at least 99% compile', () => {
    const { supported, total } = sigmaHqCompileRate(ruleSet);
    expect(total).toBe(vendoredRules());
    expect(supported / total).toBeGreaterThanOrEqual(0.99);
  });

  it('carry author, rule link and DRL 1.1 license', () => {
    expect(commit).toMatch(/^[0-9a-f]{40}$/);
    for (const { meta } of ruleSet.rules.filter((r) => r.meta.origin === 'sigmahq')) {
      expect(meta.license, meta.path).toBe('DRL-1.1');
      expect(meta.author, meta.path).toBeTruthy();
      const path = meta.path
        .replace('rules/sigma/', 'rules/')
        .replace('rules/emerging-threats/', 'rules-emerging-threats/');
      expect(meta.url, meta.path).toBe(
        `https://github.com/SigmaHQ/sigma/blob/${commit ?? ''}/${path}`,
      );
    }
  });

  it('are as many as the README says, in each folder', () => {
    const paths = ruleSet.rules.map(({ meta }) => meta.path);
    for (const folder of [...VENDORED_FOLDERS.map(({ path }) => path), EMERGING_THREATS]) {
      const below = paths.filter((path) => path.startsWith(`rules/sigma/${folder}/`));
      expect(below.length, folder).toBe(vendoredRules(folder));
    }
  });

  it('are all for a log that is read', () => {
    const other = ruleSet.rules
      .filter(({ meta }) => meta.logsource !== null && !isGiven(meta.logsource))
      .map(({ meta }) => meta.path);
    expect(other).toEqual([]);
  });

  it('produce metadata that satisfies the shared schema', () => {
    for (const { meta } of ruleSet.rules) ruleMetaSchema.parse(meta);
  });

  it('every skipped rule appears in the report with its reason', () => {
    const report = buildRulesReport({
      ruleSet,
      sigmaCommit: commit,
      regression: [],
      regressionFiles: [],
      regressionFolders: [],
    });
    for (const { meta } of ruleSet.rules.filter((r) => !r.meta.supported)) {
      expect(report).toContain(meta.path);
      expect(report).toContain(meta.unsupportedReason ?? '');
    }
    for (const error of ruleSet.errors) expect(report).toContain(error.path);
  });
});

describe('golden: SigmaHQ process creation samples (Event.EventData as the field view)', () => {
  const results = evaluateRegression(ruleSet, rulesDir, {
    folder: PROCESS_CREATION_FOLDER,
    direct: true,
  });
  const files = summarizeRegressionFiles(results, rulesDir);

  it('reads every sample file, including those holding several objects', () => {
    expect(files).toHaveLength(267);
    expect(results.length).toBeGreaterThan(files.length);
    expect(files.filter((f) => f.events > 1).length).toBeGreaterThanOrEqual(5);
  });

  it('at least 95% of events match their rule', () => {
    const passed = results.filter((r) => r.passed).length;
    expect(passed / results.length).toBeGreaterThanOrEqual(0.95);
  });

  it('every file has at least the matches its info.yml expects', () => {
    expect(files.filter((f) => !f.passed).map((f) => f.path)).toEqual([]);
  });

  it('explains each miss', () => {
    for (const failure of results.filter((r) => !r.passed)) {
      expect(failure.reason).toMatch(/^(condition false|rule )/);
    }
  });
});

describe("Centinela's rules (ARCHITECTURE §6.1)", () => {
  const base: Array<[string, Record<string, string>, string, boolean]> = [
    ['centinela-ssh-auth-failure', { product: 'linux', service: 'sshd' }, 'low', true],
    ['centinela-ssh-auth-success', { product: 'linux', service: 'sshd' }, 'informational', true],
    // S62: a server that only takes keys.
    ['centinela-ssh-unknown-user', { product: 'linux', service: 'sshd' }, 'low', true],
    ['centinela-sudo-auth-failure', { product: 'linux', service: 'sudo' }, 'low', false],
    ['centinela-sudo-user-not-in-sudoers', { product: 'linux', service: 'sudo' }, 'medium', false],
    ['centinela-user-created', { product: 'linux', service: 'auth' }, 'low', false],
    [
      'centinela-user-added-to-privileged-group',
      { product: 'linux', service: 'auth' },
      'medium',
      false,
    ],
    // S79: it reads the logs and gives no root, and packages put their account there.
    ['centinela-user-added-to-adm-group', { product: 'linux', service: 'auth' }, 'medium', false],
    ['centinela-web-not-found', { category: 'webserver' }, 'informational', true],
    // S70: what was not read to its end.
    ['centinela-web-request-cut', { category: 'webserver' }, 'medium', false],
    // S79: what a tool asks before it injects anything.
    ['centinela-web-sql-injection-probe', { category: 'webserver' }, 'medium', false],
    // S13: the Windows Security log.
    ['centinela-win-logon-failure', { product: 'windows', service: 'security' }, 'low', true],
    [
      'centinela-win-logon-success',
      { product: 'windows', service: 'security' },
      'informational',
      true,
    ],
    // S63: what a domain controller writes, and what has no address.
    ['centinela-win-kerberos-failure', { product: 'windows', service: 'security' }, 'low', true],
    [
      'centinela-win-kerberos-success',
      { product: 'windows', service: 'security' },
      'informational',
      true,
    ],
    ['centinela-win-ntlm-failure', { product: 'windows', service: 'security' }, 'low', true],
    ['centinela-win-logon-failure-local', { product: 'windows', service: 'security' }, 'low', true],
    [
      'centinela-win-logon-failure-remote',
      { product: 'windows', service: 'security' },
      'low',
      true,
    ],
    ['centinela-win-audit-log-cleared', { product: 'windows', service: 'security' }, 'high', false],
    [
      'centinela-win-local-admin-group-member-added',
      { product: 'windows', service: 'security' },
      'medium',
      false,
    ],
    // S64: who comes in by the firewall.
    [
      'centinela-fortigate-vpn-login-failure',
      { product: 'fortigate', service: 'event' },
      'low',
      true,
    ],
    [
      'centinela-fortigate-vpn-login-success',
      { product: 'fortigate', service: 'event' },
      'informational',
      true,
    ],
    [
      'centinela-fortigate-admin-login-failure',
      { product: 'fortigate', service: 'event' },
      'low',
      true,
    ],
    [
      'centinela-fortigate-admin-login-success',
      { product: 'fortigate', service: 'event' },
      'informational',
      true,
    ],
    [
      'centinela-fortigate-admin-login-from-internet',
      { product: 'fortigate', service: 'event' },
      'high',
      false,
    ],
    [
      'centinela-fortigate-config-downloaded',
      { product: 'fortigate', service: 'event' },
      'medium',
      false,
    ],
    // S66: whoever takes a MikroTik.
    ['centinela-mikrotik-admin-login-failure', { product: 'mikrotik' }, 'low', true],
    ['centinela-mikrotik-admin-login-success', { product: 'mikrotik' }, 'informational', true],
    ['centinela-mikrotik-admin-login-from-internet', { product: 'mikrotik' }, 'high', false],
    ['centinela-mikrotik-ssh-bypass-attempt', { product: 'mikrotik' }, 'medium', false],
    ['centinela-mikrotik-ssh-bypass', { product: 'mikrotik' }, 'critical', false],
    ['centinela-mikrotik-flagged', { product: 'mikrotik' }, 'high', false],
    ['centinela-mikrotik-user-added', { product: 'mikrotik' }, 'medium', false],
    ['centinela-mikrotik-script-scheduled', { product: 'mikrotik' }, 'medium', false],
    ['centinela-mikrotik-way-in-opened', { product: 'mikrotik' }, 'medium', false],
    ['centinela-mikrotik-dns-changed', { product: 'mikrotik' }, 'medium', false],
    ['centinela-mikrotik-log-changed', { product: 'mikrotik' }, 'medium', false],
    ['centinela-mikrotik-vpn-login-failure', { product: 'mikrotik' }, 'low', true],
    ['centinela-mikrotik-vpn-login-success', { product: 'mikrotik' }, 'informational', true],
  ];

  it.each(base)(
    '%s: logsource, level and building-block status',
    (name, logsource, level, buildingBlock) => {
      const meta = byName(name);
      expect(meta).toMatchObject({
        type: 'sigma',
        logsource,
        level,
        buildingBlock,
        supported: true,
        author: 'DavidRamPari',
        license: 'MIT',
        origin: 'centinela',
      });
      expect(meta?.techniques.length).toBeGreaterThan(0);
      expect(meta?.description).toBeTruthy();
      expect(meta?.falsepositives.length).toBeGreaterThan(0);
    },
  );

  const correlations: Array<
    [
      string,
      string,
      string[],
      string[],
      number,
      number | null,
      string | null,
      boolean,
      string,
      string[],
    ]
  > = [
    [
      'centinela-ssh-bruteforce',
      'event_count',
      ['centinela-ssh-auth-failure'],
      ['source.ip', 'host.name'],
      5,
      10,
      null,
      false,
      'high',
      ['T1110.001'],
    ],
    [
      'centinela-ssh-password-spraying',
      'value_count',
      ['centinela-ssh-auth-failure', 'centinela-ssh-unknown-user'],
      ['source.ip'],
      10,
      10,
      'user.name',
      false,
      'high',
      ['T1110.003'],
    ],
    [
      'centinela-ssh-password-spraying-success',
      'temporal_ordered',
      ['centinela-ssh-password-spraying', 'centinela-ssh-auth-success'],
      ['source.ip'],
      30,
      null,
      null,
      false,
      'critical',
      ['T1110.003', 'T1078'],
    ],
    [
      'centinela-ssh-bruteforce-success',
      'temporal_ordered',
      ['centinela-ssh-bruteforce', 'centinela-ssh-auth-success'],
      ['source.ip'],
      30,
      null,
      null,
      false,
      'critical',
      ['T1110.001', 'T1078'],
    ],
    [
      'centinela-privileged-account-created',
      'temporal_ordered',
      ['centinela-user-created', 'centinela-user-added-to-privileged-group'],
      ['user.name', 'host.name'],
      10,
      null,
      null,
      true,
      'high',
      ['T1136.001', 'T1098'],
    ],
    [
      'centinela-web-scanning-burst',
      'event_count',
      ['centinela-web-not-found'],
      ['source.ip', 'host.name'],
      2,
      50,
      null,
      false,
      'medium',
      ['T1595.002'],
    ],
    [
      'centinela-win-bruteforce',
      'event_count',
      ['centinela-win-logon-failure'],
      ['source.ip', 'host.name'],
      5,
      10,
      null,
      false,
      'high',
      ['T1110.001'],
    ],
    [
      'centinela-win-password-spraying',
      'value_count',
      ['centinela-win-logon-failure-remote', 'centinela-win-kerberos-failure'],
      ['source.ip'],
      5,
      5,
      'user.name',
      false,
      'high',
      ['T1110.003'],
    ],
    [
      'centinela-win-password-spraying-no-address',
      'value_count',
      ['centinela-win-ntlm-failure', 'centinela-win-logon-failure-local'],
      ['host.name'],
      5,
      5,
      'user.name',
      false,
      'high',
      ['T1110.003'],
    ],
    [
      'centinela-win-kerberos-bruteforce',
      'event_count',
      ['centinela-win-kerberos-failure'],
      ['source.ip', 'user.name'],
      5,
      20,
      null,
      false,
      'high',
      ['T1110.001'],
    ],
    [
      'centinela-vpn-password-spraying',
      'value_count',
      ['centinela-fortigate-vpn-login-failure'],
      ['source.ip'],
      30,
      5,
      'user.name',
      false,
      'high',
      ['T1110.003'],
    ],
    [
      'centinela-vpn-password-spraying-success',
      'temporal_ordered',
      ['centinela-vpn-password-spraying', 'centinela-fortigate-vpn-login-success'],
      ['source.ip'],
      60,
      null,
      null,
      false,
      'critical',
      ['T1110.003', 'T1133', 'T1078'],
    ],
    [
      'centinela-vpn-password-spraying-distributed',
      'value_count',
      ['centinela-fortigate-vpn-login-failure', 'centinela-mikrotik-vpn-login-failure'],
      ['host.name'],
      60,
      20,
      'user.name',
      false,
      'medium',
      ['T1110.003'],
    ],
    [
      'centinela-vpn-bruteforce',
      'event_count',
      ['centinela-fortigate-vpn-login-failure', 'centinela-mikrotik-vpn-login-failure'],
      ['user.name', 'host.name'],
      30,
      10,
      null,
      false,
      'high',
      ['T1110.001'],
    ],
    [
      'centinela-vpn-bruteforce-success',
      'temporal_ordered',
      ['centinela-vpn-bruteforce', 'centinela-fortigate-vpn-login-success'],
      ['user.name', 'host.name'],
      60,
      null,
      null,
      false,
      'high',
      ['T1110.001', 'T1133', 'T1078'],
    ],
    [
      'centinela-firewall-admin-bruteforce',
      'event_count',
      ['centinela-fortigate-admin-login-failure', 'centinela-mikrotik-admin-login-failure'],
      ['source.ip', 'host.name'],
      10,
      10,
      null,
      false,
      'high',
      ['T1110.001'],
    ],
    [
      'centinela-firewall-admin-bruteforce-success',
      'temporal_ordered',
      ['centinela-firewall-admin-bruteforce', 'centinela-fortigate-admin-login-success'],
      ['source.ip'],
      30,
      null,
      null,
      false,
      'critical',
      ['T1110.001', 'T1078'],
    ],
    [
      'centinela-mikrotik-admin-bruteforce-success',
      'temporal_ordered',
      ['centinela-firewall-admin-bruteforce', 'centinela-mikrotik-admin-login-success'],
      ['source.ip'],
      30,
      null,
      null,
      false,
      'critical',
      ['T1110.001', 'T1078'],
    ],
    [
      'centinela-mikrotik-vpn-bruteforce-success',
      'temporal_ordered',
      ['centinela-vpn-bruteforce', 'centinela-mikrotik-vpn-login-success'],
      ['user.name', 'host.name'],
      60,
      null,
      null,
      false,
      'high',
      ['T1110.001', 'T1133', 'T1078'],
    ],
    [
      'centinela-win-kerberos-bruteforce-success',
      'temporal_ordered',
      ['centinela-win-kerberos-bruteforce', 'centinela-win-kerberos-success'],
      ['source.ip', 'user.name'],
      30,
      null,
      null,
      false,
      'critical',
      ['T1110.001', 'T1078.002'],
    ],
    [
      'centinela-win-bruteforce-success',
      'temporal_ordered',
      ['centinela-win-bruteforce', 'centinela-win-logon-success'],
      ['source.ip'],
      30,
      null,
      null,
      false,
      'critical',
      ['T1110.001', 'T1078'],
    ],
  ];

  it.each(correlations)(
    '%s: %s over %j',
    (name, type, rules, groupBy, minutes, gte, field, generate, level, techniques) => {
      const compiled = ruleSet.correlations.find((c) => c.meta.name === name);
      expect(compiled).toBeDefined();
      expect(compiled?.refs.map((id) => ruleSet.rule(id)?.meta.name)).toEqual(rules);
      expect(compiled).toMatchObject({
        type,
        groupBy,
        timespanMs: minutes * 60_000,
        limits: gte === null ? {} : { gte },
        valueFields: field === null ? [] : [field],
        decidedBy: 'match',
        generate,
      });
      expect(compiled?.meta).toMatchObject({
        level,
        techniques,
        author: 'DavidRamPari',
        license: 'MIT',
      });
    },
  );

  it('the brute-force correlation keeps the id given in ARCHITECTURE §6', () => {
    expect(byName('centinela-ssh-bruteforce')?.id).toBe('6c1f0b6e-5f5a-4e61-9a0e-1f2b3c4d5e6f');
  });
});

describe('what the documents say of them', () => {
  const read = (path: string) => readFileSync(join(repoRoot, path), 'utf8');
  const number = (value: number) => value.toLocaleString('en-US');
  const own = ruleSet.rules.filter(({ meta }) => meta.origin === 'centinela').length;

  it.each(['README.md', 'README.es.md'])('%s has how many there are', (path) => {
    const text = read(path);
    const total = number(ruleSet.rules.length);
    expect(text).toMatch(new RegExp(`(with|con) ${total} (Sigma rules|reglas Sigma)`));
    expect(text).toMatch(new RegExp(`(Ámbar's ${own} own rules|${own} reglas propias)`));
  });

  it.each([
    ['README.md', 'of', { 12: 'twelve', 13: 'thirteen', 14: 'fourteen' }, 'kinds of log'],
    ['README.es.md', 'de', { 12: 'doce', 13: 'trece', 14: 'catorce' }, 'tipos de log'],
  ])('%s has what the reports count, and how many logs are read', (path, of, words, kinds) => {
    const text = read(path);
    for (const report of ['docs/content-pack-report.md', 'content/centinela-report.md']) {
      const [, passed, all] =
        /\*\*Fixtures passing\*\* \| \*\*([\d,]+) \/ ([\d,]+)/.exec(read(report)) ?? [];
      expect(text, report).toContain(`${passed} ${of} ${all}`);
    }
    const word = Object.entries(words).find(([count]) => count === `${SOURCE_TYPES.length}`)?.[1];
    expect(text).toContain(`${word} ${kinds}`);
  });

  it('and so has DETECTION.md, by folder', () => {
    const text = read('docs/DETECTION.md');
    const inFolder = (folder: string) =>
      ruleSet.rules.filter(({ meta }) => meta.path.startsWith(`rules/${folder}/`)).length;
    expect(text).toContain(`Every one of the ${number(ruleSet.rules.length)} rules loads`);
    for (const folder of ['sigma', 'centinela', 'correlation']) {
      const row = text.split('\n').find((line) => line.startsWith(`| \`rules/${folder}/\` |`));
      expect(row?.endsWith(`| ${number(inFolder(folder))} |`), folder).toBe(true);
    }
  });
});

describe('prefilter', () => {
  const samples = readRegressionSamples(rulesDir, PROCESS_CREATION_FOLDER);
  it.each([
    ['linux/web mix', () => linuxWebEvents(3000)],
    ['windows mix', () => windowsEvents(3000, samples)],
  ])('gives the same candidates as exhaustive evaluation on the %s', (_name, build) => {
    const events = build();
    const fast = createEngine(ruleSet);
    const exhaustive = createEngine(ruleSet, { prefilter: false });
    const a = events.flatMap((e) => fast.process(e));
    const b = events.flatMap((e) => exhaustive.process(e));
    expect(a.length).toBeGreaterThan(0);
    expect(a).toEqual(b);
  });

  it('leaves in every rule that matches one of the events of its guide', () => {
    let matches = 0;
    const missed: string[] = [];
    for (const name of CONTENT_FOLDERS) {
      for (const { content } of readContentDir(join(repoRoot, 'content', name)).entries) {
        const rule = ruleSet.rule(content.rule.id)?.compiled;
        if (rule?.kind !== 'sigma') continue;
        const plan = buildRulePlan([rule], ruleSet.literals);
        for (const { event } of [
          ...(content.fixtures?.positive ?? []),
          ...(content.fixtures?.negative ?? []),
        ]) {
          const view = fixtureView(event, ruleSet);
          if (!rule.detection.matches(view)) continue;
          matches += 1;
          if (selectRules(plan, view, ruleSet.literals).length === 0) missed.push(rule.meta.path);
        }
      }
    }
    expect(missed).toEqual([]);
    expect(matches).toBeGreaterThan(5000);
  });

  it('has something to ask of almost every rule', () => {
    const always = ruleSet.sigma.filter(({ detection }) => detection.requires === null);
    expect(always.length).toBeLessThanOrEqual(12);
  });
});
