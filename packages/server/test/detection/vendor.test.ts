/** Bringing the rules of SigmaHQ up to date (S31), from a repository made here. */
import { execFileSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import type { LogSource } from '@centinela/shared';
import { afterAll, beforeEach, describe, expect, it } from 'vitest';
import { parseUpdateArgs } from '../../src/detection/cli/args.js';
import { listRuleFiles, readSigmaCommit } from '../../src/detection/rules/loader.js';
import { describeUpdate } from '../../src/detection/vendor/describe.js';
import { upstreamPath, VENDORED_FOLDERS } from '../../src/detection/vendor/folders.js';
import { applyUpdate, planUpdate, readCheckout } from '../../src/detection/vendor/update.js';
import { sigmaRule, testId } from './helpers.js';

const scratch = mkdtempSync(join(tmpdir(), 'rules-update-'));
afterAll(() => rmSync(scratch, { recursive: true }));

const WINDOWS = { product: 'windows', category: 'process_creation' };
const SSHD = 'linux/builtin/sshd/lnx_sshd.yml';
const CREATED = 'windows/process_creation/proc_creation_win_a.yml';
const THREAT = 'emerging-threats/2026/Exploits/CVE-2026-1/proc_creation_win_exploit.yml';

const README = `# Vendored
<!-- rules:update writes the version -->
<!-- end of the version -->
Words of ours.
<!-- rules:update writes the folders -->
<!-- end of the folders -->
<!-- rules:update writes the samples -->
<!-- end of the samples -->
More of them.
`;

let runs = 0;
let upstream: string;
let rulesDir: string;

function write(root: string, path: string, text: string): void {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), text);
}

/** What the working folder of `upstream` has becomes its last commit. */
function commit(): void {
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', upstream, '-c', 'commit.gpgsign=false', ...args], {
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: 'a',
        GIT_AUTHOR_EMAIL: 'a@example.com',
        GIT_AUTHOR_DATE: '2026-12-22T10:00:00Z',
        GIT_COMMITTER_NAME: 'a',
        GIT_COMMITTER_EMAIL: 'a@example.com',
        GIT_COMMITTER_DATE: '2026-12-22T10:00:00Z',
      },
    });
  git('add', '--all');
  git('commit', '--quiet', '--allow-empty', '--message', 'rules');
}

const rule = (title: string, logsource: LogSource, more: Record<string, unknown> = {}) =>
  sigmaRule({ title, logsource, detection: { s: { Image: title }, condition: 's' }, ...more });

const here = (path: string) => join(rulesDir, 'sigma', path);
const there = (path: string) => join(upstream, upstreamPath(path));
const plan = () => planUpdate(readCheckout(upstream), rulesDir);
const update = () => applyUpdate(plan(), rulesDir);
const guides = new Set<string>();
const said = () => describeUpdate(plan(), { commit: readSigmaCommit(rulesDir), guides });

beforeEach(() => {
  runs += 1;
  upstream = join(scratch, `upstream-${runs}`);
  rulesDir = join(scratch, `rules-${runs}`);
  write(upstream, 'LICENSE', 'released under the Detection Rule License (DRL) 1.1');
  for (const { path } of VENDORED_FOLDERS) write(upstream, `rules/${path}/README.md`, 'a folder');
  write(upstream, upstreamPath(SSHD), rule('sshd', { product: 'linux', service: 'sshd' }));
  write(upstream, upstreamPath(CREATED), rule('A', WINDOWS));
  write(upstream, upstreamPath(THREAT), rule('Exploit', WINDOWS, { level: 'critical' }));
  write(
    upstream,
    'rules-emerging-threats/2026/Malware/x/proc_creation_macos_x.yml',
    rule('P', { product: 'macos', category: 'process_creation' }),
  );
  write(upstream, 'rules-threat-hunting/windows/hunt.yml', rule('H', WINDOWS));
  write(upstream, 'regression_data/pipelines/process_creation_fieldmapping.yml', 'fieldmappings:');
  for (const path of [CREATED, THREAT, 'windows/process_creation/nobody.yml']) {
    const samples = `regression_data/${upstreamPath(path.slice(0, -4))}`;
    write(upstream, `${samples}/info.yml`, 'date: 2026-12-01');
    write(upstream, `${samples}/x.json`, '{}');
    write(upstream, `${samples}/x.evtx`, 'binary');
  }
  execFileSync('git', ['init', '--quiet', upstream]);
  commit();
  write(rulesDir, 'sigma/README.md', README);
  write(rulesDir, 'sigma/LICENSE.Detection.Rules.md', 'the license');
  write(rulesDir, 'centinela/own.yml', rule('Own', WINDOWS));
});

describe('bringing the rules up to date', () => {
  it('takes the folders of the table, and the threats of a log that is read', () => {
    update();
    expect(listRuleFiles(rulesDir)).toEqual(
      ['centinela/own.yml', ...[THREAT, SSHD, CREATED].map((path) => `sigma/${path}`)].sort(),
    );
    for (const path of [THREAT, SSHD, CREATED]) {
      expect(readFileSync(here(path), 'utf8')).toBe(readFileSync(there(path), 'utf8'));
    }
  });

  it('takes the samples of those rules, and not the original event logs', () => {
    update();
    for (const path of [CREATED, THREAT]) {
      const samples = here(`regression/${path.slice(0, -4)}`);
      expect(existsSync(join(samples, 'x.json'))).toBe(true);
      expect(existsSync(join(samples, 'info.yml'))).toBe(true);
      expect(existsSync(join(samples, 'x.evtx'))).toBe(false);
    }
    expect(existsSync(here('regression/windows/process_creation/nobody'))).toBe(false);
    expect(existsSync(here('regression/pipelines/process_creation_fieldmapping.yml'))).toBe(true);
  });

  it('writes which version they are and how many, and keeps the rest of the words', () => {
    update();
    const { commit: id } = readCheckout(upstream);
    expect(readSigmaCommit(rulesDir)).toBe(id);
    const readme = readFileSync(here('README.md'), 'utf8');
    expect(readme).toContain(`- Source commit: ${id} (2026-12-22)`);
    expect(readme).toContain(
      '| `windows/process_creation/` | `rules/windows/process_creation/` | 1 |',
    );
    expect(readme).toContain('| `emerging-threats/` | `rules-emerging-threats/` | 1 |');
    expect(readme).toContain('| **Total** | | **3** |');
    expect(readme).toContain('Rules with samples: 2, of which 1 are in');
    expect(readme).toContain('Words of ours.');
    expect(readme).toContain('More of them.');
    expect(readFileSync(here('LICENSE.Detection.Rules.md'), 'utf8')).toBe('the license');
  });

  it('changes nothing the second time', () => {
    update();
    const readme = readFileSync(here('README.md'), 'utf8');
    expect(plan().changes).toEqual([]);
    update();
    expect(readFileSync(here('README.md'), 'utf8')).toBe(readme);
  });

  it('takes away what SigmaHQ took away, with its samples and the folders that are left empty', () => {
    update();
    rmSync(join(upstream, 'rules-emerging-threats/2026/Exploits'), { recursive: true });
    commit();
    expect(said()).toMatch(new RegExp(` {2}gone: 1\n {4}${THREAT} \\(Exploit\\)`));
    update();
    expect(existsSync(here('emerging-threats'))).toBe(false);
    expect(existsSync(here('regression/emerging-threats'))).toBe(false);
    expect(existsSync(here(CREATED))).toBe(true);
  });
});

describe('what an update changes', () => {
  it('is told apart: new, moved, another level, something else to look for, other words', () => {
    const id = testId();
    const of = (more: Record<string, unknown>) =>
      sigmaRule({
        id,
        title: 'A',
        level: 'low',
        logsource: WINDOWS,
        detection: { s: { Image: 'a' }, condition: 's' },
        ...more,
      });
    write(upstream, upstreamPath(CREATED), of({}));
    commit();
    expect(said()).toMatch(/^SigmaHQ unknown -> [0-9a-f]{8} \(2026-12-22\)\nRules: 0 -> 3\n/);
    expect(said()).toContain('  new: 3 (1 critical, 2 low), 1 of them in emerging-threats/\n');
    expect(said()).toContain(`    ${SSHD}\n`);
    expect(said()).not.toContain(`    ${THREAT}`);
    update();

    write(upstream, upstreamPath(CREATED), of({ author: 'Somebody else' }));
    expect(said()).toContain('  only other words: 1\n');
    write(upstream, upstreamPath(CREATED), of({ level: 'high' }));
    expect(said()).toContain(`  another level: 1\n    ${CREATED}: low -> high\n`);
    expect(said()).toContain('  only other words: 0\n');
    const other = { s: { Image: 'b' }, condition: 's' };
    write(upstream, upstreamPath(CREATED), of({ detection: other }));
    expect(said()).toContain(
      '  look for something else: 1, 0 of them with a guide written before\n',
    );
    guides.add(id);
    expect(said()).toContain(
      '  look for something else: 1, 1 of them with a guide written before\n',
    );
    guides.clear();
    write(
      upstream,
      upstreamPath(CREATED),
      of({ logsource: { product: 'windows', service: 'security' } }),
    );
    expect(said()).toContain('  look for something else: 1,');

    rmSync(there(CREATED));
    const moved = 'windows/process_creation/proc_creation_win_b.yml';
    write(upstream, upstreamPath(moved), of({}));
    expect(said()).toContain(`  moved: 1\n    ${CREATED} -> ${moved}\n`);
    expect(said()).toContain('  new: 0, 0 of them');
    expect(said()).toContain('  gone: 0\n');
  });
});

describe('what is not taken', () => {
  it('a folder that is not SigmaHQ’s repository, or one with another license', () => {
    expect(() => readCheckout(rulesDir)).toThrow('not a SigmaHQ checkout: no rules/');
    write(upstream, 'LICENSE', 'All rights reserved');
    expect(() => readCheckout(upstream)).toThrow('LICENSE no longer names');
  });

  it('a version without one of the folders, which would take its rules away in silence', () => {
    rmSync(join(upstream, 'rules/web/product'), { recursive: true });
    expect(plan).toThrow('SigmaHQ has no rules/web/product/ any more');
  });

  it('a file that is no rule, two rules with the same id, and a link', () => {
    const extra = 'windows/process_creation/proc_creation_win_extra.yml';
    write(upstream, upstreamPath(extra), 'title: Without an id');
    expect(plan).toThrow(`${extra} is not a rule`);
    write(upstream, upstreamPath(extra), readFileSync(there(CREATED), 'utf8'));
    expect(plan).toThrow('have the same id');
    rmSync(there(extra));
    symlinkSync('/etc/passwd', there(extra));
    expect(plan).toThrow('is neither a file nor a folder');
  });

  it('what a link leads to, where a folder or the file of field names should be (S18-S31 review)', () => {
    // What is outside the repository of SigmaHQ, and would be copied among the rules.
    const outside = join(scratch, `outside-${runs}`);
    write(outside, 'config.json', '{"auths":{"registry.example":{"auth":"c2VjcmV0"}}}');
    write(outside, 'windows/key.yml', rule('Key', WINDOWS));
    write(outside, `${CREATED.slice(0, -4)}/config.json`, '{"auths":{}}');
    const samples = `regression_data/${upstreamPath(CREATED.slice(0, -4))}`;
    const mapping = 'regression_data/pipelines/process_creation_fieldmapping.yml';
    const links: Array<[path: string, to: string]> = [
      [samples, outside],
      [mapping, join(outside, 'config.json')],
      ['rules/web/product', join(outside, 'windows')],
      ['rules-emerging-threats', outside],
      ['regression_data/rules', outside],
    ];
    for (const [path, to] of links) {
      const kept = join(scratch, `kept-${runs}`);
      execFileSync('mv', [join(upstream, path), kept]);
      symlinkSync(to, join(upstream, path));
      expect(plan, path).toThrow('is a link, or below one');
      rmSync(join(upstream, path));
      execFileSync('mv', [kept, join(upstream, path)]);
    }
    expect([...plan().files.keys()].filter((path) => path.includes('config'))).toEqual([]);
  });

  it('leaves everything as it was when it stops', () => {
    update();
    const before = listRuleFiles(rulesDir);
    write(upstream, upstreamPath(SSHD), 'no: rule');
    expect(update).toThrow();
    expect(listRuleFiles(rulesDir)).toEqual(before);
  });
});

describe('npm run rules:update', () => {
  it('reads its options', () => {
    expect(parseUpdateArgs([])).toEqual({ from: null, ref: 'master', dryRun: false });
    expect(parseUpdateArgs(['--ref', 'r2026-12-01', '--dry-run'])).toEqual({
      from: null,
      ref: 'r2026-12-01',
      dryRun: true,
    });
    expect(parseUpdateArgs(['--from', '/tmp/sigma'])).toMatchObject({ from: '/tmp/sigma' });
    expect(parseUpdateArgs(['-h'])).toBe('help');
  });

  it('never gives git an option in place of a name', () => {
    for (const ref of ['--upload-pack=touch /tmp/x', '-x', 'a b', '$(id)', '']) {
      expect(() => parseUpdateArgs([`--ref=${ref}`])).toThrow('--ref: must be the name');
    }
    expect(() => parseUpdateArgs(['--from', '/a', '--ref', 'b'])).toThrow(
      'cannot be used together',
    );
  });
});
