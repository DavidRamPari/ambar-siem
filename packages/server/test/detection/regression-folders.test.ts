/**
 * SigmaHQ's regression samples through the `windows_event` parser, by rule folder (S13):
 * every sample file must pass (S70), every rule in the Windows folders must compile, and the
 * committed report must say the same.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadRuleSet } from '../../src/detection/index.js';
import {
  evaluateRegression,
  PROCESS_CREATION_FOLDER,
  summarizeRegressionFiles,
  summarizeRegressionFolders,
} from '../../src/detection/regression.js';
import { folderOf } from '../../src/detection/report.js';
import { VENDORED_FOLDERS } from '../../src/detection/vendor/folders.js';
import { repoRoot } from '../../src/paths.js';
import { vendoredRules, vendoredSamples } from './helpers.js';

const rulesDir = join(repoRoot, 'rules');
const ruleSet = loadRuleSet(rulesDir);
const results = evaluateRegression(ruleSet, rulesDir);
const files = summarizeRegressionFiles(results, rulesDir);
const folders = summarizeRegressionFolders(files);

/** Folders vendored in S13 that come with samples (rules/sigma/README.md). */
const S13_FOLDERS = [
  'sigma/windows/builtin',
  'sigma/windows/builtin/appxdeployment_server',
  'sigma/windows/builtin/bits_client',
  'sigma/windows/builtin/firewall_as',
  'sigma/windows/builtin/security',
  'sigma/windows/builtin/taskscheduler',
  'sigma/windows/builtin/windefend',
  'sigma/windows/builtin/wmi',
  'sigma/windows/create_stream_hash',
  'sigma/windows/dns_query',
  'sigma/windows/file/file_event',
  'sigma/windows/image_load',
  'sigma/windows/network_connection',
  'sigma/windows/pipe_created',
  'sigma/windows/powershell/powershell_script',
  'sigma/windows/process_access',
  'sigma/windows/registry/registry_delete',
  'sigma/windows/registry/registry_event',
  'sigma/windows/registry/registry_set',
  'sigma/windows/sysmon',
  'sigma/windows/wmi_event',
];

describe('golden: SigmaHQ regression samples through the windows_event parser', () => {
  it('reads the samples of every vendored folder', () => {
    const threats = folders.filter((f) => f.folder.startsWith('sigma/emerging-threats/'));
    expect(folders.filter((f) => !threats.includes(f)).map((f) => f.folder)).toEqual(
      [...S13_FOLDERS, PROCESS_CREATION_FOLDER].sort(),
    );
    expect(threats.length).toBeGreaterThanOrEqual(10);
    expect(files).toHaveLength(vendoredSamples());
  });

  // Three scripts of 14,700 characters missed while the engine read 8,192 of a field (S13-08).
  it('every sample file passes, the scripts whose match is at their end too (S70)', () => {
    expect(files.filter((f) => !f.passed).map((f) => f.path)).toEqual([]);
    const scripts = files.filter((f) => f.folder === 'sigma/windows/powershell/powershell_script');
    expect(scripts).toHaveLength(65);
  });

  it('explains each miss; none is a parser rejection or a logsource the event lacks', () => {
    for (const failure of results.filter((r) => !r.passed)) {
      expect(failure.reason, failure.sample.path).toMatch(/^condition false/);
    }
  });
});

describe('vendored Windows rules', () => {
  it('every rule in the Windows folders loads and compiles', () => {
    const windows = ruleSet.rules.filter((r) => r.meta.path.startsWith('rules/sigma/windows/'));
    const folders = VENDORED_FOLDERS.map(({ path }) => path).filter((p) =>
      p.startsWith('windows/'),
    );
    expect(windows).toHaveLength(folders.reduce((sum, path) => sum + vendoredRules(path), 0));
    expect(windows.filter((r) => !r.meta.supported).map((r) => r.meta.path)).toEqual([]);
    expect(ruleSet.errors.filter((e) => e.path.startsWith('rules/sigma/'))).toEqual([]);
  });

  it('counts the folders that group others one level deeper', () => {
    expect(folderOf('rules/sigma/windows/registry/registry_set/x.yml')).toBe(
      'sigma/windows/registry/registry_set',
    );
    expect(folderOf('rules/sigma/windows/builtin/security/account_management/x.yml')).toBe(
      'sigma/windows/builtin/security',
    );
    expect(folderOf('rules/sigma/windows/builtin/x.yml')).toBe('sigma/windows/builtin');
    expect(folderOf('rules/sigma/linux/builtin/sshd/x.yml')).toBe('sigma/linux/builtin');
  });

  it('the committed docs/rules-report.md shows these results', () => {
    const report = readFileSync(join(repoRoot, 'docs', 'rules-report.md'), 'utf8');
    for (const folder of folders) {
      expect(report).toContain(
        `| \`${folder.folder}\` | ${folder.files} | ${folder.filesPassed} |`,
      );
    }
  });
});
