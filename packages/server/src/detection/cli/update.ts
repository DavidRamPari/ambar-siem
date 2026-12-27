/**
 * `npm run rules:update`: bring the rules of SigmaHQ up to date (S31). Everything that looks at
 * them runs after that: the report, the lint and the test events of the guides. What they
 * find is for a person to decide, and the change is reviewed like any other.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { behind, readGuides } from '../../content/read-with.js';
import { repoRoot } from '../../paths.js';
import { readSigmaCommit } from '../rules/loader.js';
import { describeUpdate } from '../vendor/describe.js';
import { applyUpdate, planUpdate, readCheckout } from '../vendor/update.js';
import { parseUpdateArgs, UPDATE_USAGE, type UpdateArgs } from './args.js';

const SIGMAHQ = 'https://github.com/SigmaHQ/sigma.git';

/** Downloads one version, without its history, into a folder of its own. */
function download(ref: string, dir: string): void {
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', dir, ...args], {
      stdio: ['ignore', 'ignore', 'inherit'],
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
    });
  git('init', '--quiet');
  git('fetch', '--quiet', '--depth', '1', SIGMAHQ, ref);
  git('checkout', '--quiet', 'FETCH_HEAD');
}

/** The rules that have a guide, by the name of its file. */
function guides(): Set<string> {
  const files = readdirSync(join(repoRoot, 'content', 'sigma'));
  return new Set(files.map((file) => file.replace(/\.json$/, '').toLowerCase()));
}

function run(script: string): boolean {
  process.stdout.write(`\n`);
  const npm = process.env['npm_execpath'];
  const args = ['run', '--silent', script];
  const { status } =
    npm === undefined
      ? spawnSync('npm', args, { cwd: repoRoot, stdio: 'inherit' })
      : spawnSync(process.execPath, [npm, ...args], { cwd: repoRoot, stdio: 'inherit' });
  return status === 0;
}

function update({ from, ref, dryRun }: UpdateArgs): number {
  const rulesDir = join(repoRoot, 'rules');
  const temporary = from === null ? mkdtempSync(join(tmpdir(), 'sigmahq-')) : null;
  try {
    if (temporary !== null) {
      process.stdout.write(`Downloading ${SIGMAHQ} (${ref})\n`);
      download(ref, temporary);
    }
    const plan = planUpdate(readCheckout(from ?? temporary ?? ''), rulesDir);
    const was = { commit: readSigmaCommit(rulesDir), guides: guides() };
    process.stdout.write(`${describeUpdate(plan, was)}\n`);
    if (dryRun) return 0;
    applyUpdate(plan, rulesDir);
    const again = behind(readGuides(join(repoRoot, 'content'), rulesDir)).length;
    process.stdout.write(
      `Guides to read again, since their rule changed: ${again} (npm run content:read says which)\n`,
    );
  } finally {
    if (temporary !== null) rmSync(temporary, { recursive: true, force: true });
  }
  // All of them, whatever the first one says.
  const passed = ['rules:report', 'rules:lint', 'content:validate'].map(run);
  return passed.every(Boolean) ? 0 : 1;
}

function main(argv: string[]): number {
  let args: UpdateArgs | 'help';
  try {
    args = parseUpdateArgs(argv);
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n\n${UPDATE_USAGE}`);
    return 2;
  }
  if (args === 'help') {
    process.stdout.write(UPDATE_USAGE);
    return 0;
  }
  try {
    return update(args);
  } catch (err) {
    process.stderr.write(
      `rules:update failed: ${err instanceof Error ? err.message : String(err)}\n`,
    );
    return 1;
  }
}

process.exitCode = main(process.argv.slice(2));
