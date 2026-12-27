/** What every version that is published has (docs/RELEASING.md). */
import { existsSync, globSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { repoRoot } from '../../src/paths.js';
import { ANSWERS_FILE, UPGRADE_FOLDER, isAtLeast, type Answers } from './data.js';

const read = (path: string) => readFileSync(join(repoRoot, path), 'utf8');
const settingsOf = (text: string) =>
  [...text.matchAll(/^#? ?([A-Z][A-Z0-9_]+)=/gm)].map((found) => found[1] ?? '');

interface PackageJson {
  version: string;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
}
const packageJson = (path: string) => JSON.parse(read(path)) as PackageJson;

const { version } = packageJson('package.json');
/** The first one has no notes of its own. */
const published = [
  '0.1.0',
  ...readdirSync(join(repoRoot, 'docs/releases')).map((file) => file.replace(/\.md$/, '')),
];

describe('a version that is published', () => {
  it('has one number, the same everywhere', () => {
    const found: Record<string, string | undefined> = {
      'the collector, when it sends': /centinela-collector\/([\d.]+)/.exec(
        read('packages/collector/src/forwarder.ts'),
      )?.[1],
      'what is asked for in a report of a bug': /placeholder: '([\d.]+)'/.exec(
        read('.github/ISSUE_TEMPLATE/bug_report.yml'),
      )?.[1],
      'what is asked of whoever tried it': /placeholder: ([\d.]+), /.exec(
        read('.github/ISSUE_TEMPLATE/tried_it.yml'),
      )?.[1],
    };
    for (const path of globSync('packages/*/package.json', { cwd: repoRoot })) {
      const { version: own, dependencies, devDependencies } = packageJson(path);
      found[path] = own;
      for (const [name, range] of Object.entries({ ...dependencies, ...devDependencies })) {
        if (name.startsWith('@centinela/')) found[`${path}, ${name}`] = range.replace('^', '');
      }
    }
    expect(found).toEqual(Object.fromEntries(Object.keys(found).map((where) => [where, version])));
  });

  it('has notes, which say how to get to it from the one before', () => {
    expect(published).toContain(version);
    for (const one of published.slice(1)) {
      expect(read(`docs/releases/${one}.md`), one).toMatch(/^## Upgrading from \d/m);
    }
  });

  it('left its database, with which later ones are compared', () => {
    const missing = published.filter(
      (one) => !existsSync(join(repoRoot, UPGRADE_FOLDER, one, ANSWERS_FILE)),
    );
    expect(missing).toEqual([]);
  });

  it('has every setting of the ones before it', () => {
    const now = new Set(settingsOf(read('.env.example')));
    for (const one of published.filter((other) => isAtLeast(version, other))) {
      const [first = ''] = read(join(UPGRADE_FOLDER, one, ANSWERS_FILE)).split('\n', 1);
      const { settings } = JSON.parse(first) as Pick<Answers, 'settings'>;
      expect(settings.length, one).toBeGreaterThan(20);
      expect(
        settings.filter((name) => !now.has(name)),
        one,
      ).toEqual([]);
    }
  });
});
