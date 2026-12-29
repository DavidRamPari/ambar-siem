/** With which rule each guide was read, in the repository and through its command (S60). */
import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { parseReadArgs } from '../../src/content/cli/args.js';
import { readContentPack } from '../../src/content/pack.js';
import { behind, READ_WITH_FILE, readGuides, readMarks } from '../../src/content/read-with.js';
import { CONTENT_FOLDERS } from '../../src/content/validate.js';
import { loadRuleSet } from '../../src/detection/index.js';
import { repoRoot } from '../../src/paths.js';

const FAILURE = '5ab518e4-b4bf-44a2-9874-a8e86a590287';
const SUCCESS = '5a38afe9-6011-4196-adb3-a12029a56d4b';

describe('the guides of the repository', () => {
  it('have a mark each, of a rule that is here, and nothing else has one', () => {
    const guides = readGuides(join(repoRoot, 'content'), join(repoRoot, 'rules'));
    expect(guides.length).toBeGreaterThan(3000);
    expect(guides.filter(({ read }) => read === null)).toEqual([]);
    expect([...readMarks(join(repoRoot, 'content')).keys()].sort()).toEqual(
      guides.map(({ ruleId }) => ruleId).sort(),
    );
  });

  it('go in the image with their marks', () => {
    const image = readFileSync(join(repoRoot, 'packages/server/Dockerfile'), 'utf8').split('\n');
    for (const name of [...CONTENT_FOLDERS, READ_WITH_FILE]) {
      expect(image).toContain(`COPY content/${name} content/${name}`);
    }
  });

  it('say what passes below the number of each rule that counts', () => {
    const guides = readContentPack(join(repoRoot, 'content'));
    const words = new Map([
      [5, ['five', 'cinco']],
      [10, ['ten', 'diez']],
      [20, ['twenty', 'veinte']],
    ]);
    const counting = loadRuleSet(join(repoRoot, 'rules')).correlations.filter(({ type }) =>
      ['event_count', 'value_count'].includes(type),
    );
    expect(counting.length).toBeGreaterThanOrEqual(13);
    for (const { meta, limits } of counting) {
      const [en, es] = words.get(limits.gte ?? 0) ?? [String(limits.gte), String(limits.gte)];
      const said = guides.get(meta.id)?.playbooks;
      expect(said?.en.whatItDetects, meta.title).toContain(`fewer than ${en} `);
      expect(said?.es.whatItDetects, meta.title).toContain(`menos de ${es} `);
    }
  });
});

describe('npm run content:read', () => {
  let root: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'centinela-read-with-'));
    for (const folder of ['content/centinela', 'rules/centinela/linux']) {
      mkdirSync(join(root, folder), { recursive: true });
    }
    for (const id of [FAILURE, SUCCESS]) {
      cpSync(join(repoRoot, `content/centinela/${id}.json`), join(root, `content/centinela/${id}.json`));
    }
    for (const name of ['ssh_auth_failure', 'ssh_auth_success', 'user_created']) {
      cpSync(
        join(repoRoot, `rules/centinela/linux/${name}.yml`),
        join(root, `rules/centinela/linux/${name}.yml`),
      );
    }
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function run(...args: string[]) {
    const result = spawnSync(
      process.execPath,
      [
        ...['--conditions=@centinela/source', '--import', 'tsx', 'src/content/cli/read.ts'],
        ...['--content', join(root, 'content'), '--rules', join(root, 'rules'), ...args],
      ],
      { cwd: fileURLToPath(new URL('../..', import.meta.url)), encoding: 'utf8', timeout: 60_000 },
    );
    return { status: result.status, out: result.stdout, err: result.stderr };
  }
  const left = () =>
    behind(readGuides(join(root, 'content'), join(root, 'rules'))).map(({ ruleId }) => ruleId);

  it('says which ones there are to read, and writes down the ones that were', () => {
    // The rule without a guide is none of them.
    const first = run();
    expect(first).toMatchObject({ status: 0, err: '' });
    expect(first.out).toBe(
      [
        'Guides: 2, to read again: 2',
        `  ${FAILURE}  centinela/linux/ssh_auth_failure.yml (SSH authentication failure)`,
        `  ${SUCCESS}  centinela/linux/ssh_auth_success.yml (SSH authentication success)`,
        '',
      ].join('\n'),
    );
    expect(run(FAILURE.toUpperCase()).out).toMatch(/^Written down as read: 1\nGuides: 2, .*: 1\n/);
    expect(left()).toEqual([SUCCESS]);
    expect(run('--all').out).toBe('Written down as read: 2\nGuides: 2, to read again: 0\n');

    // One rule changes, and only its guide is to be read again, here and for the dashboard.
    const file = join(root, 'rules/centinela/linux/ssh_auth_success.yml');
    writeFileSync(file, readFileSync(file, 'utf8').replace('level: informational', 'level: low'));
    expect(left()).toEqual([SUCCESS]);
    const pack = readContentPack(join(root, 'content'));
    expect(pack.errors).toEqual([]);
    expect(pack.get(SUCCESS)?.readWith).toMatch(/^[0-9a-f]{16}$/);
  });

  it('refuses what is not the id of a rule with a guide, and changes nothing', () => {
    expect(() => parseReadArgs(['one'])).toThrow('not the id of a rule: one');
    expect(() => parseReadArgs(['--all', FAILURE])).toThrow('--all or some ids, not both');
    expect(run('one')).toMatchObject({ status: 2 });
    const unknown = '00000000-0000-4000-8000-000000000001';
    const refused = run(FAILURE, unknown);
    expect(refused).toMatchObject({ status: 1 });
    expect(refused.err).toContain(`no guide of a rule that is here: ${unknown}`);
    expect(left()).toEqual([FAILURE, SUCCESS]);
  });

  it('goes on without the marks when their file is not right', () => {
    writeFileSync(join(root, 'content', READ_WITH_FILE), '{ "x": 1 }');
    const pack = readContentPack(join(root, 'content'));
    expect(pack.errors).toEqual([{ file: READ_WITH_FILE, reason: 'invalid marks' }]);
    expect(pack.get(FAILURE)?.readWith).toBeNull();
  });
});
