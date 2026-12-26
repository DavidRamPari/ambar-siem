/**
 * `npm run demo:online -- [--base /ambar-siem/] [--site https://user.github.io] [--out folder]`
 *
 * Builds the dashboard as a page that needs no server, for a host of static files
 * (docs/decisions/S51.md). Its data is the one of the tests, which is invented, and the guides of
 * its rules are the real ones. `--base` is the path that it will be served from, and `--site`
 * what goes before it, for the picture that a link to it shows in a message.
 */
import { spawnSync } from 'node:child_process';
import { copyFile, mkdir, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import type { PlaybookLanguage } from '@centinela/shared';
import { firstSentence } from '../packages/server/src/content/in-short.js';
import { loadContentPack } from '../packages/server/src/content/pack.js';
import { loadRuleSet } from '../packages/server/src/detection/index.js';
import { repoRoot } from '../packages/server/src/paths.js';
import { CENTINELA_FIXTURE_RULES } from '../packages/web/src/mocks/fixtures/centinela-rules.js';
import { SIGMAHQ_FIXTURE_RULES } from '../packages/web/src/mocks/fixtures/sigma-rules.js';

const { values } = parseArgs({
  options: {
    base: { type: 'string', default: '/' },
    site: { type: 'string', default: '' },
    out: { type: 'string', default: join(repoRoot, 'packages', 'web', 'dist-demo') },
  },
});
const { base, site } = values;
const out = resolve(values.out);
// It goes into a command, and a path is all that it can be.
if (!/^\/(?:[\w.-]+\/)*$/.test(base)) {
  throw new Error(`--base begins and ends with a slash, like /ambar-siem/: ${base}`);
}

const vite = join(repoRoot, 'node_modules', 'vite', 'bin', 'vite.js');
const { status } = spawnSync(
  process.execPath,
  [vite, 'build', '--base', base, '--outDir', out, '--emptyOutDir', '--sourcemap', 'false'],
  {
    cwd: join(repoRoot, 'packages', 'web'),
    env: { ...process.env, VITE_ONLINE_DEMO: 'true', VITE_PUBLIC_URL: site },
    stdio: 'inherit',
  },
);
if (status !== 0) process.exit(status ?? 1);

// The address of any page but the first is not a file. The answer to those is the same page,
// which knows by its address what to show.
await copyFile(join(out, 'index.html'), join(out, '404.html'));
// So that GitHub Pages serves the files as they are.
await writeFile(join(out, '.nojekyll'), '');

const pack = loadContentPack(join(repoRoot, 'content'));
const ruleSet = loadRuleSet(join(repoRoot, 'rules'));
const ownIds = CENTINELA_FIXTURE_RULES.map(({ id, name }) => [id, ruleSet.named(name)?.meta.id]);
const sigmaIds = SIGMAHQ_FIXTURE_RULES.map(({ id }) => [id, id]);
await mkdir(join(out, 'playbooks'), { recursive: true });
let guides = 0;
/** What each rule alerts of, in a sentence, as `GET /api/playbooks/in-short` says it. */
const inShort: Record<string, Record<PlaybookLanguage, string>> = {};
for (const [id, real] of [...ownIds, ...sigmaIds]) {
  const stored = real === undefined ? undefined : pack.get(real);
  if (!stored || id === undefined) continue;
  // Which model wrote each one is for whoever works on them, in `content/`. The page says that
  // it was AI.
  const guide = { ...stored, generated: { ...stored.generated, model: 'AI' } };
  await writeFile(join(out, 'playbooks', `${id}.json`), JSON.stringify(guide));
  const { en, es } = stored.playbooks;
  inShort[id] = { en: firstSentence(en.summary), es: firstSentence(es.summary) };
  guides += 1;
}
await writeFile(join(out, 'playbooks', 'in-short.json'), JSON.stringify(inShort));
process.stdout.write(`\nThe demo is in ${out}, for ${base}, with ${guides} guides.\n`);
