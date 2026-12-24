/**
 * Brings the rules of SigmaHQ up to date from a checkout of its repository (S31,
 * `npm run rules:update`). They are copied as they are, byte by byte, with the regression
 * samples of the ones that have them, and `rules/sigma/README.md` says which version they are.
 *
 * `planUpdate` reads and decides, `applyUpdate` writes, and `describeUpdate` says what changes.
 */
import { execFileSync } from 'node:child_process';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import type { Level, LogSource } from '@centinela/shared';
import { parse as parseYaml } from 'yaml';
import { isGiven } from '../../parsers/given.js';
import { listRuleFiles } from '../rules/loader.js';
import { ruleHeaderSchema } from '../rules/schema.js';
import { EMERGING_THREATS, upstreamPath, VENDORED_FOLDERS } from './folders.js';
import { writeReadme } from './readme.js';

export interface Checkout {
  dir: string;
  /** The 40 characters of the commit that is checked out. */
  commit: string;
  /** Its day, `YYYY-MM-DD`. */
  date: string;
}

/** What SigmaHQ says of its license today. With another one its rules are not taken. */
const LICENSE = /Detection Rule License \(DRL\) 1\.1/;

/** Reads which version is checked out. Throws when the folder is not SigmaHQ's repository. */
export function readCheckout(dir: string): Checkout {
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', dir, ...args], { encoding: 'utf8' }).trim();
  for (const folder of ['rules', 'rules-emerging-threats', 'regression_data']) {
    if (!existsSync(join(dir, folder))) throw new Error(`not a SigmaHQ checkout: no ${folder}/`);
  }
  if (!LICENSE.test(readFileSync(join(dir, 'LICENSE'), 'utf8'))) {
    throw new Error('its LICENSE no longer names the Detection Rule License (DRL) 1.1: read it');
  }
  return { dir, commit: git('rev-parse', 'HEAD'), date: git('show', '-s', '--format=%cs', 'HEAD') };
}

export interface RuleFacts {
  id: string;
  title: string;
  level: Level;
  /** Below `rules/sigma/`. */
  path: string;
  /** What it looks for and where, as text that is the same when they are. */
  logic: string;
  logsource: LogSource;
}

/** The facts of a rule file; throws with its path when it is not one. */
export function readFacts(path: string, text: string): RuleFacts {
  const header = ruleHeaderSchema.safeParse(parseYaml(text, { uniqueKeys: true }));
  if (!header.success) {
    throw new Error(`${path} is not a rule: ${header.error.issues[0]?.message ?? 'invalid'}`);
  }
  const { id, title, level, detection, correlation, logsource = {} } = header.data;
  const { product, service, category } = logsource;
  return {
    id: id.toLowerCase(),
    title,
    level,
    path,
    logic: JSON.stringify([product, service, category, detection, correlation]),
    logsource: {
      ...(product !== undefined && { product }),
      ...(service !== undefined && { service }),
      ...(category !== undefined && { category }),
    },
  };
}

export interface RuleChange {
  before: RuleFacts | null;
  after: RuleFacts | null;
}

export interface Plan {
  checkout: Checkout;
  /** What `rules/sigma/` has to hold, by path below it, but for its README and its license. */
  files: Map<string, Buffer>;
  rules: RuleFacts[];
  /** The rules that have regression samples, by path. */
  sampled: string[];
  /** The rules that are not as they were, by path. */
  changes: RuleChange[];
}

const compare = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** The files below a folder, in order. Anything that is not a file or a folder is refused. */
function filesBelow(root: string, relDir = ''): string[] {
  return readdirSync(join(root, relDir), { withFileTypes: true })
    .sort((a, b) => compare(a.name, b.name))
    .flatMap((entry) => {
      const path = relDir === '' ? entry.name : `${relDir}/${entry.name}`;
      if (entry.isDirectory()) return filesBelow(root, path);
      if (!entry.isFile()) throw new Error(`${join(root, path)} is neither a file nor a folder`);
      return [path];
    });
}

/**
 * A file or a folder of the checkout, by its path below it, which has to be where its name says.
 * A link there, or in a folder above, leads anywhere on this machine, and what it leads to
 * would be copied among the rules and published with them.
 */
function inCheckout(checkout: Checkout, path: string): string {
  const full = join(checkout.dir, path);
  if (realpathSync(full) !== resolve(realpathSync(checkout.dir), path)) {
    throw new Error(`${full} is a link, or below one`);
  }
  return full;
}

const isRule = (path: string) => path.endsWith('.yml');
/** What a folder of samples has that is of use here: its events as JSON, and what they are. */
const isSample = (path: string) => path.endsWith('.json') || path.endsWith('info.yml');

function currentRules(rulesDir: string): RuleFacts[] {
  return listRuleFiles(rulesDir)
    .filter((path) => path.startsWith('sigma/'))
    .map((path) =>
      readFacts(path.slice('sigma/'.length), readFileSync(join(rulesDir, path), 'utf8')),
    );
}

export function planUpdate(checkout: Checkout, rulesDir: string): Plan {
  const files = new Map<string, Buffer>();
  const rules: RuleFacts[] = [];
  const sampled: string[] = [];

  function take(path: string, only: (rule: RuleFacts) => boolean): void {
    const content = readFileSync(join(checkout.dir, upstreamPath(path)));
    const rule = readFacts(path, content.toString('utf8'));
    if (!only(rule)) return;
    files.set(path, content);
    rules.push(rule);
    const name = path.slice(0, -'.yml'.length);
    const below = join('regression_data', upstreamPath(name));
    if (!existsSync(join(checkout.dir, below))) return;
    const samples = inCheckout(checkout, below);
    for (const file of filesBelow(samples).filter(isSample)) {
      files.set(`regression/${name}/${file}`, readFileSync(join(samples, file)));
    }
    sampled.push(path);
  }

  for (const { path } of VENDORED_FOLDERS) {
    // A folder that moved would take its rules away without a word.
    if (!existsSync(join(checkout.dir, upstreamPath(path)))) {
      throw new Error(`SigmaHQ has no ${upstreamPath(path)}/ any more`);
    }
    const root = inCheckout(checkout, upstreamPath(path));
    for (const file of filesBelow(root).filter(isRule)) take(`${path}/${file}`, () => true);
  }
  const threats = inCheckout(checkout, upstreamPath(`${EMERGING_THREATS}/`));
  for (const file of filesBelow(threats).filter(isRule)) {
    take(`${EMERGING_THREATS}/${file}`, ({ logsource }) => isGiven(logsource));
  }
  const mapping = 'pipelines/process_creation_fieldmapping.yml';
  files.set(
    `regression/${mapping}`,
    readFileSync(inCheckout(checkout, join('regression_data', mapping))),
  );

  const before = new Map(currentRules(rulesDir).map((rule) => [rule.id, rule]));
  const after = new Map<string, RuleFacts>();
  for (const rule of rules) {
    const same = after.get(rule.id);
    if (same) throw new Error(`${rule.path} and ${same.path} have the same id`);
    after.set(rule.id, rule);
  }
  const changes: RuleChange[] = [];
  for (const rule of rules) {
    const old = before.get(rule.id) ?? null;
    const text = files.get(rule.path);
    const same =
      old?.path === rule.path &&
      text?.equals(readFileSync(join(rulesDir, 'sigma', rule.path))) === true;
    if (!same) changes.push({ before: old, after: rule });
  }
  for (const rule of before.values()) {
    if (!after.has(rule.id)) changes.push({ before: rule, after: null });
  }
  const pathOf = ({ before: old, after: now }: RuleChange) => now?.path ?? old?.path ?? '';
  changes.sort((a, b) => compare(pathOf(a), pathOf(b)));
  return { checkout, files, rules, sampled, changes };
}

/** What is in `rules/sigma/` and SigmaHQ does not write. */
const OWN = new Set(['README.md', 'LICENSE.Detection.Rules.md']);

/** Leaves `rules/sigma/` as the plan says: writes what changes and removes what is gone. */
export function applyUpdate(plan: Plan, rulesDir: string): void {
  const root = join(rulesDir, 'sigma');
  for (const path of filesBelow(root)) {
    if (!OWN.has(path) && !plan.files.has(path)) rmSync(join(root, path));
  }
  removeEmptyFolders(root);
  for (const [path, content] of plan.files) {
    const file = join(root, path);
    if (existsSync(file) && lstatSync(file).isFile() && readFileSync(file).equals(content)) {
      continue;
    }
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, content);
  }
  const readme = join(root, 'README.md');
  writeFileSync(readme, writeReadme(readFileSync(readme, 'utf8'), plan));
}

function removeEmptyFolders(dir: string): boolean {
  const left = readdirSync(dir, { withFileTypes: true }).filter(
    (entry) => !entry.isDirectory() || !removeEmptyFolders(join(dir, entry.name)),
  );
  if (left.length > 0) return false;
  rmSync(dir, { recursive: true });
  return true;
}
