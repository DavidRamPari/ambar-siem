/**
 * docs/PROOF.md puts each thing that Ámbar says of itself next to what would notice if it
 * stopped being true (promises review). A list like that parts from the code as any document
 * does, so this test holds it:
 *
 *  - a sentence that it quotes is still in the document that it names;
 *  - a test that it names is in that file, with that title;
 *  - what was measured or tried has its day;
 *  - every rule of Ámbar is in its table, with its level, and the ones that it says a real
 *    program has made fire are the ones that `real-programs.test.ts` raises with those lines;
 *  - a test that any document names is there;
 *  - the numbers that the documents repeat from each other are the same.
 */
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { basename, join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadRuleSet } from '../src/detection/index.js';
import { repoRoot } from '../src/paths.js';
import { SEEN } from './samples/seen-rules.js';

const read = (path: string) => readFileSync(join(repoRoot, path), 'utf8');
const PROOF = read('docs/PROOF.md');

/** A sentence without what Markdown adds to it: emphasis, code marks, and the address of a link. */
const plain = (text: string) =>
  text
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/[*`]/g, '')
    .replace(/\s+/g, ' ');

interface Promise_ {
  says: string;
  /** From the root of the repository. */
  document: string;
  proofs: string[];
}

const ROW = /^\| “(.+)” \| \[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\) \| (.+) \|$/;

const promises: Promise_[] = PROOF.split('\n').flatMap((line) => {
  const [, says, target, proofs] = ROW.exec(line) ?? [];
  if (says === undefined || target === undefined || proofs === undefined) return [];
  return [{ says, document: join('docs', target), proofs: proofs.split('<br>') }];
});

const TEST = /^test: `([^`]+)`, “(.+)”$/;
const DATED = /^(?:measured|tried) (\d{4}-\d{2}-\d{2}): \S.*$/;

const escaped = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Whether a file has a test with this title: the text between the quotes of an `it(`. */
function hasTitle(path: string, title: string): boolean {
  const source = read(path).replace(/\\(['"`])/g, '$1');
  return new RegExp(`(['"\`])${escaped(title)}\\1`).test(source);
}

const testFilesIn = (folder: string): string[] =>
  readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const path = join(folder, entry.name);
    if (entry.isDirectory()) return entry.name === 'node_modules' ? [] : testFilesIn(path);
    return /\.test\.tsx?$/.test(entry.name) ? [relative(repoRoot, path).replaceAll('\\', '/')] : [];
  });

const TEST_FILES = testFilesIn(join(repoRoot, 'packages'));

describe('what docs/PROOF.md says', () => {
  it('is read: its tables have promises, and each one has a proof', () => {
    expect(promises.length).toBeGreaterThan(60);
    // A row of a table of promises that this test could not read would be held by nothing.
    const rows = PROOF.split('\n').filter((line) => line.startsWith('| “'));
    expect(rows).toHaveLength(promises.length);
    for (const { says, proofs } of promises) {
      expect(proofs.length, says).toBeGreaterThan(0);
      for (const proof of proofs) expect(TEST.test(proof) || DATED.test(proof), proof).toBe(true);
    }
  });

  it('quotes each sentence as its document has it', () => {
    const gone = promises
      .filter(({ document }) => existsSync(join(repoRoot, document)))
      .filter(({ says, document }) => !plain(read(document)).includes(plain(says)))
      .map(({ says, document }) => `${document}: ${says}`);
    expect(gone).toEqual([]);
    expect(promises.filter(({ document }) => !existsSync(join(repoRoot, document)))).toEqual([]);
  });

  it('names tests that are there, each in its file and with its title', () => {
    const named = promises.flatMap(({ proofs }) =>
      proofs.flatMap((proof) => {
        const [, file, title] = TEST.exec(proof) ?? [];
        return file === undefined || title === undefined ? [] : [{ file, title }];
      }),
    );
    expect(named.length).toBeGreaterThan(60);
    const missing = named
      .filter(({ file, title }) => {
        const path = join('packages', file);
        return !existsSync(join(repoRoot, path)) || !hasTitle(path, title);
      })
      .map(({ file, title }) => `${file}: ${title}`);
    expect(missing).toEqual([]);
  });

  it('gives a real day to what was measured or tried', () => {
    const days = promises.flatMap(({ proofs }) =>
      proofs.flatMap((proof) => {
        const [, day] = DATED.exec(proof) ?? [];
        return day === undefined ? [] : [day];
      }),
    );
    expect(days.length).toBeGreaterThan(10);
    for (const day of days) {
      expect(new Date(`${day}T00:00:00Z`).toISOString().slice(0, 10), day).toBe(day);
      expect(day >= '2026-12-01', day).toBe(true);
    }
  });
});

/** The rules of Ámbar as their files have them: `name` and `level`. */
function rulesOfAmbar(): Map<string, string> {
  const filesIn = (folder: string): string[] =>
    readdirSync(join(repoRoot, folder), { withFileTypes: true }).flatMap((entry) => {
      const path = join(folder, entry.name);
      if (entry.isDirectory()) return filesIn(path);
      return entry.name.endsWith('.yml') ? [path] : [];
    });
  const rules = new Map<string, string>();
  for (const file of [...filesIn('rules/centinela'), ...filesIn('rules/correlation')]) {
    const text = read(file);
    const [, name] = /^name: (\S+)$/m.exec(text) ?? [];
    const [, level] = /^level: (\S+)$/m.exec(text) ?? [];
    if (name === undefined || level === undefined) throw new Error(`${file} has no name or level`);
    rules.set(name, level);
  }
  return rules;
}

describe('the table of the rules of Ámbar in docs/PROOF.md', () => {
  const RULE = /^\| `(centinela-[a-z0-9-]+)` \| (\w+) \| (yes|no) \| (.*)\|$/;
  const rows = PROOF.split('\n').flatMap((line) => {
    const [, name, level, seen] = RULE.exec(line) ?? [];
    return name === undefined || level === undefined || seen === undefined
      ? []
      : [{ name, level, seen: seen === 'yes' }];
  });
  const rules = rulesOfAmbar();

  it('has every rule once, with its level', () => {
    expect(rows.map(({ name }) => name).sort()).toEqual([...rules.keys()].sort());
    expect(rows.filter(({ name, level }) => rules.get(name) !== level)).toEqual([]);
  });

  it('says that a real program has made a rule fire when a test does it, and only then', () => {
    const seen = [...new Set(SEEN.map(([rule]) => rule as string))].sort();
    expect(
      rows
        .filter((row) => row.seen)
        .map(({ name }) => name)
        .sort(),
    ).toEqual(seen);
    const unseen = rows.filter((row) => !row.seen).length;
    expect(PROOF).toContain(`${unseen} of the ${rules.size} rules of Ámbar`);
    expect(PROOF).toContain(`for each of the ${rules.size}`);
  });
});

describe('what the other documents say that a test can hold', () => {
  /** The documents that say how Ámbar is today. Decisions and the plan say how it was. */
  const DOCUMENTS = [
    'README.md',
    'README.es.md',
    'CONTRIBUTING.md',
    'content/README.md',
    'scripts/captures/README.md',
    ...readdirSync(join(repoRoot, 'docs'))
      .filter((name) => name.endsWith('.md') && name !== 'PLAN.md' && name !== 'DECISIONS.md')
      .map((name) => join('docs', name)),
  ];

  it('names no test that is not there', () => {
    const names = new Set(TEST_FILES.map((path) => basename(path)));
    const missing: string[] = [];
    let named = 0;
    for (const document of DOCUMENTS) {
      for (const [name] of read(document).matchAll(/[\w./-]+\.test\.tsx?/g)) {
        named += 1;
        const there = name.includes('/')
          ? TEST_FILES.some((path) => path.endsWith(name.replace(/^(?:\.\.\/)+/, '')))
          : names.has(name);
        if (!there) missing.push(`${document}: ${name}`);
      }
    }
    expect(missing).toEqual([]);
    expect(named).toBeGreaterThan(300);
  });

  it('has every correlation of Ámbar in the table of docs/DETECTION.md, with its type and level', () => {
    const { correlations } = loadRuleSet(join(repoRoot, 'rules'));
    const own = correlations
      .map(({ meta, type }) => `${meta.name ?? ''} ${type} ${meta.level}`)
      .sort();
    const detection = read('docs/DETECTION.md');
    const from = detection.indexOf("Centinela's correlation rules:");
    const table = detection.slice(from, detection.indexOf('\n## ', from));
    const said = [...table.matchAll(/^\| `(centinela-[a-z0-9-]+)` \| `(\w+)` \| .* \| (\w+) \|$/gm)]
      .map(([, name, type, level]) => `${name} ${type} ${level}`)
      .sort();
    expect(said).toEqual(own);
  });

  it('the speed of the README is the one that docs/DETECTION.md measured, with the rules of today', () => {
    const detection = read('docs/DETECTION.md');
    const from = detection.indexOf('### Benchmark');
    const [, block = ''] = /```text\n(.*?)```/s.exec(detection.slice(from)) ?? [];
    const [, sigma, counting] =
      /^npm run bench: (\d+) Sigma rules and (\d+) correlation rules compiled/m.exec(block) ?? [];
    const [, linux] = /^linux\/web mix .* = ([\d,]+) events\/s/m.exec(block) ?? [];
    const [, windows] = /^windows process_creation mix .* = ([\d,]+) events\/s/m.exec(block) ?? [];
    expect([sigma, counting, linux, windows].every((found) => found !== undefined)).toBe(true);

    // Measured with other rules, the numbers are of another engine: run `npm run bench` again,
    // and write its day in docs/DETECTION.md, in the README and in docs/PROOF.md.
    const ruleSet = loadRuleSet(join(repoRoot, 'rules'));
    expect([Number(sigma), Number(counting)]).toEqual([
      ruleSet.sigma.length,
      ruleSet.correlations.length,
    ]);

    const english = read('README.md');
    expect(english).toContain(
      `it evaluates **${linux} events/s** on a Linux/web mix and **${windows} events/s** on Windows process creation`,
    );
    expect(english).toContain(`against ${linux} events/s in the engine alone`);
    const spanish = read('README.es.md');
    expect(spanish).toContain(
      `evalúa **${linux} eventos/s** en una mezcla de Linux y web y **${windows} eventos/s** en creación de procesos de Windows`,
    );
    expect(spanish).toContain(`frente a ${linux} eventos/s del motor solo`);
    expect(PROOF).toContain(`“it evaluates **${linux} events/s** on a Linux/web mix`);
  });

  it('a process that starts meets as many rules as the documents say', () => {
    const { sigma } = loadRuleSet(join(repoRoot, 'rules'));
    const about = (product: string) =>
      sigma.filter(
        ({ meta, logsource }) =>
          meta.path.startsWith('rules/sigma/') &&
          logsource.category === 'process_creation' &&
          logsource.product === product &&
          logsource.service === undefined,
      ).length;
    const thousands = (n: number) => n.toLocaleString('en-US');
    expect(read('README.md')).toContain(
      `where each event meets ${thousands(about('windows'))} rules`,
    );
    const detection = read('docs/DETECTION.md');
    expect(detection).toContain(
      `is routed to the ${thousands(about('windows'))} vendored process-creation rules`,
    );
    expect(detection).toContain(`meets the ${about('linux')} Linux ones`);
  });
});
