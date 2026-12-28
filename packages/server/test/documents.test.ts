/**
 * Every link of the documents to another part of the repository goes somewhere (S67): the file is
 * there, and so is the heading. Whoever installs Ámbar follows them in the order of the guide,
 * and a heading changes its name far from the documents that name it.
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { expect, it } from 'vitest';
import { repoRoot } from '../src/paths.js';

const NOT_OURS = new Set(['node_modules', 'dist', '.git']);
const documentsIn = (folder: string): string[] =>
  readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const path = join(folder, entry.name);
    if (entry.isDirectory()) return NOT_OURS.has(entry.name) ? [] : documentsIn(path);
    return entry.name.endsWith('.md') ? [path] : [];
  });

const CODE = /^```.*?^```/gms;
const proseOf = (path: string) => readFileSync(path, 'utf8').replace(CODE, '');

/** The name that GitHub gives to a heading: letters and digits of any language, and hyphens. */
const nameOf = (heading: string) =>
  heading
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\p{M} _-]/gu, '')
    .trim()
    .replaceAll(' ', '-');

function headingsOf(path: string): Set<string> {
  const times = new Map<string, number>();
  const names = [...proseOf(path).matchAll(/^#{1,6} (.+)$/gm)].map(([, text = '']) => {
    const name = nameOf(text);
    const before = times.get(name) ?? 0;
    times.set(name, before + 1);
    return before === 0 ? name : `${name}-${before}`;
  });
  return new Set(names);
}

it('every link of the documents to a file or to a heading of the repository is there', () => {
  const documents = documentsIn(repoRoot);
  const headings = new Map(documents.map((path) => [path, headingsOf(path)]));
  const broken: string[] = [];
  let links = 0;
  for (const document of documents) {
    for (const [, target = ''] of proseOf(document).matchAll(/\]\(([^)\s]+)\)/g)) {
      // What has a scheme is of another site.
      if (/^[a-z]+:/.test(target)) continue;
      links += 1;
      const [file = '', heading] = target.split('#');
      const path = file === '' ? document : join(dirname(document), decodeURI(file));
      const there =
        existsSync(path) &&
        (heading === undefined || statSync(path).isDirectory() || !path.endsWith('.md')
          ? true
          : headings.get(path)?.has(decodeURI(heading)));
      if (!there) broken.push(`${relative(repoRoot, document)} → ${target}`);
    }
  }
  expect(broken).toEqual([]);
  expect(links).toBeGreaterThan(1000);
});

it('says where the copies and the archive are before it deletes the file that says so (review)', () => {
  // "Removing it" deleted /opt/ambar, with deploy/.env in it, and two paragraphs later sent
  // whoever followed it to that file for BACKUP_DIR and EVENT_ARCHIVE_DIR.
  for (const guide of ['INSTALL.md', 'INSTALL.es.md']) {
    const text = readFileSync(join(repoRoot, 'docs', guide), 'utf8');
    const removing = text.slice(text.lastIndexOf('\n## '));
    const deleted = removing.indexOf('rm -r /opt/ambar');
    expect(deleted).toBeGreaterThan(0);
    for (const named of ['deploy/.env', 'BACKUP_DIR', 'EVENT_ARCHIVE_DIR']) {
      expect(removing.indexOf(named)).toBeGreaterThan(0);
      expect(removing.lastIndexOf(named)).toBeLessThan(deleted);
    }
  }
});
