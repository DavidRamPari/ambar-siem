/**
 * With which rule each guide was read (S60, docs/decisions/S60.md). A guide explains what its rule
 * looks for, so when that changes it can say something that is no longer so. The date that a rule
 * says it was modified does not tell it: it is a new one for another reference too, and a guide
 * that was read again keeps the date on which it was written.
 *
 * `content/read-with.json` has a mark for each guide, of the rule that was beside it the last time
 * that it was read whole: of what it looks for, in which log and how grave it is, and of nothing
 * else. `npm run content:read` writes them down.
 */
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';
import { readFacts } from '../detection/rules/facts.js';
import { readRuleSources } from '../detection/rules/loader.js';
import { listContentFiles } from './validate.js';

export const READ_WITH_FILE = 'read-with.json';

/** Enough to tell the versions of one rule apart. */
const MARK_LENGTH = 16;

const marksSchema = z.record(z.string(), z.string().regex(/^[0-9a-f]{16}$/));

/** The mark of a rule, from its text: the same while it looks for the same and is as grave. */
export function markOf(text: string): string {
  const { level, logic } = readFacts('the rule of a guide', text);
  return createHash('sha256').update(`${level}\n${logic}`).digest('hex').slice(0, MARK_LENGTH);
}

/** The marks by rule id, in lower case; none when the content has no file of them. */
export function readMarks(contentDir: string): ReadonlyMap<string, string> {
  const path = join(contentDir, READ_WITH_FILE);
  if (!existsSync(path)) return new Map();
  const marks = marksSchema.parse(JSON.parse(readFileSync(path, 'utf8')) as unknown);
  return new Map(Object.entries(marks).map(([id, mark]) => [id.toLowerCase(), mark]));
}

export interface Guide {
  ruleId: string;
  title: string;
  /** Of the rule, below `rules/`. */
  path: string;
  /** The mark of the rule that there is now. */
  now: string;
  /** The one of the rule that the guide was read with; null when nobody wrote it down. */
  read: string | null;
}

/** The folders of `content/` that have guides. */
const GUIDE_FOLDERS = ['sigma', 'centinela'] as const;

/** Every guide whose rule is here, by the path of the rule. */
export function readGuides(contentDir: string, rulesDir: string): Guide[] {
  const ids = new Set(
    GUIDE_FOLDERS.map((folder) => join(contentDir, folder))
      .filter((dir) => existsSync(dir))
      .flatMap(listContentFiles)
      .map((file) => file.replace(/\.json$/, '').toLowerCase()),
  );
  const marks = readMarks(contentDir);
  return readRuleSources(rulesDir).flatMap(({ relPath, text }) => {
    const { id, title } = readFacts(relPath, text);
    if (!ids.has(id)) return [];
    return [{ ruleId: id, title, path: relPath, now: markOf(text), read: marks.get(id) ?? null }];
  });
}

/** The ones that nobody has read since their rule looks for something else. */
export const behind = (guides: readonly Guide[]): Guide[] =>
  guides.filter(({ now, read }) => now !== read);
