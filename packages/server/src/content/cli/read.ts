/**
 * `npm run content:read`: which guides nobody has read since their rule changed, and, for the ones
 * that somebody has read again, to write it down (S60). Exit codes: 0 success, 1 runtime error,
 * 2 bad arguments.
 */
import { join } from 'node:path';
import { writeJsonAtomic } from '../prune.js';
import { behind, READ_WITH_FILE, readGuides } from '../read-with.js';
import { parseReadArgs, READ_USAGE, type ReadArgs } from './args.js';

function read({ contentDir, rulesDir, all, ids }: ReadArgs): string {
  let guides = readGuides(contentDir, rulesDir);
  const known = new Set(guides.map(({ ruleId }) => ruleId));
  const unknown = ids.filter((id) => !known.has(id));
  if (unknown.length > 0) throw new Error(`no guide of a rule that is here: ${unknown.join(', ')}`);
  const lines: string[] = [];
  if (all || ids.length > 0) {
    const asked = new Set(all ? known : ids);
    guides = guides.map((guide) =>
      asked.has(guide.ruleId) ? { ...guide, read: guide.now } : guide,
    );
    const marks = guides
      .flatMap(({ ruleId, read: mark }) => (mark === null ? [] : [[ruleId, mark] as const]))
      .sort(([a], [b]) => (a < b ? -1 : 1));
    writeJsonAtomic(join(contentDir, READ_WITH_FILE), Object.fromEntries(marks));
    lines.push(`Written down as read: ${asked.size}`);
  }
  const left = behind(guides);
  lines.push(`Guides: ${guides.length}, to read again: ${left.length}`);
  lines.push(...left.map(({ ruleId, path, title }) => `  ${ruleId}  ${path} (${title})`));
  return `${lines.join('\n')}\n`;
}

function main(argv: string[]): number {
  let args: ReadArgs | 'help';
  try {
    args = parseReadArgs(argv);
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n\n${READ_USAGE}`);
    return 2;
  }
  if (args === 'help') {
    process.stdout.write(READ_USAGE);
    return 0;
  }
  try {
    process.stdout.write(read(args));
    return 0;
  } catch (err) {
    process.stderr.write(`content:read failed: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

process.exitCode = main(process.argv.slice(2));
