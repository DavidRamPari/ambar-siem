/** Command-line options of `npm run content:validate` and `npm run content:read`. */
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { z } from 'zod';
import { repoRoot } from '../../paths.js';
import { isRulesRoot, sigmaFolderOf } from '../rules.js';

export const VALIDATE_USAGE = `Usage: npm run content:validate -- [options]

Compiles every rule with Centinela's engine and evaluates every fixture of the content
pack against its rule's detection: positive fixtures must match, negative fixtures must
not. Writes the report and the failures file (used by tools/content-pack repair and by
the regression suite in npm test).

Options:
  --content <dir>   content folder (default: <repo>/content/sigma)
  --rules <dir>     rules folder: a folder of Sigma rules such as the rules/ folder of a
                    SigmaHQ checkout, or a Centinela rules root (with centinela/ and
                    correlation/) for Centinela's own content (default: <repo>/rules/sigma
                    for <repo>/content/sigma, <repo>/rules for any other content folder)
  --out <file>      failures file (default: <content>-failures.json next to the content folder)
  --report <file>   Markdown report (default: <repo>/docs/content-pack-report.md for
                    <repo>/content/sigma, <content>-report.md for any other content folder)

  With a SigmaHQ folder other than rules/ (rules-emerging-threats, rules-threat-hunting,
  rules-compliance), only content files recording that folder are validated, and the
  default failures file and report are <content>-<folder>-failures.json and
  <content>-<folder>-report.md, so several folders can share one content folder.
  --rejected <dir>  where --prune moves failing fixtures (default: <content>-rejected)
  --prune           move failing fixtures out of the content files, with their reason
  -h, --help        show this help
`;

const DEFAULT_CONTENT = join(repoRoot, 'content', 'sigma');

export interface ValidateArgs {
  contentDir: string;
  rulesDir: string;
  out: string;
  report: string;
  rejectedDir: string;
  prune: boolean;
}

/** Relative paths are relative to where `npm run` was started (`npm run -w` changes cwd). */
function fromInvocationDir(path: string): string {
  return resolve(process.env['INIT_CWD'] ?? process.cwd(), path);
}

/** `~/x` is expanded by the shell, but not when quoted or passed through npm scripts. */
function expandHome(path: string): string {
  return path === '~' || path.startsWith('~/') ? join(homedir(), path.slice(1)) : path;
}

/** A sibling of `dir` named `<dir name><suffix>` (`content/sigma` → `content/sigma-rejected`). */
export function siblingOf(dir: string, suffix: string): string {
  return join(dirname(dir), `${basename(dir)}${suffix}`);
}

/** Paths as written into the report and the failures file: repository-relative when possible. */
export function displayPath(path: string): string {
  const rel = relative(repoRoot, path);
  if (rel === '') return '.';
  if (!rel.startsWith('..') && !isAbsolute(rel)) return rel.split('\\').join('/');
  const home = homedir();
  const fromHome = relative(home, path);
  if (!fromHome.startsWith('..') && !isAbsolute(fromHome)) return `~/${fromHome.split('\\').join('/')}`;
  return path;
}

export function parseValidateArgs(argv: string[]): ValidateArgs | 'help' {
  const { values } = parseArgs({
    args: argv,
    options: {
      content: { type: 'string' },
      rules: { type: 'string' },
      out: { type: 'string' },
      report: { type: 'string' },
      rejected: { type: 'string' },
      prune: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
    allowPositionals: false,
  });
  if (values.help) return 'help';
  const path = z.string().trim().min(1);
  const schema = z.object({
    content: path,
    rules: path.optional(),
    out: path.optional(),
    report: path.optional(),
    rejected: path.optional(),
  });
  const result = schema.safeParse({
    content: values.content ?? DEFAULT_CONTENT,
    rules: values.rules,
    out: values.out,
    report: values.report,
    rejected: values.rejected,
  });
  if (!result.success) {
    throw new Error(result.error.issues.map((i) => `--${i.path.join('.')}: ${i.message}`).join('\n'));
  }
  const at = (p: string) => fromInvocationDir(expandHome(p));
  const contentDir = at(result.data.content);
  // The vendored SigmaHQ content keeps its historical defaults; other folders (Centinela's
  // own content, or another pack) default to the full rules root and a report beside them.
  const vendored = contentDir === DEFAULT_CONTENT;
  const rulesDir =
    result.data.rules === undefined
      ? join(repoRoot, 'rules', ...(vendored ? ['sigma'] : []))
      : at(result.data.rules);
  // Each SigmaHQ folder other than rules/ gets its own failures file and report.
  const folder = isRulesRoot(rulesDir) ? null : sigmaFolderOf(rulesDir);
  const suffix = folder !== null && folder !== 'rules' ? `-${folder}` : '';
  return {
    contentDir,
    rulesDir,
    out:
      result.data.out === undefined
        ? siblingOf(contentDir, `${suffix}-failures.json`)
        : at(result.data.out),
    report:
      result.data.report === undefined
        ? vendored
          ? join(repoRoot, 'docs', 'content-pack-report.md')
          : siblingOf(contentDir, `${suffix}-report.md`)
        : at(result.data.report),
    rejectedDir:
      result.data.rejected === undefined ? siblingOf(contentDir, '-rejected') : at(result.data.rejected),
    prune: values.prune,
  };
}

export const READ_USAGE = `Usage: npm run content:read -- [options] [rule id ...]

Says which guides nobody has read since their rule looks for something else, or is of
another level. With the ids of some rules, writes down that their guides have been read
with the rules that there are now, and so the dashboard stops saying that they changed.

Options:
  --all             the guides of all the rules
  --content <dir>   content root (default: <repo>/content)
  --rules <dir>     rules root (default: <repo>/rules)
  -h, --help        show this help
`;

export interface ReadArgs {
  contentDir: string;
  rulesDir: string;
  all: boolean;
  /** In lower case. */
  ids: string[];
}

export function parseReadArgs(argv: string[]): ReadArgs | 'help' {
  const { values, positionals } = parseArgs({
    args: argv,
    options: {
      all: { type: 'boolean', default: false },
      content: { type: 'string' },
      rules: { type: 'string' },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
    allowPositionals: true,
  });
  if (values.help) return 'help';
  const wrong = positionals.filter((id) => !z.guid().safeParse(id).success);
  if (wrong.length > 0) throw new Error(`not the id of a rule: ${wrong.join(', ')}`);
  if (values.all && positionals.length > 0) throw new Error('--all or some ids, not both');
  const at = (path: string | undefined, folder: string) =>
    path === undefined ? join(repoRoot, folder) : fromInvocationDir(expandHome(path));
  return {
    contentDir: at(values.content, 'content'),
    rulesDir: at(values.rules, 'rules'),
    all: values.all,
    ids: positionals.map((id) => id.toLowerCase()),
  };
}
