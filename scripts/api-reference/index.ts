/** The reference of the API: its files, by their path in the repository, and what they have. */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { repoRoot } from '../../packages/server/src/paths.js';
import { readComments } from './comments.js';
import { makeOpenApi } from './openapi.js';
import { makePages } from './pages.js';

export function makeReference(): Map<string, string> {
  const { version } = JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8')) as {
    version: string;
  };
  const api = makeOpenApi(readComments(join(repoRoot, 'packages/shared/src')), version);
  const files = new Map([['docs/openapi.json', `${JSON.stringify(api, null, 1)}\n`]]);
  for (const [name, page] of makePages(api)) files.set(`docs/api/${name}`, page);
  return files;
}
