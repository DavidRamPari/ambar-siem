/**
 * `npm run api:reference`: writes the reference of the API, `docs/openapi.json` and `docs/api/`,
 * from the endpoints and the schemas of `packages/shared`. A test fails while they are not the
 * same, so it is run after a change in any of them.
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { repoRoot } from '../packages/server/src/paths.js';
import { makeReference } from './api-reference/index.js';

for (const [path, text] of makeReference()) {
  mkdirSync(dirname(join(repoRoot, path)), { recursive: true });
  writeFileSync(join(repoRoot, path), text);
  console.log(path);
}
