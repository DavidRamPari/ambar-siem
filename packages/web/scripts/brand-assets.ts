/**
 * Writes the brand files from the same geometry the components draw (`src/components/brand/`),
 * so the files and the app can never drift apart: `favicon.svg` in `public/`, the rest in
 * `public/brand/`. Run `npx tsx packages/web/scripts/brand-assets.ts`; test/brand.test.ts
 * checks the output. The PNG and ICO icons are made from these files (docs/decisions/S49.md).
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { brandFiles } from '../src/components/brand/svg';

const publicDir = fileURLToPath(new URL('../public/', import.meta.url));
mkdirSync(`${publicDir}brand`, { recursive: true });
for (const [name, svg] of Object.entries(brandFiles())) {
  writeFileSync(`${publicDir}${name === 'favicon.svg' ? '' : 'brand/'}${name}`, svg);
}
