/**
 * The reference of the API has every route, and is the one of this version. That what it says of
 * each answer is so is held in every other test (`helpers/reference.ts`).
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { ROLES } from '@centinela/shared';
import { AREAS } from '@centinela/shared/endpoints';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { makeReference } from '../../../scripts/api-reference/index.js';
import type { OpenApi } from '../../../scripts/api-reference/openapi.js';
import { repoRoot } from '../src/paths.js';
import { createTestDatabase } from './helpers/db.js';
import { createTestApp } from './helpers/app.js';

const read = (path: string) => readFileSync(join(repoRoot, path), 'utf8');

describe('the reference of the API', () => {
  it('has every route, and who can use it', async () => {
    const db = await createTestDatabase();
    const routes = createTestApp({ pool: db.pool }).routes();
    await db.cleanup();
    const said = AREAS.flatMap(({ endpoints }) =>
      Object.entries(endpoints).map(([route, { who }]) => [
        route,
        ROLES.find((role) => role === who),
      ]),
    );
    expect(Object.fromEntries(said)).toEqual(
      Object.fromEntries(routes.map(({ method, path, role }) => [`${method} ${path}`, role])),
    );
  });

  it('is what `npm run api:reference` writes', () => {
    const files = makeReference();
    for (const [path, text] of files) expect(read(path) === text, path).toBe(true);
    expect(
      readdirSync(join(repoRoot, 'docs/api'))
        .map((name) => `docs/api/${name}`)
        .sort(),
    ).toEqual([...files.keys()].filter((path) => path.startsWith('docs/api/')).sort());
  });

  it('says all that a path and a query can have', () => {
    const { paths } = JSON.parse(read('docs/openapi.json')) as OpenApi;
    for (const [route, { path: ids, query }] of AREAS.flatMap(({ endpoints }) =>
      Object.entries(endpoints),
    )) {
      const [method = '', path = ''] = route.split(' ');
      const said = paths[path.replaceAll(/:(\w+)/g, '{$1}')]?.[method.toLowerCase()]?.parameters;
      const names = [ids, query].flatMap((schema) =>
        schema instanceof z.ZodObject ? Object.keys(schema.shape) : [],
      );
      expect(said?.map(({ name }) => name) ?? [], route).toEqual(names);
    }
  });

  it('has no link that leads nowhere', () => {
    const files = makeReference();
    const anchors = (page: string) =>
      new Set(
        [...page.matchAll(/^#+ (.*)$/gm)].map(([, title = '']) =>
          title
            .toLowerCase()
            .replace(/[^\w -]/g, '')
            .replaceAll(' ', '-'),
        ),
      );
    const broken: string[] = [];
    for (const [path, page] of files) {
      if (!path.endsWith('.md')) continue;
      for (const [link, to = '', anchor] of page.matchAll(
        /\]\((?!https?:)([^)#]*)(?:#([^)]*))?\)/g,
      )) {
        const target = to === '' ? page : files.get(`docs/api/${to}`);
        if (to.startsWith('../')) continue;
        if (target === undefined || (anchor !== undefined && !anchors(target).has(anchor))) {
          broken.push(`${path}: ${link}`);
        }
      }
    }
    expect(broken).toEqual([]);
  });

  it('is an OpenAPI document in which every name is there', () => {
    const text = read('docs/openapi.json');
    const api = JSON.parse(text) as OpenApi;
    const said = [...text.matchAll(/"#\/components\/schemas\/(\w+)"/g)].map(([, name]) => name);
    expect(Object.keys(api.components.schemas)).toEqual([...new Set(said)].sort());
    const operations = Object.values(api.paths).flatMap((methods) => Object.values(methods));
    const ids = operations.map(({ operationId }) => operationId);
    expect(new Set(ids).size).toBe(ids.length);
    for (const [path, methods] of Object.entries(api.paths)) {
      for (const { operationId, parameters = [] } of Object.values(methods)) {
        const inPath = parameters.filter((one) => one.in === 'path').map((one) => one.name);
        expect(inPath, operationId).toEqual([...path.matchAll(/\{(\w+)\}/g)].map(([, one]) => one));
      }
    }
  });
});
