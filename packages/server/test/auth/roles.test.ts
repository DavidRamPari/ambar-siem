/**
 * Who may do what (S32). The table of ARCHITECTURE §9 says the least role of each endpoint;
 * here it is compared with what each route says, and each endpoint is asked for as each role.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROLES, hasRole, problemSchema, type Role } from '@centinela/shared';
import { Router } from 'express';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { allow, assertRoles, routesOf, type RouteRole } from '../../src/auth/roles.js';
import { repoRoot } from '../../src/paths.js';
import { createTestApp } from '../helpers/app.js';
import { createSignedInSession, createTestAccount, type SignedIn } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const doc = readFileSync(join(repoRoot, 'docs/ARCHITECTURE.md'), 'utf8');
const section = doc.slice(doc.indexOf('## 9. HTTP API'), doc.indexOf('## 10.'));
const table = section.slice(section.indexOf('| Role | What it adds | Endpoints |'));

/** The endpoints that a text names, as `GET /api/...`. */
function endpointsIn(text: string): string[] {
  const found = text.matchAll(/`((?:GET|POST|PATCH|PUT|DELETE) \/api\/[^`\s]+)`/g);
  return [...new Set([...found].map((match) => match[1] ?? ''))];
}

const rowOf = (role: Role) =>
  table.split('\n').find((row) => row.startsWith(`| \`${role}\` |`)) ?? '';
const analyst = endpointsIn(rowOf('analyst'));
const admin = endpointsIn(rowOf('admin'));
/** For no role in particular: they need no session, or are for one's own account. */
const isOpen = (endpoint: string) =>
  [
    'GET /api/health',
    'GET /api/metrics',
    'POST /api/ingest',
    'POST /api/collector/devices',
  ].includes(endpoint) || endpoint.includes(' /api/auth/');

function roleOf(endpoint: string): Role | undefined {
  if (isOpen(endpoint)) return undefined;
  if (admin.includes(endpoint)) return 'admin';
  if (analyst.includes(endpoint)) return 'analyst';
  // Nothing that changes something is left to the rule for those that are not named.
  expect(endpoint).toMatch(/^GET /);
  return 'viewer';
}

const endpoints = endpointsIn(section.slice(0, section.indexOf(table)));
const SAMPLE_ID = '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f';
const cases = endpoints
  .filter((endpoint) => !isOpen(endpoint))
  .flatMap((endpoint) => ROLES.map((role) => ({ endpoint, role, least: roleOf(endpoint) })));

describe('roles', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  let all: RouteRole[];
  const sessions = new Map<Role, SignedIn>();

  beforeAll(async () => {
    db = await createTestDatabase();
    const testApp = createTestApp({ pool: db.pool, signedIn: false });
    app = testApp.app;
    all = testApp.routes();
    for (const role of ROLES) {
      await createTestAccount(db.pool, { username: `the-${role}`, role });
      sessions.set(role, await createSignedInSession(testApp.deps.config, db.pool, `the-${role}`));
    }
  });
  afterAll(() => db.cleanup());

  it('are in the contract as they are in the routes', () => {
    const routes = Object.fromEntries(
      all.map(({ method, path, role }) => [`${method} /api${path}`, role]),
    );
    expect(Object.keys(routes).length).toBeGreaterThan(70);
    expect(routes).toEqual(Object.fromEntries(endpoints.map((e) => [e, roleOf(e)])));
  });

  /** Asks for `endpoint` with nothing in the body; whether it was the role that refused it. */
  async function refusedByRole(endpoint: string, role: Role): Promise<boolean> {
    const [method = '', path = ''] = endpoint.split(' ');
    const url = path.replace(/:(id|name)/g, SAMPLE_ID).replace(':kind', 'host');
    const agent = request(app);
    const send = agent[method.toLowerCase() as 'get'].bind(agent);
    const res = await send(url)
      .set(sessions.get(role)?.headers ?? {})
      .set('Content-Type', url.endsWith('upload') ? 'text/plain' : 'application/json')
      .send(method === 'GET' ? undefined : '{}');
    expect(res.status, `${endpoint} as ${role}`).not.toBe(401);
    if (res.status !== 403) return false;
    return problemSchema.parse(res.body).errors?.[0]?.path === 'role';
  }

  // The stream goes on until the client leaves: `realtime/` tests it.
  it.each(cases.filter(({ endpoint }) => endpoint !== 'GET /api/stream'))(
    '$endpoint as $role, when it needs $least',
    async ({ endpoint, role, least }) => {
      expect(await refusedByRole(endpoint, role)).toBe(!hasRole(role, least ?? 'viewer'));
    },
  );

  it('refuse a route that does not say which one it needs', () => {
    const router = Router();
    const inside = Router();
    inside.get('/said', allow('viewer'), (_req, res) => void res.end());
    inside.post('/forgotten', (_req, res) => void res.end());
    router.use(inside);
    expect(() => assertRoles(router, new Set())).toThrow('POST /forgotten');
    expect(() => assertRoles(router, new Set(['POST /forgotten']))).not.toThrow();
  });

  it('refuse it too when another method of its path says one', () => {
    // `router.route()` has one path for several methods: the role of the first was taken for all.
    const router = Router();
    router
      .route('/thing')
      .get(allow('viewer'), (_req, res) => void res.end())
      .post((_req, res) => void res.end())
      .delete(allow('admin'), (_req, res) => void res.end());
    expect(routesOf(router)).toEqual([
      { method: 'GET', path: '/thing', role: 'viewer' },
      { method: 'POST', path: '/thing', role: undefined },
      { method: 'DELETE', path: '/thing', role: 'admin' },
    ]);
    expect(() => assertRoles(router, new Set())).toThrow('POST /thing');

    // What is for every method is of each of them.
    const every = Router();
    every
      .route('/other')
      .all(allow('analyst'))
      .put((_req, res) => void res.end());
    every.all('/open', (_req, res) => void res.end());
    expect(routesOf(every)).toEqual([
      { method: 'PUT', path: '/other', role: 'analyst' },
      { method: 'ALL', path: '/open', role: undefined },
    ]);
    expect(() => assertRoles(every, new Set())).toThrow('ALL /open');
  });
});
