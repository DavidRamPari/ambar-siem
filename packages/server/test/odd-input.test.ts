/**
 * Whatever somebody sends, the answer says what is wrong with it: no request of the reference ends
 * in an error of the server. Each one is sent as it should be, and then with one odd thing at a
 * time in every place of its path, its query and its body.
 *
 * It is how the texts that PostgreSQL cannot keep were found: a null character in the user name of
 * a sign-in was a 500 (http/validate.ts).
 */
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { isStorable } from '@centinela/shared';
import { AREAS, type Endpoint } from '@centinela/shared/endpoints';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import { DEV_INGEST_TOKEN } from '../src/config.js';
import { createTestApp } from './helpers/app.js';
import { TEST_PASSWORD } from './helpers/auth.js';
import { createTestDatabase, type TestDatabase } from './helpers/db.js';
import { RULES } from './helpers/seed.js';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type Place = readonly (string | number)[];
interface Sent {
  path: Record<string, string>;
  query: string;
  body?: string | undefined;
  type: 'text/plain' | 'application/json';
}

const LONG = 'x'.repeat(5_000);
const TEXTS = [
  '',
  '\u0000',
  'a\u0000b',
  'a\ud800',
  "'",
  '%',
  '\\',
  '*',
  '\u202e😀',
  '9'.repeat(400),
  LONG,
  '9999-12-31T23:59:59.999Z',
  '-000001-01-01T00:00:00.000Z',
  '+275760-09-13T00:00:00.000Z',
  '__proto__',
];
const OTHERS: Json[] = [null, true, -1, 0.5, 1e308, 2 ** 53, [], {}, [null], { a: [{}] }];
/** As they go in an address. The last three are not characters. */
const IN_ADDRESS = [
  ...TEXTS.filter((text) => text !== '' && isStorable(text.replace('\u0000', ''))).map(
    encodeURIComponent,
  ),
  '%2e%2e%2f',
  '%',
  '%ff',
  '%ED%A0%80',
];

/** What a request takes when it is right. */
interface Right {
  path?: Record<string, string>;
  query?: Record<string, string>;
  body?: Json;
  /** Its answer when it is right, when that is an error: there is nothing for it to do here. */
  status?: number;
  /** What has to be another each time. */
  unique?: string;
}

const RULE = '0f1e2d3c-4b5a-4678-8a9b-0c1d2e3f4a5b';
const NOBODY = '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f';
const SOURCE = `title: Someone uses backup
id: ${RULE}
status: experimental
description: A sign-in with an account of the copies.
author: Test
date: 2026-12-20
logsource:
  product: linux
  service: sshd
detection:
  selection:
    user.name: backup
  condition: selection
level: medium
`;
const HOUR = 60 * 60_000;
const at = (ms: number) => new Date(Date.now() + ms).toISOString();
const RANGE = { from: at(-2 * HOUR), to: at(HOUR) };
const CONDITIONS = {
  ...RANGE,
  source: 'linux_auth',
  host: 'web-01',
  user: 'root',
  ip: '203.0.113.7',
  action: 'ssh_login',
  outcome: 'failure',
  q: 'root',
};
const WHEN = {
  level: 'high',
  hours: { days: [1, 2, 3], from: '08:00', to: '18:00', outside: 'critical' },
  cases: true,
  summaryAt: '08:00',
  summaryOf: 'day',
  timeZone: 'America/Lima',
};
const M365 = {
  tenantId: '11111111-2222-4333-8444-555555555555',
  clientId: '11111111-2222-4333-8444-666666666666',
  contentTypes: ['Audit.AzureActiveDirectory'],
  domains: ['acme.example'],
  pollSeconds: 300,
};
const EXCEPTION = {
  ruleId: RULES.bruteforce.id,
  conditions: [{ field: 'source.ip', kind: 'is', values: ['203.0.113.9'] }],
};
const password = TEST_PASSWORD;
const SYSLOG_TOKEN = 'the-token-of-the-collector';

/** By endpoint; `of` has the ids of what there is. Those that take nothing are not here. */
const right = (of: Record<string, string>): Record<string, Right> => {
  const id = (what: string) => ({ path: { id: of[what] ?? '' } });
  const ofCase = (more: Record<string, string>) => ({ path: { ...id('case').path, ...more } });
  return {
    'POST /ingest': { query: { source: 'linux_auth', host: 'web-01', tz: 'UTC', ack: 'stored' } },
    'POST /ingest/upload': {
      query: { source: 'linux_auth', host: 'web-01', tz: 'America/Lima', since: NOBODY },
    },
    'POST /ingest/recognize': { query: { name: 'auth.log' } },
    'GET /events': { query: { ...CONDITIONS, limit: '5' } },
    'GET /events/histogram': { query: { ...CONDITIONS, bucket: '1h', utcOffset: '-300' } },
    'GET /events/values': { query: { ...CONDITIONS, fields: 'user.name,source.ip', limit: '5' } },
    'GET /events/export': { query: { ...CONDITIONS, format: 'csv' } },
    'GET /events/:id': id('event'),
    'POST /searches': { body: { name: 'Sign-ins', q: 'action:ssh_login' }, unique: 'name' },
    'DELETE /searches/:id': id('search'),
    'GET /archive': { query: { from: '2026-12-01', to: '2026-12-24' } },
    'POST /archive/restore': {
      body: { from: '2026-12-01', to: '2026-12-02', keepDays: 3 },
      status: 404,
    },
    'POST /archive/release': { body: { from: '2026-12-01', to: '2026-12-02' } },
    'GET /alerts': {
      query: {
        ...RANGE,
        status: 'new',
        level: 'high',
        ruleId: RULES.bruteforce.id,
        technique: 'T1110',
        sort: 'severity',
        host: 'web-01',
        ip: '203.0.113.7',
        user: 'root',
        limit: '5',
      },
    },
    'GET /alerts/histogram': {
      query: {
        ...RANGE,
        status: 'new',
        level: 'high',
        ruleId: RULES.bruteforce.id,
        technique: 'T1110',
        host: 'web-01',
        ip: '203.0.113.7',
        user: 'root',
        bucket: '1h',
        utcOffset: '-300',
      },
    },
    'GET /alerts/:id': id('alert'),
    'PATCH /alerts/:id': {
      ...id('alert'),
      body: { status: 'closed', resolution: 'false_positive', note: 'seen' },
    },
    'POST /alerts/bulk': {
      body: { ids: [of['alert'] ?? ''], status: 'closed', resolution: 'false_positive' },
    },
    'GET /stats/overview': { query: { ...RANGE, bucket: '1h', utcOffset: '-300' } },
    'GET /exceptions': { query: { ruleId: RULES.bruteforce.id, state: 'past' } },
    'POST /exceptions': { body: { ...EXCEPTION, reason: 'It is ours', days: 7, closeOpen: false } },
    'POST /exceptions/reach': { body: EXCEPTION },
    'PATCH /exceptions/:id': { ...id('exception'), body: { reason: 'It is ours', days: 8 } },
    'POST /exceptions/:id/end': id('exception'),
    'GET /noise': { query: { days: '7' } },
    'GET /cases': { query: { state: 'open', owner: 'me', q: 'root', limit: '5' } },
    'POST /cases': { body: { title: 'Another', alertIds: [], ownerId: null } },
    'GET /cases/near': { query: { alert: of['alert'] ?? '' } },
    'GET /cases/loose-alerts': { query: { about: 'web' } },
    'GET /cases/:id': id('case'),
    'PATCH /cases/:id': { ...id('case'), body: { title: 'A better name', ownerId: null } },
    'POST /cases/:id/alerts': { ...id('case'), body: { alertIds: [of['alert'] ?? ''] } },
    'POST /cases/:id/alerts/remove': { ...id('case'), body: { alertIds: [of['alert'] ?? ''] } },
    'POST /cases/:id/comments': { ...id('case'), body: { text: 'It was the backup' } },
    'POST /cases/:id/close': {
      ...id('closed'),
      body: { resolution: 'false_positive', summary: 'It was the backup' },
    },
    'POST /cases/:id/reopen': id('closed'),
    'GET /cases/:id/summary': { ...id('case'), query: { lang: 'es', written: 'true' } },
    'POST /cases/:id/summary': {
      ...id('case'),
      body: { lang: 'es', written: true, sha256: 'a'.repeat(64) },
      status: 409,
    },
    'GET /cases/:id/guides': { ...id('case'), query: { lang: 'es' } },
    'POST /cases/:id/tasks': { ...id('case'), body: { text: 'Look at the other machine' } },
    'PATCH /cases/:id/tasks/:taskId': {
      ...ofCase({ taskId: of['task'] ?? '' }),
      body: { state: 'done', note: 'nothing' },
    },
    'POST /cases/:id/runs': {
      ...id('case'),
      body: { actionId: of['action'] ?? '', target: '203.0.113.7', reason: 'It goes on' },
    },
    'POST /cases/:id/runs/:runId/approve': ofCase({ runId: of['run'] ?? '' }),
    'POST /cases/:id/runs/:runId/reject': {
      ...ofCase({ runId: of['other run'] ?? '' }),
      body: { note: 'not now' },
    },
    'GET /cases/:id/report': { ...id('case'), query: { lang: 'es' } },
    'GET /cases/:id/evidence': id('case'),
    'GET /reports/week': { query: { lang: 'es', week: '2026-12-14', timeZone: 'America/Lima' } },
    'GET /rules': {
      query: {
        q: 'ssh',
        level: 'high',
        technique: 'T1110',
        origin: 'centinela',
        supported: 'true',
        enabled: 'true',
        waiting: 'false',
        limit: '5',
      },
    },
    'POST /rules': {
      body: { source: SOURCE.replace(RULE, '0f1e2d3c-4b5a-4678-8a9b-0c1d2e3f4a5c') },
    },
    'GET /rules/new': { query: { from: RULES.bruteforce.id, language: 'es' } },
    'POST /rules/check': { body: { source: SOURCE, id: RULE } },
    'POST /rules/try': {
      body: {
        source: SOURCE,
        id: RULE,
        with: { kind: 'line', source: 'linux_auth', text: 'Dec 24 10:00:00 web-01 sshd[1]: hello' },
      },
    },
    'GET /rules/:id': id('rule'),
    'PATCH /rules/:id': { ...id('rule'), body: { enabled: true, level: 'low' } },
    'PUT /rules/:id': { ...id('rule'), body: { source: SOURCE, version: 1 } },
    'DELETE /rules/:id': id('rule'),
    'GET /rules/:id/versions': id('rule'),
    'GET /rules/:id/playbook': { path: { id: RULES.bruteforce.id }, query: { lang: 'es' } },
    'GET /playbooks/in-short': { query: { lang: 'es', rules: RULES.bruteforce.id } },
    'GET /rules/:id/hunt': id('rule'),
    'POST /rules/:id/hunt': { ...id('rule'), body: { ...RANGE, utcOffset: -300 } },
    'POST /rules/:id/hunt/stop': id('rule'),
    'GET /attack': { query: RANGE },
    'GET /entities': { query: { kind: 'user', q: 'root', show: 'all', offset: '0', limit: '5' } },
    'GET /entities/:kind/:name': { path: { kind: 'host', name: 'web-01' } },
    'PATCH /entities/:kind/:name': {
      path: { kind: 'host', name: 'web-01' },
      body: { importance: 'high', owner: 'Ana', note: 'the shop' },
    },
    'POST /inventory': {
      body: { text: 'kind,name,importance,owner\nhost,db-01,critical,Luis\n', apply: true },
    },
    'POST /indicators/lists': {
      body: { name: 'Another', origin: 'us', terms: 'none', days: 30 },
      unique: 'name',
    },
    'PATCH /indicators/lists/:id': {
      ...id('list'),
      body: { name: 'Ours', origin: 'us', terms: 'none', days: 30, enabled: true },
    },
    'DELETE /indicators/lists/:id': id('list'),
    'POST /indicators/lists/:id/file': { ...id('list'), query: { mode: 'add', apply: 'true' } },
    'GET /indicators/lists/:id/indicators': {
      ...id('list'),
      query: { q: '203', kind: 'address', offset: '0', limit: '5' },
    },
    'POST /hosts': {
      body: {
        name: 'web-03',
        system: 'linux',
        sources: ['linux_auth'],
        serverUrl: 'https://siem.lan',
      },
    },
    'PATCH /hosts/:name': {
      path: { name: 'web-01' },
      body: { silentAfterSeconds: 3600, note: 'the shop' },
    },
    'GET /hosts/:name/unread': { path: { name: 'web-99' } },
    'DELETE /hosts/:name': { path: { name: 'web-99' } },
    'POST /hosts/:name/retire': { path: { name: 'web-01' } },
    'POST /devices': {
      body: { name: 'fw-02', address: '10.20.0.2', kind: 'fortigate', timezone: 'America/Lima' },
      unique: 'name',
    },
    'PATCH /devices/:name': {
      path: { name: 'fw-01' },
      body: { address: '10.20.0.1', kind: 'other', timezone: 'UTC' },
    },
    'DELETE /devices/:name': { path: { name: 'fw-99' } },
    'POST /collector/devices': {
      body: { refused: [{ address: '10.20.0.99', lastSeenAt: '2026-10-21T14:03:12.000Z' }] },
    },
    'POST /connectors': {
      body: {
        kind: 'm365',
        name: 'm365-two',
        settings: M365,
        credentials: { clientSecret: 'a-secret' },
      },
      unique: 'name',
    },
    'PATCH /connectors/:id': {
      ...id('connector'),
      body: { enabled: false, settings: M365, credentials: { clientSecret: 'a-secret' } },
    },
    'DELETE /connectors/:id': id('connector'),
    'POST /connectors/:id/test': id('connector'),
    'POST /destinations': {
      body: {
        kind: 'email',
        name: 'Mail',
        language: 'es',
        dashboardUrl: 'https://siem.lan',
        rules: WHEN,
        settings: {
          host: 'mail.acme.example',
          port: 587,
          security: 'starttls',
          username: 'siem',
          from: 'siem@acme.example',
          to: ['ana@acme.example'],
        },
        credentials: { password: 'a-secret' },
      },
    },
    'PATCH /destinations/:id': {
      ...id('destination'),
      body: {
        kind: 'webhook',
        name: 'Ours',
        enabled: true,
        language: 'en',
        rules: WHEN,
        dashboardUrl: null,
        credentials: { url: 'https://hooks.acme.example/x' },
      },
    },
    'DELETE /destinations/:id': id('destination'),
    'POST /destinations/:id/test': id('destination'),
    'GET /destinations/:id/messages': id('destination'),
    'POST /actions': {
      body: {
        name: 'Another',
        description: 'Blocks it',
        target: 'address',
        approvers: 'anyone',
        credentials: { url: 'https://firewall.acme.example/block' },
      },
    },
    'PATCH /actions/:id': {
      ...id('other action'),
      body: {
        name: 'Ours',
        description: 'Blocks it',
        target: 'address',
        approvers: 'other',
        enabled: true,
        credentials: { url: 'https://firewall.acme.example/block' },
      },
    },
    'DELETE /actions/:id': id('other action'),
    'POST /actions/:id/test': id('other action'),
    'POST /auth/login': { body: { username: 'nobody', password, code: '123456' }, status: 401 },
    'POST /auth/login/passkey': {
      body: {
        credentialId: 'AAAA',
        clientData: 'e30',
        authenticatorData: 'AAAA',
        signature: 'AAAA',
      },
      status: 401,
    },
    'POST /auth/password': {
      body: { current: password, next: 'another long password' },
      status: 409,
    },
    'POST /auth/second-factor/draft': { body: { password } },
    'POST /auth/second-factor': { body: { draft: 'AAAA', code: '123456' }, status: 400 },
    'POST /auth/second-factor/off': { body: { password, code: '123456' } },
    'POST /auth/recovery-codes': { body: { password }, status: 409 },
    'POST /auth/passkeys/draft': { body: { password, code: '123456' } },
    'POST /auth/passkeys': {
      body: {
        name: 'Laptop',
        credentialId: 'AAAA',
        clientData: 'e30',
        authenticatorData: 'AAAA',
        publicKey: 'AAAA',
        algorithm: -7,
      },
      status: 400,
    },
    'DELETE /auth/passkeys/:id': { path: { id: NOBODY } },
    'POST /auth/sessions/:id/end': { path: { id: NOBODY }, status: 404 },
    'POST /auth/keys': {
      body: { password, code: '123456', name: 'Another', role: 'viewer', days: 30 },
    },
    'POST /auth/keys/:id/revoke': id('key'),
    'POST /auth/setup': {
      body: { code: 'x'.repeat(20), username: 'ana', name: 'Ana', password },
      status: 409,
    },
    'POST /accounts': {
      body: { username: 'luis', name: 'Luis', role: 'analyst' },
      unique: 'username',
    },
    'PATCH /accounts/:id': {
      ...id('account'),
      body: { name: 'Ana', role: 'viewer', disabled: false },
    },
    'POST /accounts/:id/password': id('account'),
    'POST /accounts/:id/second-factor/off': id('account'),
    'POST /keys/:id/revoke': id('key'),
    'POST /tokens': { body: { label: 'Another', sources: ['linux_auth'], hosts: ['web-*'] } },
    'POST /tokens/:id/revoke': id('token'),
    'GET /audit': { query: { action: 'auth.login', limit: '5' } },
    'POST /audit/accept': { body: { reason: 'we did it' }, status: 409 },
  };
};
/** What is asked for only when there is a provider: provider.test.ts asks for it. */
const OF_A_PROVIDER = /^\w+ \/auth\/(login\/)?provider/;
const TEXT =
  'Dec 24 10:00:00 web-01 sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2';
const ODD_TEXTS = [
  '',
  '\u0000',
  '\u0000\n\u0000',
  'a\ud800',
  '\r\r',
  '{',
  '['.repeat(5_000),
  `${TEXT}\u0000`,
  LONG,
];
const ODD_JSON = ['', '{', 'null', '[]', '"x"', '1', '['.repeat(20_000), '{"__proto__":{"a":1}}'];

function* placesIn(value: Json, place: Place = []): Generator<Place> {
  if (place.length > 0) yield place;
  if (Array.isArray(value)) {
    // Another one of the same says nothing new.
    if (value[0] !== undefined) yield* placesIn(value[0], [...place, 0]);
  } else if (typeof value === 'object' && value !== null) {
    for (const [key, inner] of Object.entries(value)) yield* placesIn(inner, [...place, key]);
  }
}

/** A copy of `value` with `odd` at `place`, or with nothing there. */
function withOdd(value: Json, [key, ...rest]: Place, odd: Json | undefined): Json {
  if (key === undefined) return odd ?? null;
  if (Array.isArray(value)) {
    return value.map((inner, i) => (i === key ? withOdd(inner, rest, odd) : inner));
  }
  return Object.fromEntries(
    Object.entries(value as Record<string, Json>).flatMap(([name, inner]): [string, Json][] => {
      if (name !== key) return [[name, inner]];
      if (rest.length === 0 && odd === undefined) return [];
      return [[name, withOdd(inner, rest, odd)]];
    }),
  );
}
const valueAt = (value: Json, place: Place): unknown =>
  place.reduce<unknown>((inner, key) => (inner as Record<string | number, unknown>)[key], value);

const endpoints = new Map<string, Endpoint>(
  AREAS.flatMap(({ endpoints: some }) => Object.entries(some)),
);
const namesOf = (schema: unknown): string[] =>
  schema instanceof z.ZodObject ? Object.keys(schema.shape) : [];
const isText = ({ body }: Endpoint) => body !== undefined && !(body instanceof z.ZodType);
const takes = ({ path, query, body }: Endpoint) =>
  path !== undefined || query !== undefined || body !== undefined;

describe('odd input', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  let folder: string;
  const of: Record<string, string> = {};

  beforeAll(async () => {
    db = await createTestDatabase();
    folder = await mkdtemp(join(tmpdir(), 'odd-input-'));
    ({ app } = createTestApp({
      pool: db.pool,
      env: {
        EVENT_ARCHIVE_DIR: folder,
        CONNECTOR_SECRET_KEY: Buffer.from(Array.from({ length: 32 }, (_, i) => i)).toString(
          'base64',
        ),
        SYSLOG_TOKEN,
        RATE_LIMIT_INGEST_PER_MINUTE: '100000',
        RATE_LIMIT_UPLOAD_PER_MINUTE: '10000',
        RATE_LIMIT_AUTH_PER_MINUTE: '10000',
        LOGIN_MAX_FAILURES: '100',
        AI_URL: 'http://localhost/v1',
        AI_MODEL: 'none',
      },
    }));
    const lines = Array.from({ length: 30 }, (_, i) => {
      const when = at(-HOUR + i * 1000).replace('Z', '+00:00');
      return `${when} web-01 sshd[${100 + i}]: Failed password for root from 203.0.113.7 port ${40_000 + i} ssh2`;
    });
    await request(app)
      .post('/api/ingest/upload?source=linux_auth')
      .type('text/plain')
      .send(lines.join('\n'))
      .expect(200);

    const withId = z.object({ id: z.string() });
    const newest = async (path: string) => {
      const res = await request(app).get(`/api${path}`).expect(200);
      return z.object({ items: z.array(withId).min(1) }).parse(res.body).items[0]?.id ?? '';
    };
    const made = async (path: string, body: Json) => {
      const res = await request(app)
        .post(`/api${path}`)
        .send(body as object);
      expect(res.status, `${path} ${JSON.stringify(res.body)}`).toBeLessThan(300);
      return res.body as Record<string, unknown>;
    };
    /** The id of what a request makes, which some answer inside of something else. */
    const make = async (path: string, body: Json, inside?: string) => {
      const answer = await made(path, body);
      const one = inside === undefined ? answer : answer[inside];
      return withId.parse(Array.isArray(one) ? one.at(-1) : one).id;
    };
    of['event'] = await newest('/events');
    of['alert'] = await newest('/alerts');
    const { body: device } = right(of)['POST /devices'] ?? {};
    await made('/devices', { ...(device as object), name: 'fw-01', address: '10.20.0.1' });
    of['case'] = await make('/cases', { title: 'Someone tries root' }, 'case');
    of['closed'] = await make('/cases', { title: 'It was closed' }, 'case');
    of['task'] = await make(`/cases/${of['case']}/tasks`, { text: 'Look at it' }, 'tasks');
    const { body } = right(of)['POST /actions'] ?? {};
    of['action'] = await make('/actions', { ...(body as object), name: 'Block' }, 'action');
    of['other action'] = await make('/actions', { ...(body as object), name: 'Two' }, 'action');
    for (const [what, target] of [
      ['run', '203.0.113.8'],
      ['other run', '203.0.113.9'],
    ] as const) {
      const asked = { actionId: of['action'], target, reason: 'It goes on' };
      const { runs } = z
        .object({ runs: z.array(withId.extend({ target: z.object({ name: z.string() }) })) })
        .parse(await made(`/cases/${of['case']}/runs`, asked));
      of[what] = runs.find((run) => run.target.name === target)?.id ?? '';
    }
    for (const [what, route, inside] of [
      ['search', 'POST /searches'],
      ['exception', 'POST /exceptions', 'exception'],
      ['list', 'POST /indicators/lists'],
      ['connector', 'POST /connectors'],
      ['account', 'POST /accounts', 'account'],
      ['token', 'POST /tokens', 'token'],
      ['key', 'POST /auth/keys', 'key'],
    ] as const) {
      of[what] = await make(route.replace('POST ', ''), right(of)[route]?.body ?? null, inside);
    }
    of['rule'] = await make('/rules', { source: SOURCE });
    of['destination'] = await make(
      '/destinations',
      {
        kind: 'webhook',
        name: 'Hook',
        language: 'es',
        dashboardUrl: null,
        rules: WHEN,
        settings: {},
        credentials: { url: 'https://hooks.acme.example/x' },
      },
      'destination',
    );
  });
  afterAll(async () => {
    await db.cleanup();
    await rm(folder, { recursive: true, force: true });
  });

  function ask(route: string, { path, query, body, type }: Sent) {
    const [method = '', template = ''] = route.split(' ');
    const url = template.replaceAll(/:(\w+)/g, (_all, name: string) => path[name] ?? '');
    const how = method.toLowerCase() as 'get' | 'post' | 'patch' | 'put' | 'delete';
    const asked = request(app)[how](`/api${url}`).query(query);
    if (route === 'POST /ingest') asked.set('Authorization', `Bearer ${DEV_INGEST_TOKEN}`);
    if (route === 'POST /collector/devices') asked.set('Authorization', `Bearer ${SYSLOG_TOKEN}`);
    return body === undefined ? asked : asked.type(type).send(body);
  }

  it('knows how each request is when it is right', () => {
    const all = [...endpoints].filter(([route, it]) => takes(it) && !OF_A_PROVIDER.test(route));
    expect(Object.keys(right(of)).toSorted()).toEqual(all.map(([route]) => route).toSorted());
    for (const [route, { path, query, body }] of all) {
      const { [route]: it = {} } = right(of);
      // Where a page ends, and what does not go with something else that is there.
      const missing = route === 'GET /rules/new' ? ['event'] : ['cursor'];
      const names = namesOf(query).filter((name) => !missing.includes(name));
      expect(Object.keys(it.path ?? {}).toSorted(), route).toEqual(namesOf(path).toSorted());
      expect(Object.keys(it.query ?? {}).toSorted(), route).toEqual(names.toSorted());
      expect(it.body !== undefined, route).toBe(body instanceof z.ZodType);
    }
  });

  let times = 0;
  /** The body of a request; what makes something with a name gives it another one each time. */
  function written(route: string, { unique }: Right, value: Json | undefined): string | undefined {
    const endpoint = endpoints.get(route);
    if (endpoint !== undefined && isText(endpoint)) return TEXT;
    if (value === undefined) return undefined;
    const name = unique === undefined ? undefined : valueAt(value, [unique]);
    if (unique === undefined || typeof name !== 'string') return JSON.stringify(value);
    times += 1;
    return JSON.stringify({ ...(value as object), [unique]: `${name}${times}` });
  }
  const rightOne = (route: string, it: Right): Sent => ({
    path: it.path ?? {},
    query: new URLSearchParams(it.query).toString(),
    body: written(route, it, it.body),
    type: it.body === undefined ? 'text/plain' : 'application/json',
  });

  it('is answered when it is right', async () => {
    for (const [route, it] of Object.entries(right(of))) {
      if (route.startsWith('DELETE ')) continue;
      const res = await ask(route, rightOne(route, it));
      const said = `${route} ${JSON.stringify(res.body)}`;
      if (it.status === undefined) expect(res.status, said).toBeLessThan(400);
      else expect(res.status, said).toBe(it.status);
    }
  });

  /** The request as it should be, with one odd thing in each place. */
  function* oddOf(route: string, it: Right): Generator<{ what: string; sent: Sent }> {
    const { path = {}, query = {}, body } = it;
    const endpoint = endpoints.get(route);
    const text = endpoint !== undefined && isText(endpoint);
    for (const name of Object.keys(path)) {
      for (const value of IN_ADDRESS) {
        yield {
          what: `${name}=${value}`,
          sent: { ...rightOne(route, it), path: { ...path, [name]: value } },
        };
      }
    }
    // It would be gone after the first one.
    if (route.startsWith('DELETE ')) return;
    for (const name of namesOf(endpoint?.query)) {
      const others = new URLSearchParams(Object.entries(query).filter(([key]) => key !== name));
      for (const value of [...IN_ADDRESS, '', '-1', '1.5', `1&${name}=2`]) {
        const odd = `${name}=${value}`;
        yield {
          what: `?${odd}`,
          sent: { ...rightOne(route, it), query: `${others.toString()}&${odd}` },
        };
      }
    }
    for (const value of text ? ODD_TEXTS : body === undefined ? [] : ODD_JSON) {
      yield { what: value, sent: { ...rightOne(route, it), body: value } };
    }
    for (const place of placesIn(body ?? null)) {
      // A wrong password is one, and after some of them nobody can go on.
      if (place.at(-1) === 'password') continue;
      const values = typeof valueAt(body ?? null, place) === 'string' ? TEXTS : [];
      for (const value of [undefined, ...values, ...OTHERS]) {
        const odd = written(route, it, withOdd(body ?? null, place, value));
        yield {
          what: `${place.join('.')}: ${JSON.stringify(value)}`,
          sent: { ...rightOne(route, it), body: odd },
        };
      }
    }
  }

  it.each([...endpoints.keys()].filter((route) => route in right(of)))('%s', async (route) => {
    const { [route]: it = {} } = right(of);
    const all = [...oddOf(route, it)];
    // The server works with few passwords at once, and says so to the others.
    const atOnce = /^\w+ \/(auth|accounts)/.test(route) ? 1 : 8;
    const wrong: string[] = [];
    while (all.length > 0) {
      const some = all.splice(0, atOnce);
      const answers = await Promise.all(some.map(({ sent }) => ask(route, sent)));
      for (const [i, { status, headers }] of answers.entries()) {
        const problem = String(headers['content-type']).startsWith('application/problem+json');
        if (status >= 500 || (status >= 400 && !problem)) {
          wrong.push(`${some[i]?.what.slice(0, 60)}: ${status}`);
        }
      }
    }
    expect(wrong).toEqual([]);
  });
});
