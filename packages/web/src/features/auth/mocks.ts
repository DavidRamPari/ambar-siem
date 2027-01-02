/**
 * MSW handlers for sign-in and accounts (`account-mocks.ts`), passkeys and sessions
 * (`passkey-mocks.ts`), the keys of programs (`key-mocks.ts`), ingest tokens and the audit log,
 * used in tests and with VITE_USE_MOCKS=true.
 * Bodies are validated with the shared schemas.
 */
import {
  MAX_RECORD_FINDINGS,
  ingestTokenCreateBodySchema,
  recordAcceptBodySchema,
  type AuditEntry,
  type IngestToken,
  type RecordCheck,
  type RecordFinding,
} from '@centinela/shared';
import { http, HttpResponse } from 'msw';
import { jsonBody, problem, validationProblem } from '../../mocks/respond';
import {
  MOCK_USERNAME,
  createAccountHandlers,
  mockActor,
  mockSignedIn,
  resetAccountsMock,
  type RecordAudit,
} from './account-mocks';
import { createKeyHandlers, endMockKeys, resetKeysMock } from './key-mocks';
import { createPasskeyHandlers, endMockPasskeys, resetPasskeysMock } from './passkey-mocks';

export { MOCK_PASSWORD, MOCK_USERNAME, mockActor, mockSignedIn } from './account-mocks';

interface AuthMockState {
  tokens: IngestToken[];
  audit: AuditEntry[];
  records: RecordCheck;
  nextId: number;
}

function hex(n: number, width: number): string {
  return n.toString(16).padStart(width, '0');
}

/** Deterministic UUIDv7-shaped ids, so snapshots and keys are stable. */
function mockId(n: number): string {
  return `01930f6e-8a4b-7c2d-9e1f-${hex(n, 12)}`;
}

function initialState(): AuthMockState {
  const at = (minutesAgo: number) => new Date(Date.now() - minutesAgo * 60_000).toISOString();
  return {
    nextId: 100,
    records: {
      at: at(3 * 60),
      entries: 1284,
      since: at(30 * 24 * 60),
      found: [],
      total: 0,
      otherSecret: false,
    },
    tokens: [
      {
        id: mockId(1),
        label: 'web-01 log shipper',
        prefix: 'cnt_Q2VudGlu',
        sources: ['nginx_access', 'linux_auth'],
        hosts: ['web-01'],
        createdAt: at(3 * 24 * 60),
        lastUsedAt: at(2),
        revokedAt: null,
      },
      {
        id: mockId(2),
        label: 'old bastion agent',
        prefix: 'cnt_b2xkYWdl',
        sources: [],
        hosts: [],
        createdAt: at(30 * 24 * 60),
        lastUsedAt: at(10 * 24 * 60),
        revokedAt: at(7 * 24 * 60),
      },
    ],
    audit: [
      {
        id: mockId(10),
        at: at(5),
        actor: MOCK_USERNAME,
        action: 'auth.login',
        target: null,
        ip: '192.0.2.10',
        details: {},
      },
      {
        id: mockId(11),
        at: at(60),
        actor: '<script>alert(1)</script>',
        action: 'auth.login_failed',
        target: null,
        ip: '203.0.113.66',
        details: {},
      },
    ],
  };
}

let state = initialState();

export function resetAuthMock(): void {
  state = initialState();
  resetAccountsMock();
  resetKeysMock();
  resetPasskeysMock();
}

const unauthorized = () => problem(401, 'Unauthorized', 'Sign in to continue');

/** As if somebody had changed the log in the database, for the tests (S41). */
export function changeMockRecords(
  found: readonly RecordFinding[],
  change: Partial<RecordCheck> = {},
): void {
  state.records = {
    ...state.records,
    found: found.slice(0, MAX_RECORD_FINDINGS),
    total: found.length,
    ...change,
  };
}

/** Records an audit entry, as the server does with each change (also for the hosts mock). */
export const audit: RecordAudit = (entry) => {
  state.nextId += 1;
  state.audit.unshift({
    ...entry,
    id: mockId(state.nextId),
    at: new Date().toISOString(),
    ip: '127.0.0.1',
  });
};

/** A new active token, audited as the server does; the secret is returned once. */
export function addMockToken(input: {
  label: string;
  sources: IngestToken['sources'];
  hosts: string[];
}): { token: IngestToken; secret: string } {
  state.nextId += 1;
  const secret = `cnt_mock${hex(state.nextId, 39)}`;
  const token: IngestToken = {
    id: mockId(state.nextId),
    label: input.label,
    prefix: secret.slice(0, 12),
    sources: input.sources,
    hosts: input.hosts,
    createdAt: new Date().toISOString(),
    lastUsedAt: null,
    revokedAt: null,
  };
  state.tokens.unshift(token);
  audit({
    actor: mockActor(),
    action: 'token.create',
    target: token.id,
    details: { label: token.label, sources: token.sources, hosts: token.hosts },
  });
  return { token, secret };
}

/** The machine sends with the last key that was made for it (S92). */
export function useNewestMockToken(host: string): void {
  const token = state.tokens.find(({ hosts }) => hosts.length === 1 && hosts[0] === host);
  if (token) token.lastUsedAt = new Date().toISOString();
}

export const mockTokensOf = (host: string): readonly IngestToken[] =>
  state.tokens.filter(({ hosts }) => hosts.length === 1 && hosts[0] === host);

/** Those of a host that nobody has used (S54). */
export function revokeMockTokens(label: string): void {
  for (const token of state.tokens) {
    if (token.label !== label || token.lastUsedAt !== null || token.revokedAt !== null) continue;
    token.revokedAt = new Date().toISOString();
    audit({ actor: mockActor(), action: 'token.revoke', target: token.id, details: { label } });
  }
}

/** Every one that only a host may use, which is not going to send any more (S67). */
export function revokeMockTokensOf(host: string): number {
  const own = state.tokens.filter(
    ({ hosts, revokedAt }) => revokedAt === null && hosts.length === 1 && hosts[0] === host,
  );
  for (const token of own) token.revokedAt = new Date().toISOString();
  return own.length;
}

export function createAuthHandlers() {
  return [
    ...createAccountHandlers(audit, (username, why) => {
      endMockKeys(username, why);
      endMockPasskeys(username);
    }),
    ...createPasskeyHandlers(audit),
    ...createKeyHandlers(audit),

    http.get('/api/tokens', () =>
      mockSignedIn() ? HttpResponse.json({ items: state.tokens }) : unauthorized(),
    ),

    http.post('/api/tokens', async ({ request }) => {
      if (!mockSignedIn()) return unauthorized();
      const body = ingestTokenCreateBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      return HttpResponse.json(addMockToken(body.data), { status: 201 });
    }),

    http.post('/api/tokens/:id/revoke', ({ params }) => {
      if (!mockSignedIn()) return unauthorized();
      const token = state.tokens.find((t) => t.id === params.id);
      if (!token) return problem(404, 'Not Found', 'Token not found');
      if (!token.revokedAt) {
        token.revokedAt = new Date().toISOString();
        audit({
          actor: mockActor(),
          action: 'token.revoke',
          target: token.id,
          details: { label: token.label },
        });
      }
      return HttpResponse.json(token);
    }),

    http.get('/api/audit', ({ request }) => {
      if (!mockSignedIn()) return unauthorized();
      const action = new URL(request.url).searchParams.get('action');
      const actions = action ? action.split(',') : undefined;
      const items = state.audit.filter((entry) => !actions || actions.includes(entry.action));
      return HttpResponse.json({ items, nextCursor: null });
    }),

    http.get('/api/audit/check', () =>
      mockSignedIn() ? HttpResponse.json(state.records) : unauthorized(),
    ),

    http.post('/api/audit/check', () => {
      if (!mockSignedIn()) return unauthorized();
      state.records = { ...state.records, at: new Date().toISOString() };
      return HttpResponse.json(state.records);
    }),

    http.post('/api/audit/accept', async ({ request }) => {
      if (!mockSignedIn()) return unauthorized();
      const body = recordAcceptBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      if (state.records.total === 0) {
        return problem(409, 'Conflict', 'Everything is as it was written');
      }
      audit({
        actor: mockActor(),
        action: 'audit.accept',
        target: null,
        details: { reason: body.data.reason },
      });
      changeMockRecords([], { at: new Date().toISOString(), otherSecret: false });
      return HttpResponse.json(state.records);
    }),
  ];
}
