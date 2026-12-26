/** The keys of programs of the mock API (S41): those of whoever is signed in, and everybody's. */
import {
  MAX_KEYS_PER_ACCOUNT,
  apiKeyCreateBodySchema,
  hasRole,
  type ApiKey,
  type ApiKeyCreated,
} from '@centinela/shared';
import { HttpResponse, http } from 'msw';
import { problem } from '../../mocks/respond';
import {
  MOCK_ACCOUNT_OF,
  MOCK_USERNAME,
  mockActor,
  mockConfirmed,
  mockConflict,
  mockRefusal,
  mockSignedIn,
  type RecordAudit,
} from './account-mocks';

const DAY = 24 * 60 * 60_000;
const keyId = (n: number) => `01930f6e-8a4b-7c2d-9e1f-ab5e${n.toString(16).padStart(8, '0')}`;

function initialState(): { keys: ApiKey[]; made: number } {
  const at = (days: number) => new Date(Date.now() + days * DAY).toISOString();
  const key = (n: number, rest: Omit<ApiKey, 'id'>): ApiKey => ({ id: keyId(n), ...rest });
  return {
    made: 10,
    keys: [
      key(1, {
        name: 'Weekly report',
        prefix: 'amb_V2Vla2x5',
        username: MOCK_USERNAME,
        role: 'viewer',
        createdAt: at(-20),
        expiresAt: at(70),
        lastUsedAt: at(-0.2),
        ended: null,
      }),
      key(2, {
        name: 'Ticketing',
        prefix: 'amb_VGlja2V0',
        username: MOCK_ACCOUNT_OF.analyst,
        role: 'analyst',
        createdAt: at(-60),
        expiresAt: at(120),
        lastUsedAt: at(-0.01),
        ended: null,
      }),
      key(3, {
        name: 'First try',
        prefix: 'amb_Rmlyc3Qg',
        username: MOCK_USERNAME,
        role: 'analyst',
        createdAt: at(-31),
        expiresAt: at(-1),
        lastUsedAt: null,
        ended: 'expired',
      }),
    ],
  };
}

let state = initialState();

export function resetKeysMock(): void {
  state = initialState();
}

/** As the server does when an account gets another password, or its second factor (S41). */
export function endMockKeys(username: string, ended: 'password' | 'revoked'): void {
  for (const key of state.keys) {
    if (key.username === username && key.ended === null) key.ended = ended;
  }
}

export function createKeyHandlers(audit: RecordAudit) {
  const unauthorized = () => problem(401, 'Unauthorized', 'Sign in to continue');
  const list = (keys: ApiKey[]) =>
    mockSignedIn() ? HttpResponse.json({ items: keys }) : unauthorized();
  const revoke = (id: unknown, keys: ApiKey[]) => {
    if (!mockSignedIn()) return unauthorized();
    const key = keys.find((item) => item.id === id);
    if (key === undefined) return problem(404, 'Not Found', 'Key not found');
    if (key.ended === null) {
      key.ended = 'revoked';
      const { name, prefix, username } = key;
      const details = { name, prefix, username };
      audit({ actor: mockActor(), action: 'key.revoke', target: key.id, details });
    }
    return HttpResponse.json(key);
  };
  const own = () => state.keys.filter(({ username }) => username === mockActor());

  return [
    http.get('/api/auth/keys', () => list(own())),
    http.get('/api/keys', () => list(state.keys)),
    http.post('/api/auth/keys/:id/revoke', ({ params }) => revoke(params.id, own())),
    http.post('/api/keys/:id/revoke', ({ params }) => revoke(params.id, state.keys)),
    http.post('/api/auth/keys', ({ request }) =>
      mockConfirmed(request, apiKeyCreateBodySchema, (account, { name, role, days }) => {
        if (!hasRole(account.role, role)) return mockRefusal(403, 'role', 'more than its account');
        if (own().filter(({ ended }) => ended === null).length >= MAX_KEYS_PER_ACCOUNT) {
          return mockConflict('too-many-keys');
        }
        state.made += 1;
        const secret = `amb_mock${state.made.toString(16).padStart(39, '0')}`;
        const key: ApiKey = {
          id: keyId(state.made),
          name,
          prefix: secret.slice(0, 12),
          username: account.username,
          role,
          createdAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + days * DAY).toISOString(),
          lastUsedAt: null,
          ended: null,
        };
        state.keys.unshift(key);
        const details = { name, prefix: key.prefix, role, expiresAt: key.expiresAt };
        audit({ actor: account.username, action: 'key.create', target: key.id, details });
        const made: ApiKeyCreated = { key, secret };
        return HttpResponse.json(made, { status: 201 });
      }),
    ),
  ];
}
