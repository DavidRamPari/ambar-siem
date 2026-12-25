/** The passkeys of the mock API, and where each account is open (S40). */
import {
  MAX_PASSKEYS_PER_ACCOUNT,
  passkeyCreateBodySchema,
  passkeyDraftBodySchema,
  passkeyLoginBodySchema,
  type OwnSession,
  type Passkey,
  type PasskeyDraft,
} from '@centinela/shared';
import { HttpResponse, http } from 'msw';
import { jsonBody, problem, validationProblem } from '../../mocks/respond';
import {
  MOCK_USERNAME,
  mockActor,
  mockConfirmed,
  mockConflict,
  mockRefusal,
  mockSignIn,
  mockSignedIn,
  type RecordAudit,
} from './account-mocks';

/** What the mock asks to sign. */
export const MOCK_CHALLENGE = 'bW9jay1jaGFsbGVuZ2U';

const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;
const mockId = (n: number) => `01930f6e-8a4b-7c2d-9e1f-ab5f${n.toString(16).padStart(8, '0')}`;

interface MockPasskey {
  username: string;
  credentialId: string;
  /** All of them were made in the page that asks. */
  passkey: Omit<Passkey, 'origin'>;
}
const ofHere = (passkey: MockPasskey['passkey']): Passkey => ({
  ...passkey,
  origin: window.location.origin,
});

const IPHONE =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1';
const FIREFOX = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0';

function initialState(): { made: number; passkeys: MockPasskey[]; sessions: OwnSession[] } {
  const ago = (ms: number) => new Date(Date.now() - ms).toISOString();
  const session = (n: number, rest: Omit<OwnSession, 'id' | 'expiresAt'>): OwnSession => ({
    id: mockId(n),
    expiresAt: new Date(Date.now() + 12 * 60 * MINUTE).toISOString(),
    ...rest,
  });
  return {
    made: 10,
    passkeys: [
      {
        username: MOCK_USERNAME,
        credentialId: 'b2ZmaWNlLWxhcHRvcA',
        passkey: {
          id: mockId(1),
          name: 'Office laptop',
          synced: false,
          createdAt: ago(20 * DAY),
          lastUsedAt: ago(DAY),
        },
      },
    ],
    // The same ones whoever is signed in: only the first is theirs.
    sessions: [
      session(2, {
        current: true,
        signedInWith: 'password',
        ip: '192.0.2.20',
        userAgent: navigator.userAgent,
        createdAt: ago(5 * MINUTE),
        lastSeenAt: ago(0),
      }),
      session(3, {
        current: false,
        signedInWith: 'passkey',
        ip: '198.51.100.44',
        userAgent: IPHONE,
        createdAt: ago(300 * MINUTE),
        lastSeenAt: ago(40 * MINUTE),
      }),
      session(4, {
        current: false,
        signedInWith: 'password',
        ip: '192.0.2.31',
        userAgent: FIREFOX,
        createdAt: ago(9 * 60 * MINUTE),
        lastSeenAt: ago(90 * MINUTE),
      }),
    ],
  };
}

let state = initialState();

export function resetPasskeysMock(): void {
  state = initialState();
}

/** As the server does when an account gets another password, or its second factor. */
export function endMockPasskeys(username: string): void {
  state.passkeys = state.passkeys.filter((one) => one.username !== username);
  state.sessions = state.sessions.filter(({ current }) => current);
}

export function createPasskeyHandlers(audit: RecordAudit) {
  const unauthorized = () => problem(401, 'Unauthorized', 'Sign in to continue');
  const own = () => state.passkeys.filter(({ username }) => username === mockActor());
  const list = (items: readonly object[]) =>
    mockSignedIn() ? HttpResponse.json({ items }) : unauthorized();

  /** Closes those that are not this one, or the one with `id`; how many there were. */
  const end = (id?: string): number => {
    const left = state.sessions.filter(
      (session) => session.current || (id !== undefined && session.id !== id),
    );
    const ended = state.sessions.length - left.length;
    state.sessions = left;
    if (ended > 0) {
      const details = { sessions: ended };
      audit({ actor: mockActor(), action: 'auth.sessions_end', target: null, details });
    }
    return ended;
  };

  return [
    http.post('/api/auth/login/passkey/challenge', () =>
      HttpResponse.json({ challenge: MOCK_CHALLENGE }),
    ),
    http.post('/api/auth/login/passkey', async ({ request }) => {
      const body = passkeyLoginBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const found = state.passkeys.find((one) => one.credentialId === body.data.credentialId);
      if (found === undefined) return mockRefusal(401, 'passkey-unknown', 'It opens no account');
      const { name } = found.passkey;
      const session = mockSignIn(found.username);
      audit({ actor: mockActor(), action: 'auth.login', target: null, details: { passkey: name } });
      return HttpResponse.json(session);
    }),

    http.get('/api/auth/passkeys', () => list(own().map(({ passkey }) => ofHere(passkey)))),
    http.post('/api/auth/passkeys/draft', ({ request }) =>
      mockConfirmed(request, passkeyDraftBodySchema, ({ id, username, name }) => {
        const draft: PasskeyDraft = {
          challenge: MOCK_CHALLENGE,
          user: { id: btoa(id).replace(/=+$/, ''), name: username, displayName: name || username },
          exclude: own().map(({ credentialId }) => credentialId),
        };
        return HttpResponse.json(draft);
      }),
    ),
    http.post('/api/auth/passkeys', async ({ request }) => {
      if (!mockSignedIn()) return unauthorized();
      const body = passkeyCreateBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      if (own().length >= MAX_PASSKEYS_PER_ACCOUNT) return mockConflict('too-many-passkeys');
      state.made += 1;
      const { name, credentialId } = body.data;
      const passkey: MockPasskey['passkey'] = {
        id: mockId(state.made),
        name,
        synced: true,
        createdAt: new Date().toISOString(),
        lastUsedAt: null,
      };
      state.passkeys.unshift({ username: mockActor(), credentialId, passkey });
      const details = { name, address: window.location.origin, synced: passkey.synced };
      audit({ actor: mockActor(), action: 'auth.passkey_add', target: passkey.id, details });
      return HttpResponse.json(ofHere(passkey), { status: 201 });
    }),
    http.delete('/api/auth/passkeys/:id', ({ params }) => {
      if (!mockSignedIn()) return unauthorized();
      const found = own().find(({ passkey }) => passkey.id === params.id);
      if (found === undefined) return problem(404, 'Not Found', 'Passkey not found');
      state.passkeys = state.passkeys.filter((one) => one !== found);
      const { id, name } = found.passkey;
      audit({ actor: mockActor(), action: 'auth.passkey_remove', target: id, details: { name } });
      return new HttpResponse(null, { status: 204 });
    }),

    http.get('/api/auth/sessions', () => list(state.sessions)),
    http.post('/api/auth/sessions/end-others', () =>
      mockSignedIn() ? HttpResponse.json({ ended: end() }) : unauthorized(),
    ),
    http.post('/api/auth/sessions/:id/end', ({ params }) => {
      if (!mockSignedIn()) return unauthorized();
      return end(String(params.id)) === 0
        ? problem(404, 'Not Found', 'Session not found')
        : new HttpResponse(null, { status: 204 });
    }),
  ];
}
