/**
 * The accounts of the mock API (S32): who can sign in, what each one may do, and what the server
 * answers to whoever changes one. The mock starts signed in as `admin`; everybody's password is
 * the one of development, and any six digits are a good code but `MOCK_WRONG_CODE`. Bodies are
 * validated with the shared schemas, as the server does.
 */
import {
  CSRF_COOKIE,
  MIN_PASSWORD_LENGTH,
  accountCreateBodySchema,
  accountUpdateBodySchema,
  confirmBodySchema,
  hasRole,
  loginBodySchema,
  passwordBodySchema,
  secondFactorOffBodySchema,
  secondFactorOnBodySchema,
  setupBodySchema,
  type Account,
  type AccountConflict,
  type AuditEntry,
  type CasePerson,
  type PasswordProblem,
  type RecoveryCodes,
  type Role,
  type SecondFactorDraft,
  type SessionInfo,
  type SetupReason,
  type SetupState,
} from '@centinela/shared';
import { HttpResponse, http, matchRequestUrl } from 'msw';
import type { z } from 'zod';
import { HOSTILE, withMarkup } from '../../mocks/fixtures/build';
import { jsonBody, problem, validationProblem } from '../../mocks/respond';

export const MOCK_USERNAME = 'admin';
export const MOCK_PASSWORD = 'centinela-dev';
export const MOCK_WRONG_CODE = '000000';
/** The one of the installer, for a server where nobody can enter yet. */
export const MOCK_SETUP_CODE = 'the-code-of-the-installer';
/** One account of each role, by its user name. */
export const MOCK_ACCOUNT_OF: Readonly<Record<Role, string>> = {
  admin: MOCK_USERNAME,
  analyst: 'ana.torres',
  viewer: 'luis.vega',
};
const MOCK_CSRF = 'mock-csrf-token';
const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;
const RECOVERY_CODES = 10;

/** What needs more than `viewer`, as the table of ARCHITECTURE §9 says it (a test compares). */
export const MOCK_ROLE_OF: Readonly<Record<Exclude<Role, 'viewer'>, readonly string[]>> = {
  analyst: [
    'PATCH /api/alerts/:id',
    'POST /api/alerts/bulk',
    'POST /api/cases',
    'PATCH /api/cases/:id',
    'POST /api/cases/:id/alerts',
    'POST /api/cases/:id/alerts/remove',
    'POST /api/cases/:id/comments',
    'POST /api/cases/:id/close',
    'POST /api/cases/:id/reopen',
    'GET /api/cases/:id/summary',
    'POST /api/cases/:id/summary',
    'GET /api/cases/:id/evidence',
    'POST /api/cases/:id/tasks',
    'PATCH /api/cases/:id/tasks/:taskId',
    'POST /api/cases/:id/runs',
    'POST /api/cases/:id/runs/:runId/approve',
    'POST /api/cases/:id/runs/:runId/reject',
    'POST /api/searches',
    'DELETE /api/searches/:id',
    'GET /api/events/export',
    'POST /api/ingest/upload',
    'POST /api/ingest/recognize',
    'POST /api/archive/restore',
    'POST /api/archive/release',
    'GET /api/rules/new',
    'POST /api/rules/check',
    'POST /api/rules/try',
    'POST /api/rules',
    'PATCH /api/rules/:id',
    'PUT /api/rules/:id',
    'DELETE /api/rules/:id',
    'POST /api/rules/:id/hunt',
    'POST /api/rules/:id/hunt/stop',
    'POST /api/exceptions',
    'POST /api/exceptions/reach',
    'PATCH /api/exceptions/:id',
    'POST /api/exceptions/:id/end',
    'PATCH /api/entities/:kind/:name',
    'GET /api/inventory',
    'POST /api/inventory',
    'POST /api/indicators/lists',
    'PATCH /api/indicators/lists/:id',
    'DELETE /api/indicators/lists/:id',
    'POST /api/indicators/lists/:id/file',
  ],
  admin: [
    'GET /api/accounts',
    'POST /api/accounts',
    'PATCH /api/accounts/:id',
    'POST /api/accounts/:id/password',
    'POST /api/accounts/:id/second-factor/off',
    'GET /api/keys',
    'POST /api/keys/:id/revoke',
    'GET /api/tokens',
    'POST /api/tokens',
    'POST /api/tokens/:id/revoke',
    'GET /api/audit',
    'GET /api/audit/check',
    'POST /api/audit/check',
    'POST /api/audit/accept',
    'POST /api/hosts',
    'PATCH /api/hosts/:name',
    'DELETE /api/hosts/:name',
    'POST /api/hosts/:name/retire',
    'POST /api/devices',
    'PATCH /api/devices/:name',
    'DELETE /api/devices/:name',
    'POST /api/connectors',
    'PATCH /api/connectors/:id',
    'DELETE /api/connectors/:id',
    'POST /api/connectors/:id/test',
    'POST /api/destinations',
    'PATCH /api/destinations/:id',
    'DELETE /api/destinations/:id',
    'POST /api/destinations/:id/test',
    'POST /api/actions',
    'PATCH /api/actions/:id',
    'DELETE /api/actions/:id',
    'POST /api/actions/:id/test',
  ],
};

interface Person {
  account: Account;
  password: string;
  /** Recovery codes that were not used. */
  codes: string[];
}

interface AccountsState {
  people: Person[];
  /** Id of the account that is signed in. */
  signedIn: string | null;
  /** The roles that REQUIRE_SECOND_FACTOR asks for one. */
  secondFactorFor: readonly Role[];
  /** Whether the sign-in page offers to enter with a passkey (S40). */
  passkeysOffered: boolean;
  /** The provider of the organization, and the accounts that open with it, by their user name. */
  provider: { name: string; linked: Record<string, string> } | null;
  /** Any password will do, and no code: in the demo on the web nobody knows them. */
  anyPassword: boolean;
  made: number;
}

const accountId = (n: number) => `01930f6e-8a4b-7c2d-9e1f-acc0${n.toString(16).padStart(8, '0')}`;

/** Sixteen letters and digits in groups of four, as the server gives them, always the same. */
function madeUpCode(n: number): string {
  const letters = Array.from({ length: 4 }, (_, i) =>
    ((n * 7919 + i * 104_729 + 40_000) % 1_048_576).toString(32).padStart(4, 'x').slice(-4),
  );
  return letters.join('-');
}

function person(n: number, overrides: Partial<Account> & Pick<Account, 'username'>): Person {
  return {
    account: {
      id: accountId(n),
      name: '',
      role: 'analyst',
      origin: 'dashboard',
      secondFactor: false,
      temporaryUntil: null,
      createdAt: new Date(Date.now() - 30 * DAY).toISOString(),
      createdBy: MOCK_USERNAME,
      lastSignInAt: null,
      disabledAt: null,
      ...overrides,
    },
    password: MOCK_PASSWORD,
    codes: overrides.secondFactor ? [madeUpCode(1), madeUpCode(2), madeUpCode(3)] : [],
  };
}

function initialState(): AccountsState {
  const ago = (ms: number) => new Date(Date.now() - ms).toISOString();
  return {
    signedIn: accountId(1),
    secondFactorFor: [],
    passkeysOffered: false,
    provider: null,
    anyPassword: false,
    made: 10,
    people: [
      person(1, {
        username: MOCK_USERNAME,
        role: 'admin',
        origin: 'configuration',
        createdBy: null,
        createdAt: ago(40 * DAY),
        lastSignInAt: ago(5 * MINUTE),
      }),
      person(2, {
        username: MOCK_ACCOUNT_OF.analyst,
        name: 'Ana Torres',
        secondFactor: true,
        lastSignInAt: ago(130 * MINUTE),
      }),
      person(3, {
        username: MOCK_ACCOUNT_OF.viewer,
        name: 'Luis Vega',
        role: 'viewer',
        lastSignInAt: ago(3 * DAY),
      }),
      person(4, {
        username: 'marta.rios',
        name: 'Marta Ríos',
        createdAt: ago(2 * DAY),
        temporaryUntil: new Date(Date.now() + 5 * DAY).toISOString(),
      }),
      person(5, {
        username: 'night.shift',
        name: withMarkup('Contractor', HOSTILE.script),
        disabledAt: ago(9 * DAY),
        lastSignInAt: ago(12 * DAY),
      }),
    ],
  };
}

let state = initialState();

export function resetAccountsMock(): void {
  state = initialState();
}

/** Tests: the roles that sign in with a second factor or turn it on first. */
export function askSecondFactorOf(roles: readonly Role[]): void {
  state.secondFactorFor = roles;
}

/** Tests: somebody has a passkey, so the sign-in page offers it. */
export function offerPasskeys(): void {
  state.passkeysOffered = true;
}

/** Tests: the configuration has a provider, and `linked` says who opens with whom of it (S40). */
export function offerProvider(name: string, linked: Record<string, string> = {}): void {
  state.provider = { name, linked };
}
export const mockProvider = () => state.provider;

/** Tests: a server that was just installed, without any account (S43). */
export function mockNewInstallation(): void {
  state.people = [];
  state.signedIn = null;
}

/** The demo on the web: whoever comes in does not know any password. */
export function takeAnyPassword(): void {
  state.anyPassword = true;
}

const sameName = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const byName = (username: string) =>
  state.people.find(({ account }) => sameName(account.username, username));
const signedIn = () => state.people.find(({ account }) => account.id === state.signedIn);

function sessionOf({ account, codes }: Person): SessionInfo {
  const secondFactorRequired = state.secondFactorFor.includes(account.role);
  return {
    id: account.id,
    username: account.username,
    name: account.name,
    role: account.role,
    origin: account.origin,
    secondFactor: account.secondFactor,
    secondFactorRequired,
    recoveryCodes: codes.length,
    pending:
      account.temporaryUntil !== null
        ? 'password'
        : secondFactorRequired && !account.secondFactor
          ? 'second-factor'
          : null,
    expiresAt: new Date(Date.now() + 12 * 60 * MINUTE).toISOString(),
  };
}

/** Signs in the account `username` without asking for anything, or nobody. */
export function mockSignIn(username: string | null): SessionInfo | null {
  const who = username === null ? undefined : byName(username);
  if (username !== null && who === undefined) throw new Error(`no account ${username}`);
  state.signedIn = who?.account.id ?? null;
  return who === undefined ? null : sessionOf(who);
}

/** The session as it is, or null when nobody is signed in. */
export function mockSession(): SessionInfo | null {
  const who = signedIn();
  return who === undefined ? null : sessionOf(who);
}

/** Who can have a case (S33); `everybody` also has those that cannot any more. */
export const mockPeople = (everybody = false): CasePerson[] =>
  state.people
    .map(({ account }) => account)
    .filter((account) => everybody || (account.disabledAt === null && account.role !== 'viewer'))
    .map(({ id, username, name }) => ({ id, username, name }));

/** Whether somebody is signed in (the other mocks answer 401 like the server otherwise). */
export const mockSignedIn = (): boolean => signedIn() !== undefined;

/** Who does what is done now. */
export const mockActor = (): string => signedIn()?.account.username ?? MOCK_USERNAME;

export type RecordAudit = (entry: Omit<AuditEntry, 'id' | 'at' | 'ip'>) => void;

const unauthorized = () => problem(401, 'Unauthorized', 'Sign in to continue');
export const mockRefusal = (status: 400 | 401 | 403 | 409, path: string, message: string) =>
  problem(status, 'Refused', message, [{ path, message }]);
export const mockConflict = (reason: AccountConflict) =>
  problem(409, 'Conflict', 'The account cannot be changed so', [{ path: reason, message: reason }]);

/**
 * First of all the handlers: what the role of whoever is signed in does not allow is refused,
 * and everything while the account has something to do first. The rest goes on to its handler.
 */
export const mockRoles = http.all('/api/*', ({ request }) => {
  const who = signedIn();
  if (who === undefined) return undefined;
  const url = new URL(request.url);
  const { pending } = sessionOf(who);
  if (pending !== null && !url.pathname.startsWith('/api/auth/')) {
    return mockRefusal(403, pending, 'the account cannot do anything else yet');
  }
  for (const role of ['analyst', 'admin'] as const) {
    if (hasRole(who.account.role, role)) continue;
    for (const endpoint of MOCK_ROLE_OF[role]) {
      const [method, path = ''] = endpoint.split(' ');
      if (method === request.method && matchRequestUrl(url, path).matches) {
        return mockRefusal(403, 'role', `needs ${role}`);
      }
    }
  }
  return undefined;
});

function passwordProblem(
  password: string,
  { account }: { account: Pick<Account, 'username'> },
  current: string,
) {
  const refused = (reason: PasswordProblem) => mockRefusal(400, reason, 'Choose another password');
  if (password.length < MIN_PASSWORD_LENGTH) return refused('too-short');
  if (password === current) return refused('same');
  if (password.toLowerCase().includes(account.username.toLowerCase()))
    return refused('has-username');
  return new Set(password).size < 5 ? refused('repeated') : undefined;
}

/** Whoever is signed in and the body of the request, or what to answer instead. */
async function own<T extends z.ZodType>(
  request: Request,
  schema: T,
  work: (who: Person, body: z.output<T>) => Response,
): Promise<Response> {
  const who = signedIn();
  if (who === undefined) return unauthorized();
  const body = schema.safeParse(await jsonBody(request));
  return body.success ? work(who, body.data) : validationProblem(body.error);
}
const isPasswordOf = (who: Person, password: string) =>
  state.anyPassword || password === who.password;
const wrongPassword = () => mockRefusal(403, 'password-wrong', 'That is not your password');
/** Spends `code`, of the app or of recovery. */
function isCodeOf(who: Person, code: string): boolean {
  const digits = code.replace(/[\s-]/g, '');
  if (/^\d{6}$/.test(digits)) return digits !== MOCK_WRONG_CODE;
  const left = who.codes.filter((known) => known !== code.trim().toLowerCase());
  const found = left.length < who.codes.length;
  who.codes = left;
  return found;
}

/**
 * The body of what asks for the password again, and for a code of whoever has the second factor
 * (S41); `work` gets the account and what the body says besides them.
 */
export const mockConfirmed = <T extends z.ZodType<{ password: string; code?: string | undefined }>>(
  request: Request,
  schema: T,
  work: (account: Account, body: z.output<T>) => Response,
): Promise<Response> =>
  own(request, schema, (who, body) => {
    if (!isPasswordOf(who, body.password)) return wrongPassword();
    if (who.account.secondFactor && !state.anyPassword) {
      if (body.code === undefined) return mockRefusal(403, 'code-needed', 'A code is needed');
      if (!isCodeOf(who, body.code)) return mockRefusal(403, 'code-wrong', 'The code is not right');
    }
    return work(who.account, body);
  });

/** `endOthers` ends the passkeys and the keys of an account, when what made them changes (S40). */
export function createAccountHandlers(
  audit: RecordAudit,
  endOthers: (username: string, why: 'password' | 'revoked') => void,
) {
  const say = (action: AuditEntry['action'], target?: Account) =>
    audit({
      actor: mockActor(),
      action,
      target: target?.id ?? null,
      details: target ? { username: target.username } : {},
    });
  const newCodes = (who: Person): RecoveryCodes => {
    state.made += RECOVERY_CODES;
    who.codes = Array.from({ length: RECOVERY_CODES }, (_, i) => madeUpCode(state.made + i));
    return { codes: who.codes };
  };

  /** What an administrator does to the account of the path. */
  const other = (params: { id?: unknown }, work: (who: Person) => Response): Response => {
    if (!mockSignedIn()) return unauthorized();
    const who = state.people.find(({ account }) => account.id === params.id);
    return who === undefined ? problem(404, 'Not Found', 'Account not found') : work(who);
  };
  const giveTemporary = (who: Person) => {
    state.made += 1;
    who.password = madeUpCode(state.made * 31);
    who.account.temporaryUntil = new Date(Date.now() + 7 * DAY).toISOString();
    return who.password;
  };

  return [
    http.get('/api/auth/me', () => {
      const who = signedIn();
      return who === undefined ? unauthorized() : HttpResponse.json(sessionOf(who));
    }),

    http.get('/api/auth/setup', () => {
      const answer: SetupState = {
        needed: state.people.length === 0,
        passkeys: state.passkeysOffered,
        provider: state.provider?.name ?? null,
      };
      return HttpResponse.json(answer);
    }),

    http.post('/api/auth/setup', async ({ request }) => {
      const refused = (status: 403 | 409, reason: SetupReason) =>
        mockRefusal(status, reason, reason);
      if (state.people.length > 0) return refused(409, 'setup-done');
      const body = setupBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const { code, username, name, password } = body.data;
      if (code !== MOCK_SETUP_CODE) return refused(403, 'setup-code');
      const problem = passwordProblem(password, { account: { username } }, '');
      if (problem) return problem;
      const first = person(1, { username, name, role: 'admin', createdBy: null });
      first.password = password;
      state.people = [first];
      state.signedIn = first.account.id;
      document.cookie = `${CSRF_COOKIE}=${MOCK_CSRF}; Path=/; Secure; SameSite=Strict`;
      return HttpResponse.json(sessionOf(first), { status: 201 });
    }),

    http.post('/api/auth/login', async ({ request }) => {
      const body = loginBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const { username, password, code } = body.data;
      const failed = (reason?: string) =>
        audit({
          actor: username,
          action: 'auth.login_failed',
          target: null,
          details: reason === undefined ? {} : { reason },
        });
      const known = byName(username) ?? (state.anyPassword ? byName(MOCK_USERNAME) : undefined);
      if (!known || known.account.disabledAt !== null || !isPasswordOf(known, password)) {
        failed();
        return problem(401, 'Unauthorized', 'Wrong user name or password');
      }
      const { account } = known;
      if (account.temporaryUntil !== null && Date.parse(account.temporaryUntil) < Date.now()) {
        failed('temporary-expired');
        return mockRefusal(401, 'temporary-expired', 'The temporary password has expired');
      }
      if (account.secondFactor && !state.anyPassword) {
        if (code === undefined) return mockRefusal(401, 'code-needed', 'A code is needed');
        if (!isCodeOf(known, code)) {
          failed('code-wrong');
          return mockRefusal(401, 'code-wrong', 'The code is not right');
        }
      }
      state.signedIn = account.id;
      account.lastSignInAt = new Date().toISOString();
      say('auth.login');
      // The real server sets both cookies; a mock can only set the readable one.
      document.cookie = `${CSRF_COOKIE}=${MOCK_CSRF}; Path=/; Secure; SameSite=Strict`;
      return HttpResponse.json(sessionOf(known));
    }),

    http.post('/api/auth/logout', () => {
      if (!mockSignedIn()) return unauthorized();
      say('auth.logout');
      state.signedIn = null;
      return new HttpResponse(null, { status: 204 });
    }),

    http.post('/api/auth/password', ({ request }) =>
      own(request, passwordBodySchema, (who, { current, password }) => {
        if (who.account.origin === 'configuration') return mockConflict('configuration');
        if (!isPasswordOf(who, current)) return wrongPassword();
        const refused = passwordProblem(password, who, current);
        if (refused) return refused;
        who.password = password;
        who.account.temporaryUntil = null;
        endOthers(who.account.username, 'password');
        say('auth.password');
        return HttpResponse.json(sessionOf(who));
      }),
    ),

    http.post('/api/auth/second-factor/draft', ({ request }) =>
      mockConfirmed(request, confirmBodySchema, (account) => {
        const secret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
        const label = `Ambar:${encodeURIComponent(account.username)}`;
        const query = new URLSearchParams({ secret, issuer: 'Ambar' }).toString();
        const draft: SecondFactorDraft = {
          secret: secret.replace(/(.{4})(?=.)/g, '$1 '),
          uri: `otpauth://totp/${label}?${query.replaceAll('+', '%20')}`,
          draft: `draft-of-${account.id}`,
        };
        return HttpResponse.json(draft);
      }),
    ),

    http.post('/api/auth/second-factor', ({ request }) =>
      own(request, secondFactorOnBodySchema, (who, { draft, code }) => {
        const digits = code.replace(/[\s-]/g, '');
        const good = /^\d{6}$/.test(digits) && digits !== MOCK_WRONG_CODE;
        if (draft !== `draft-of-${who.account.id}` || !good) {
          return mockRefusal(400, 'code-wrong', 'The code is not right');
        }
        if (!who.account.secondFactor) endOthers(who.account.username, 'revoked');
        who.account.secondFactor = true;
        say('auth.second_factor_on');
        return HttpResponse.json(newCodes(who));
      }),
    ),

    http.post('/api/auth/second-factor/off', ({ request }) =>
      own(request, secondFactorOffBodySchema, (who, { password, code }) => {
        if (state.secondFactorFor.includes(who.account.role)) {
          return mockConflict('second-factor-required');
        }
        if (!isPasswordOf(who, password)) return wrongPassword();
        if (!isCodeOf(who, code)) return mockRefusal(403, 'code-wrong', 'The code is not right');
        who.account.secondFactor = false;
        who.codes = [];
        say('auth.second_factor_off');
        return new HttpResponse(null, { status: 204 });
      }),
    ),

    http.post('/api/auth/recovery-codes', ({ request }) =>
      mockConfirmed(request, confirmBodySchema, ({ username }) => {
        const who = byName(username);
        if (who === undefined) return unauthorized();
        say('auth.recovery_codes');
        return HttpResponse.json(newCodes(who));
      }),
    ),

    http.get('/api/accounts', () => {
      if (!mockSignedIn()) return unauthorized();
      const items = state.people.map(({ account }) => account);
      return HttpResponse.json({
        items: items.toSorted(
          (a, b) =>
            Number(a.disabledAt !== null) - Number(b.disabledAt !== null) ||
            a.username.localeCompare(b.username, 'en'),
        ),
      });
    }),

    http.post('/api/accounts', async ({ request }) => {
      if (!mockSignedIn()) return unauthorized();
      const body = accountCreateBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      if (byName(body.data.username)) return mockConflict('username-taken');
      state.made += 1;
      const added = person(state.made, {
        ...body.data,
        createdAt: new Date().toISOString(),
        createdBy: mockActor(),
      });
      const temporaryPassword = giveTemporary(added);
      state.people.push(added);
      say('account.create', added.account);
      return HttpResponse.json({ account: added.account, temporaryPassword }, { status: 201 });
    }),

    http.patch('/api/accounts/:id', async ({ params, request }) => {
      const body = accountUpdateBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const { name, role, disabled } = body.data;
      return other(params, ({ account }) => {
        if (role !== undefined || disabled !== undefined) {
          if (account.id === state.signedIn) return mockConflict('own-account');
          if (account.origin === 'configuration') return mockConflict('configuration');
        }
        if (name !== undefined) account.name = name;
        if (role !== undefined) account.role = role;
        if (disabled !== undefined) account.disabledAt = disabled ? new Date().toISOString() : null;
        if (disabled) endOthers(account.username, 'revoked');
        say('account.update', account);
        return HttpResponse.json(account);
      });
    }),

    http.post('/api/accounts/:id/password', ({ params }) =>
      other(params, (who) => {
        if (who.account.id === state.signedIn) return mockConflict('own-account');
        if (who.account.origin === 'configuration') return mockConflict('configuration');
        const temporaryPassword = giveTemporary(who);
        endOthers(who.account.username, 'password');
        say('account.password', who.account);
        return HttpResponse.json({ account: who.account, temporaryPassword });
      }),
    ),

    http.post('/api/accounts/:id/second-factor/off', ({ params }) =>
      other(params, (who) => {
        if (who.account.id === state.signedIn) return mockConflict('own-account');
        who.account.secondFactor = false;
        who.codes = [];
        say('account.second_factor_off', who.account);
        return HttpResponse.json(who.account);
      }),
    ),
  ];
}
