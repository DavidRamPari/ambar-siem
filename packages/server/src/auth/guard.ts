/**
 * Session guard for the dashboard API: `requireSession` answers `401` unless the request
 * carries the cookie of a live session, and `403` while its account has something to do before
 * anything else (S32); `requireCsrf` then answers `403` for state-changing requests without
 * the session's CSRF token.
 *
 * A program has a key in place of the cookie (S41), where the route takes one. No browser sends
 * it by itself, so there is nothing for a CSRF token to protect.
 */
import type { SessionInfo } from '@centinela/shared';
import type { Request, RequestHandler, Response } from 'express';
import type { SecondFactorPolicy } from '../config.js';
import { HttpError } from '../http/problem.js';
import { clientIp } from '../security/client-ip.js';
import { cookieMode, readCookie } from '../security/cookies.js';
import { csrfTokenFor, requireCsrfToken } from '../security/csrf.js';
import { keyIn, type KeyInUse } from './api-keys.js';
import type { Asker, Origin } from './audit.js';
import type { KeyCheck } from './key-check.js';
import type { Session, SessionAccount, SessionStore } from './sessions.js';

/** The cookie token (needed to derive the CSRF token and to sign out). */
export interface BrowserLocals {
  token: string;
  csrfToken: string;
}

export interface AuthLocals {
  session: Session;
  /** What the request came with. */
  with: { browser: BrowserLocals } | { key: Pick<KeyInUse, 'id' | 'name'> };
}

const LOCALS_KEY = 'auth';

/** The signed-in session of a request that passed `requireSession`, or what a key has as one. */
export function authOf(res: Response): AuthLocals {
  const locals = (res.locals as Record<string, unknown>)[LOCALS_KEY] as AuthLocals | undefined;
  if (!locals) throw new Error('authOf() used on a route without requireSession');
  return locals;
}

/** What the browser sent, on a route that takes no keys. */
export function browserOf(res: Response): BrowserLocals {
  const { with: sent } = authOf(res);
  if (!('browser' in sent)) throw new Error('browserOf() used on a route that takes keys');
  return sent.browser;
}

/** Where a request came from, for the audit log. Before the guard, or without it, no key. */
export function originOf(req: Request, res: Response): Origin {
  const locals = (res.locals as Record<string, unknown>)[LOCALS_KEY] as AuthLocals | undefined;
  const key = locals !== undefined && 'key' in locals.with ? locals.with.key.name : null;
  return { ip: clientIp(req), key };
}

/** Who asks, and from where. */
export function askerOf(req: Request, res: Response): Asker {
  return { actor: authOf(res).session.account.username, origin: originOf(req, res) };
}

/** `403` for what a person has to do. */
export const notForKeys = () =>
  new HttpError(403, 'A key does not do this: sign in to the dashboard', [
    { path: 'key', message: 'somebody has to do it' },
  ]);

/** Whether an account of `role` has to have a second factor. */
export function needsSecondFactor(
  policy: SecondFactorPolicy,
  role: SessionAccount['role'],
): boolean {
  return policy === 'everybody' || (policy === 'administrators' && role === 'admin');
}

/** What an account has to do before anything else, or null. */
export function pendingOf(
  account: SessionAccount,
  policy: SecondFactorPolicy,
): SessionInfo['pending'] {
  if (account.temporaryPassword) return 'password';
  return !account.secondFactor && needsSecondFactor(policy, account.role) ? 'second-factor' : null;
}

const PENDING: Record<NonNullable<SessionInfo['pending']>, string> = {
  password: 'Choose your own password first',
  'second-factor': 'Turn on the second factor first',
};

export interface SessionGuardOptions {
  sessions: SessionStore;
  keys: KeyCheck;
  secret: string;
  secondFactorPolicy: SecondFactorPolicy;
  /** Resolves once the account of the configuration is as the configuration says. */
  ready: () => Promise<void>;
  /** Production always reads the `__Host-` cookies (`cookieMode`). */
  isProduction: boolean;
}

export interface SessionGuard {
  /**
   * `touch: false` checks the session without counting the request as activity; `pending: true`
   * is for what an account can do before it has done what it has to; `keys: true` is for what a
   * program can do too.
   */
  requireSession(options?: { touch?: boolean; pending?: boolean; keys?: boolean }): RequestHandler;
  requireCsrf: RequestHandler;
}

export function createSessionGuard({
  sessions,
  keys,
  secret,
  secondFactorPolicy,
  ready,
  isProduction,
}: SessionGuardOptions): SessionGuard {
  async function byBrowser(req: Request, touch: boolean): Promise<AuthLocals> {
    const token = readCookie(req.headers.cookie, cookieMode(req, isProduction).session);
    const session = token === undefined ? undefined : await sessions.find(token, { touch });
    if (!token || !session) {
      throw new HttpError(401, 'Sign in to continue');
    }
    return { session, with: { browser: { token, csrfToken: csrfTokenFor(secret, token) } } };
  }

  async function byKey(req: Request, res: Response, sent: string): Promise<AuthLocals> {
    const { id, name, session } = await keys.check(req, res, sent);
    return { session, with: { key: { id, name } } };
  }

  const requireCsrf = requireCsrfToken(
    (res) => browserOf(res).csrfToken,
    (req) => cookieMode(req, isProduction).csrf,
  );

  return {
    requireSession({ touch = true, pending: allowed = false, keys: takesKeys = false } = {}) {
      return async (req, res, next) => {
        await ready();
        // A key says who asks, whatever cookies come with it.
        const sent = keyIn(req.get('authorization'));
        if (sent !== undefined && !takesKeys) throw notForKeys();
        const locals = await (sent === undefined ? byBrowser(req, touch) : byKey(req, res, sent));
        const pending = pendingOf(locals.session.account, secondFactorPolicy);
        if (pending !== null && !allowed) {
          throw new HttpError(403, PENDING[pending], [
            { path: pending, message: 'the account cannot do anything else yet' },
          ]);
        }
        (res.locals as Record<string, unknown>)[LOCALS_KEY] = locals;
        next();
      };
    },
    requireCsrf(req, res, next) {
      if ('key' in authOf(res).with) next();
      else requireCsrf(req, res, next);
    },
  };
}
