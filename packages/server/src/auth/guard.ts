/**
 * Session guard for the dashboard API: `requireSession` answers `401` unless the request
 * carries the cookie of a live session, and `403` while its account has something to do before
 * anything else (S32); `requireCsrf` then answers `403` for state-changing requests without
 * the session's CSRF token.
 */
import type { SessionInfo } from '@centinela/shared';
import type { RequestHandler, Response } from 'express';
import type { SecondFactorPolicy } from '../config.js';
import { HttpError } from '../http/problem.js';
import { cookieMode, readCookie } from '../security/cookies.js';
import { csrfTokenFor, requireCsrfToken } from '../security/csrf.js';
import type { Session, SessionAccount, SessionStore } from './sessions.js';

export interface AuthLocals {
  session: Session;
  /** The cookie token (needed to derive the CSRF token and to sign out). */
  token: string;
  csrfToken: string;
}

const LOCALS_KEY = 'auth';

/** The signed-in session of a request that passed `requireSession`. */
export function authOf(res: Response): AuthLocals {
  const locals = (res.locals as Record<string, unknown>)[LOCALS_KEY] as AuthLocals | undefined;
  if (!locals) throw new Error('authOf() used on a route without requireSession');
  return locals;
}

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
   * is for what an account can do before it has done what it has to.
   */
  requireSession(options?: { touch?: boolean; pending?: boolean }): RequestHandler;
  requireCsrf: RequestHandler;
}

export function createSessionGuard({
  sessions,
  secret,
  secondFactorPolicy,
  ready,
  isProduction,
}: SessionGuardOptions): SessionGuard {
  return {
    requireSession({ touch = true, pending: allowed = false } = {}) {
      return async (req, res, next) => {
        await ready();
        const token = readCookie(req.headers.cookie, cookieMode(req, isProduction).session);
        const session = token === undefined ? undefined : await sessions.find(token, { touch });
        if (!token || !session) {
          throw new HttpError(401, 'Sign in to continue');
        }
        const pending = pendingOf(session.account, secondFactorPolicy);
        if (pending !== null && !allowed) {
          throw new HttpError(403, PENDING[pending], [
            { path: pending, message: 'the account cannot do anything else yet' },
          ]);
        }
        const locals: AuthLocals = { session, token, csrfToken: csrfTokenFor(secret, token) };
        (res.locals as Record<string, unknown>)[LOCALS_KEY] = locals;
        next();
      };
    },
    requireCsrf: requireCsrfToken(
      (res) => authOf(res).csrfToken,
      (req) => cookieMode(req, isProduction).csrf,
    ),
  };
}
