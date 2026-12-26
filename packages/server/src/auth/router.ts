/**
 * `POST /api/auth/login`, `GET /api/auth/me` and `POST /api/auth/logout` (ARCHITECTURE §9).
 *
 * Every `/api/auth/*` request counts against a per-IP rate limit, and a sign-in against a
 * tighter one of its own. Sign-in checks, in order: lockout of the client (refused before any
 * password work) → body → lockout of the client as that account → password (argon2id, a few
 * at once) → the lockout again → code of the second factor. A password is always checked, so a user name that
 * nobody has takes as long as a wrong password, and both have the same answer.
 *
 * There is no session until everything was right. Between the password and the code the server
 * remembers nothing: the dashboard sends the three together (S32-05).
 */
import { loginBodySchema, type SessionInfo, type SignInWay } from '@centinela/shared';
import express, { Router, type Request, type Response } from 'express';
import type { Pool } from 'pg';
import type { Config, SecondFactorPolicy } from '../config.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { clientIp } from '../security/client-ip.js';
import {
  HOST_COOKIES,
  LOCAL_COOKIES,
  clearCookieOptions,
  cookieMode,
  csrfCookieOptions,
  readCookie,
  sessionCookieOptions,
  type CookieMode,
} from '../security/cookies.js';
import { csrfTokenFor } from '../security/csrf.js';
import { createRateLimiter } from '../security/rate-limit.js';
import { checkAccountPassword } from './account-password.js';
import {
  accountForSignIn,
  countRecoveryCodes,
  recordSignIn,
  type SignInAccount,
} from './accounts.js';
import { recordAudit } from './audit.js';
import {
  authOf,
  browserOf,
  needsSecondFactor,
  originOf,
  pendingOf,
  type SessionGuard,
} from './guard.js';
import type { PasswordWork } from './password.js';
import { lockedOut, type Refusals } from './refusals.js';
import type { CodeCheck, SecondFactors } from './second-factor.js';
import type { Session, SessionStore, WithIt } from './sessions.js';
import type { SessionStreams } from './streams.js';

const LOGIN_BODY_LIMIT = '4kb';
/**
 * Session checks allowed for each sign-in allowed. Every page load of the dashboard asks for
 * its session, and all the analysts behind one office address or proxy share the budget:
 * counted with the sign-ins (30 a minute), a few reloads answered "too many requests", and
 * whoever guessed passwords from that address kept the signed-in analysts out as well. These
 * requests guess nothing, since a session token has 256 random bits; they keep a limit
 * because each one reads the database.
 */
const SESSION_CHECKS_PER_SIGN_IN = 10;

export interface AuthRouterOptions {
  config: Config;
  pool: Pool;
  sessions: SessionStore;
  guard: SessionGuard;
  refusals: Refusals;
  passwords: PasswordWork;
  secondFactors: SecondFactors;
  streams: SessionStreams;
  /** Resolves once the account of the configuration is as the configuration says. */
  ready: () => Promise<void>;
}

/** What the dashboard knows of whoever is signed in. */
export async function sessionInfo(
  pool: Pool,
  { account, expiresAt }: Session,
  policy: SecondFactorPolicy,
): Promise<SessionInfo> {
  return {
    id: account.id,
    username: account.username,
    name: account.name,
    role: account.role,
    origin: account.origin,
    secondFactor: account.secondFactor,
    secondFactorRequired: needsSecondFactor(policy, account.role),
    recoveryCodes: account.secondFactor ? await countRecoveryCodes(pool, account.id) : 0,
    pending: pendingOf(account, policy),
    expiresAt: expiresAt.toISOString(),
  };
}

/** Clears the cookies of `mode` that the request carries. */
function clearCookies(req: Request, res: Response, mode: CookieMode): void {
  const sent = req.headers.cookie;
  if (readCookie(sent, mode.session) !== undefined) {
    res.clearCookie(mode.session, clearCookieOptions(true, mode));
  }
  if (readCookie(sent, mode.csrf) !== undefined) {
    res.clearCookie(mode.csrf, clearCookieOptions(false, mode));
  }
}

/**
 * A session for `account` in this browser, with its cookies. The one that the browser had
 * goes, so a token is never kept from before signing in (no session fixation). `withIt` is
 * written with the session, or neither is.
 */
export function createSessionStarter({
  config,
  sessions,
  streams,
}: Pick<AuthRouterOptions, 'config' | 'sessions' | 'streams'>) {
  return async (
    req: Request,
    res: Response,
    account: Pick<SignInAccount, 'id' | 'passwordVersion'>,
    signedInWith: SignInWay,
    withIt?: WithIt<Session>,
  ): Promise<Session | undefined> => {
    const mode = cookieMode(req, config.isProduction);
    const previous = readCookie(req.headers.cookie, mode.session);
    if (previous !== undefined) {
      streams.endSession(sessions.idHash(previous));
      await sessions.delete(previous);
    }
    const started = await sessions.create(
      {
        accountId: account.id,
        passwordVersion: account.passwordVersion,
        ip: clientIp(req),
        userAgent: req.get('user-agent') ?? null,
        signedInWith,
      },
      withIt,
    );
    if (started === undefined) return undefined;
    // Cookies left from the other mode (the same browser on HTTPS and on plain HTTP) go, so
    // the dashboard only ever finds this session's CSRF cookie.
    clearCookies(req, res, mode === HOST_COOKIES ? LOCAL_COOKIES : HOST_COOKIES);
    res.cookie(mode.session, started.token, sessionCookieOptions(config.session.maxAgeMs, mode));
    res.cookie(
      mode.csrf,
      csrfTokenFor(config.sessionSecret, started.token),
      csrfCookieOptions(config.session.maxAgeMs, mode),
    );
    return started.session;
  };
}

const wrong = () => new HttpError(401, 'Wrong user name or password');

export function createAuthRouter(options: AuthRouterOptions): Router {
  const { config, pool, sessions, guard, refusals, secondFactors, streams } = options;
  const router = Router();
  const startSession = createSessionStarter(options);

  const signIns = config.rateLimits.auth;
  // Mounted on the path instead of comparing `req.path`: Express also routes /auth/LOGIN and
  // /auth/login/ to the sign-in, and a mounted limiter matches whatever the route does.
  router.use(
    '/auth/login',
    createRateLimiter(signIns, 'Too many sign-in requests; slow down and retry later'),
  );
  router.use(
    '/auth',
    createRateLimiter(
      { ...signIns, limit: signIns.limit * SESSION_CHECKS_PER_SIGN_IN },
      'Too many session requests; slow down and retry later',
    ),
  );

  router.post('/auth/login', express.json({ limit: LOGIN_BODY_LIMIT }), async (req, res) => {
    await options.ready();
    refusals.check(req);
    const { username, password, code } = validate(loginBodySchema, req.body, 'body');
    refusals.check(req, username);

    const account = await accountForSignIn(pool, username);
    const passwordOk = await checkAccountPassword(options, account, password);
    // Those that were sent with this one may have failed while it was checked.
    refusals.check(req, username);
    if (account === undefined || !passwordOk || account.disabled) {
      const disabled = passwordOk && account?.disabled === true;
      return refusals.refuse(req, username, wrong(), disabled ? { reason: 'disabled' } : {});
    }
    if (account.temporaryUntil !== null && account.temporaryUntil.getTime() < Date.now()) {
      const reason = 'temporary-expired';
      const answer = new HttpError(401, 'The temporary password has expired', [
        { path: reason, message: 'ask an administrator for another one' },
      ]);
      return refusals.refuse(req, username, answer, { reason });
    }

    let used: CodeCheck | undefined;
    if (account.secondFactor !== null) {
      if (code === undefined) {
        throw new HttpError(401, 'A code of the second factor is needed', [
          { path: 'code-needed', message: 'send it as "code"' },
        ]);
      }
      used = await secondFactors.check(pool, account, code);
      if (!used.ok) {
        if (used.reason === 'code-locked') throw lockedOut(used.retryAfterMs, used.reason);
        const answer = new HttpError(401, 'The code is not right', [
          { path: used.reason, message: 'try with the next one, or with a recovery code' },
        ]);
        return refusals.refuse(req, username, answer, { reason: used.reason });
      }
    }

    refusals.clear(req, username);
    const session = await startSession(req, res, account, 'password', async (client, made) => {
      await recordSignIn(client, account.id);
      await recordAudit(client, {
        actor: made.account.username,
        action: 'auth.login',
        origin: originOf(req, res),
        details: used?.ok && used.with === 'recovery-code' ? { recoveryCodesLeft: used.left } : {},
      });
    });
    if (session === undefined) throw wrong();
    res.json(await sessionInfo(pool, session, config.secondFactor));
  });

  // Checking the session is not activity: the dashboard polls this to notice expiry.
  const readSession = guard.requireSession({ touch: false, pending: true });
  router.get('/auth/me', readSession, async (req, res) => {
    const { session } = authOf(res);
    const { csrfToken } = browserOf(res);
    const mode = cookieMode(req, config.isProduction);
    const remainingMs = Math.max(0, session.expiresAt.getTime() - Date.now());
    // Re-issue the CSRF cookie in case the browser lost it.
    res.cookie(mode.csrf, csrfToken, csrfCookieOptions(remainingMs, mode));
    res.json(await sessionInfo(pool, session, config.secondFactor));
  });

  router.post(
    '/auth/logout',
    guard.requireSession({ pending: true }),
    guard.requireCsrf,
    async (req, res) => {
      const { session } = authOf(res);
      await sessions.delete(browserOf(res).token, (client) =>
        recordAudit(client, {
          actor: session.account.username,
          action: 'auth.logout',
          origin: originOf(req, res),
        }),
      );
      streams.endSession(session.idHash);
      const mode = cookieMode(req, config.isProduction);
      res.clearCookie(mode.session, clearCookieOptions(true, mode));
      res.clearCookie(mode.csrf, clearCookieOptions(false, mode));
      res.status(204).end();
    },
  );

  return router;
}
