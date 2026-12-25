/**
 * What each person does with their own account (S32, ARCHITECTURE §9), whatever their role:
 *
 * - `POST /api/auth/password` `{ current, password }`: another password. Every session of the
 *   account ends, and this browser gets a new one.
 * - `POST /api/auth/second-factor/draft` `{ password }`: a secret for an authenticator app.
 * - `POST /api/auth/second-factor` `{ draft, code }`: turns it on, or changes the phone, and
 *   gives the recovery codes, once. The other sessions of the account end.
 * - `POST /api/auth/second-factor/off` `{ password, code }`.
 * - `POST /api/auth/recovery-codes` `{ password }`: others, and those of before are no longer good.
 *
 * All but the second ask for the password again: whoever finds a browser open does not take
 * the account with it. The draft can only come from there.
 */
import {
  confirmBodySchema,
  passwordBodySchema,
  secondFactorOffBodySchema,
  secondFactorOnBodySchema,
  type AccountConflict,
  type PasswordProblem,
  type RecoveryCodes,
  type SecondFactorDraft,
} from '@centinela/shared';
import express, { Router, type Request } from 'express';
import type { Pool } from 'pg';
import type { Config } from '../config.js';
import { withTransaction } from '../db/sql.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { clientIp } from '../security/client-ip.js';
import {
  accountById,
  endSessions,
  removeSecondFactor,
  writePassword,
  writeRecoveryCodes,
  writeSecondFactor,
  type SignInAccount,
} from './accounts.js';
import { recordAudit } from './audit.js';
import { authOf, needsSecondFactor, type SessionGuard } from './guard.js';
import { passwordProblem, type PasswordWork } from './password.js';
import { lockedOut, type Refusals } from './refusals.js';
import { createSessionStarter, sessionInfo } from './router.js';
import type { SecondFactors } from './second-factor.js';
import type { SessionStore } from './sessions.js';
import type { SessionStreams } from './streams.js';

const BODY_LIMIT = '8kb';

const PASSWORD_PROBLEMS: Record<PasswordProblem, string> = {
  'too-short': 'it is too short',
  same: 'it is the one that you have',
  'has-username': 'it has your user name in it',
  repeated: 'it repeats the same few characters',
};

export function conflict(reason: AccountConflict, message: string): HttpError {
  return new HttpError(409, 'The account cannot be changed so', [{ path: reason, message }]);
}

export interface OwnAccountRouterOptions {
  config: Config;
  pool: Pool;
  sessions: SessionStore;
  guard: SessionGuard;
  refusals: Refusals;
  passwords: PasswordWork;
  secondFactors: SecondFactors;
  streams: SessionStreams;
}

export function createOwnAccountRouter(options: OwnAccountRouterOptions): Router {
  const { config, pool, guard, refusals, passwords, secondFactors, streams } = options;
  const router = Router();
  const startSession = createSessionStarter(options);
  /** Before the body is read: the session, also while the account has something to do first. */
  const own = [
    guard.requireSession({ pending: true }),
    guard.requireCsrf,
    express.json({ limit: BODY_LIMIT }),
  ];

  /** The account of the request, once `password` is the one it has. */
  async function confirm(
    req: Request,
    { id, username }: { id: string; username: string },
    password: string,
  ): Promise<SignInAccount> {
    refusals.check(req, username);
    const account = await accountById(pool, id);
    const hash = account?.passwordHash ?? config.admin.passwordHash;
    const passwordOk = await passwords.verify(hash, password);
    // Those that were sent with this one may have failed while it was checked.
    refusals.check(req, username);
    if (account !== undefined && passwordOk) {
      refusals.clear(req, username);
      return account;
    }
    const answer = new HttpError(403, 'That is not your password', [
      { path: 'password-wrong', message: 'write the one that you sign in with' },
    ]);
    return refusals.refuse(req, username, answer, { reason: 'confirm' });
  }

  router.post('/auth/password', ...own, async (req, res) => {
    const { account: signedIn } = authOf(res).session;
    if (signedIn.origin === 'configuration') {
      throw conflict('configuration', 'its password is in ADMIN_PASSWORD_HASH');
    }
    const { current, password } = validate(passwordBodySchema, req.body, 'body');
    const { id, username } = await confirm(req, signedIn, current);
    const problem = passwordProblem(password, { username, current });
    if (problem !== undefined) {
      throw new HttpError(400, 'Choose another password', [
        { path: problem, message: PASSWORD_PROBLEMS[problem] },
      ]);
    }
    const passwordHash = await passwords.hash(password);
    await withTransaction(pool, async (client) => {
      await writePassword(client, id, { passwordHash, temporary: false });
      await recordAudit(client, { actor: username, action: 'auth.password', ip: clientIp(req) });
    });
    streams.endAccount(id);
    const account = await accountById(pool, id);
    const session = account && (await startSession(req, res, account));
    if (session === undefined) throw new HttpError(401, 'Sign in to continue');
    res.json(await sessionInfo(pool, session, config.secondFactor));
  });

  router.post('/auth/second-factor/draft', ...own, async (req, res) => {
    const { password } = validate(confirmBodySchema, req.body, 'body');
    const account = await confirm(req, authOf(res).session.account, password);
    const response: SecondFactorDraft = secondFactors.draft(account);
    res.json(response);
  });

  router.post('/auth/second-factor', ...own, async (req, res) => {
    const { session } = authOf(res);
    const { id, username } = session.account;
    const { draft, code } = validate(secondFactorOnBodySchema, req.body, 'body');
    const accepted = secondFactors.accept(id, draft, code);
    if (accepted === undefined) {
      throw new HttpError(400, 'The code is not right', [
        { path: 'code-wrong', message: 'write the one that the app shows now' },
      ]);
    }
    const { codes, hashes } = secondFactors.recoveryCodes(id);
    await withTransaction(pool, async (client) => {
      await writeSecondFactor(client, id, { ...accepted, codes: hashes });
      await endSessions(client, id, session.idHash);
      await recordAudit(client, {
        actor: username,
        action: 'auth.second_factor_on',
        ip: clientIp(req),
      });
    });
    streams.endAccount(id, session.idHash);
    const response: RecoveryCodes = { codes };
    res.json(response);
  });

  router.post('/auth/second-factor/off', ...own, async (req, res) => {
    const { account: signedIn } = authOf(res).session;
    if (needsSecondFactor(config.secondFactor, signedIn.role)) {
      throw conflict('second-factor-required', 'REQUIRE_SECOND_FACTOR asks for it');
    }
    const { password, code } = validate(secondFactorOffBodySchema, req.body, 'body');
    const account = await confirm(req, signedIn, password);
    if (account.secondFactor !== null) {
      const checked = await secondFactors.check(pool, account, code);
      if (!checked.ok) {
        if (checked.reason === 'code-locked') {
          throw lockedOut(checked.retryAfterMs, checked.reason);
        }
        const answer = new HttpError(403, 'The code is not right', [
          { path: checked.reason, message: 'try with the next one, or with a recovery code' },
        ]);
        return refusals.refuse(req, account.username, answer, { reason: checked.reason });
      }
      await withTransaction(pool, async (client) => {
        await removeSecondFactor(client, account.id);
        await recordAudit(client, {
          actor: account.username,
          action: 'auth.second_factor_off',
          ip: clientIp(req),
        });
      });
    }
    res.status(204).end();
  });

  router.post('/auth/recovery-codes', ...own, async (req, res) => {
    const { password } = validate(confirmBodySchema, req.body, 'body');
    const account = await confirm(req, authOf(res).session.account, password);
    if (account.secondFactor === null) throw new HttpError(409, 'The second factor is off');
    const { codes, hashes } = secondFactors.recoveryCodes(account.id);
    await withTransaction(pool, async (client) => {
      await writeRecoveryCodes(client, account.id, hashes);
      await recordAudit(client, {
        actor: account.username,
        action: 'auth.recovery_codes',
        ip: clientIp(req),
      });
    });
    const response: RecoveryCodes = { codes };
    res.json(response);
  });

  return router;
}
