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
 * - `GET /api/auth/keys`: the keys of its programs (S41); `POST` `{ password, code?, name, role,
 *   days }` makes one, with its secret, once, and `POST /api/auth/keys/:id/revoke` ends one.
 *
 * What gives something asks for the password again: whoever finds a browser open does not take
 * the account with it. The draft can only come from there.
 */
import {
  apiKeyCreateBodySchema,
  confirmBodySchema,
  hasRole,
  passwordBodySchema,
  secondFactorOffBodySchema,
  secondFactorOnBodySchema,
  type ApiKeyCreated,
  type ApiKeyList,
  type RecoveryCodes,
  type SecondFactorDraft,
} from '@centinela/shared';
import express, { Router, type Request } from 'express';
import type { Pool } from 'pg';
import type { Config } from '../config.js';
import { withTransaction } from '../db/sql.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { checkAccountPassword } from './account-password.js';
import {
  accountById,
  endSessions,
  removeSecondFactor,
  writePassword,
  writeRecoveryCodes,
  writeSecondFactor,
  type SignInAccount,
} from './accounts.js';
import { createKey, endKeys, listKeys } from './api-keys.js';
import { recordAudit } from './audit.js';
import { conflict } from './conflicts.js';
import { authOf, needsSecondFactor, originOf, type SessionGuard } from './guard.js';
import { answerRevoked } from './keys-router.js';
import { refusePassword, type PasswordWork } from './password.js';
import { lockedOut, type Refusals } from './refusals.js';
import { createSessionStarter, sessionInfo } from './router.js';
import type { SecondFactors } from './second-factor.js';
import type { SessionStore } from './sessions.js';
import type { SessionStreams } from './streams.js';

const BODY_LIMIT = '8kb';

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
    const passwordOk = await checkAccountPassword(options, account, password);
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

  /** The same, with a code of the second factor for the accounts that have it. */
  async function confirmBoth(
    req: Request,
    signedIn: { id: string; username: string },
    password: string,
    code: string | undefined,
  ): Promise<SignInAccount> {
    const account = await confirm(req, signedIn, password);
    if (account.secondFactor === null) return account;
    if (code === undefined) {
      throw new HttpError(403, 'A code of the second factor is needed', [
        { path: 'code-needed', message: 'send it as "code"' },
      ]);
    }
    const checked = await secondFactors.check(pool, account, code);
    if (checked.ok) return account;
    if (checked.reason === 'code-locked') throw lockedOut(checked.retryAfterMs, checked.reason);
    const answer = new HttpError(403, 'The code is not right', [
      { path: checked.reason, message: 'try with the next one, or with a recovery code' },
    ]);
    return refusals.refuse(req, account.username, answer, { reason: checked.reason });
  }

  router.post('/auth/password', ...own, async (req, res) => {
    const { account: signedIn } = authOf(res).session;
    if (signedIn.origin === 'configuration') {
      throw conflict('configuration', 'its password is in ADMIN_PASSWORD_HASH');
    }
    const { current, password } = validate(passwordBodySchema, req.body, 'body');
    const { id, username } = await confirm(req, signedIn, current);
    refusePassword(password, { username, current });
    const passwordHash = await passwords.hash(password);
    await withTransaction(pool, async (client) => {
      await writePassword(client, id, { passwordHash, temporary: false });
      await recordAudit(client, {
        actor: username,
        action: 'auth.password',
        origin: originOf(req, res),
      });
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
      // Whoever only knew the password could have made one.
      if (!session.account.secondFactor) await endKeys(client, id);
      await recordAudit(client, {
        actor: username,
        action: 'auth.second_factor_on',
        origin: originOf(req, res),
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
    const account = await confirmBoth(req, signedIn, password, code);
    if (account.secondFactor !== null) {
      await withTransaction(pool, async (client) => {
        await removeSecondFactor(client, account.id);
        await recordAudit(client, {
          actor: account.username,
          action: 'auth.second_factor_off',
          origin: originOf(req, res),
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
        origin: originOf(req, res),
      });
    });
    const response: RecoveryCodes = { codes };
    res.json(response);
  });

  /** For an account that has nothing to do first. */
  const settled = [guard.requireSession(), guard.requireCsrf, express.json({ limit: BODY_LIMIT })];

  router.get('/auth/keys', ...settled, async (_req, res) => {
    const response: ApiKeyList = { items: await listKeys(pool, authOf(res).session.account.id) };
    res.json(response);
  });

  router.post('/auth/keys', ...settled, async (req, res) => {
    const { account: signedIn } = authOf(res).session;
    const { password, code, ...wanted } = validate(apiKeyCreateBodySchema, req.body, 'body');
    if (!hasRole(signedIn.role, wanted.role)) {
      throw new HttpError(403, 'Your role does not allow this', [
        { path: 'role', message: 'a key does no more than its account' },
      ]);
    }
    const account = await confirmBoth(req, signedIn, password, code);
    const made: ApiKeyCreated | null = await withTransaction(pool, async (client) => {
      const created = await createKey(client, account, wanted);
      if (created !== null) {
        const { id, name, prefix, role, expiresAt } = created.key;
        await recordAudit(client, {
          actor: account.username,
          action: 'key.create',
          target: id,
          origin: originOf(req, res),
          details: { name, prefix, role, expiresAt },
        });
      }
      return created;
    });
    if (made === null) throw conflict('too-many-keys');
    res.status(201).json(made);
  });

  router.post('/auth/keys/:id/revoke', ...settled, (req, res) =>
    answerRevoked(options, req, res, authOf(res).session.account.id),
  );

  return router;
}
