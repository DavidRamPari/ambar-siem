/**
 * The first administrator of an installation that has none in its configuration (S43,
 * ARCHITECTURE §12.1):
 *
 * - `GET /api/auth/setup`: whether nobody can enter yet, for the sign-in page, whether somebody
 *   has a passkey and with which provider one can sign in (S40).
 * - `POST /api/auth/setup` `{ code, username, name?, password }`: creates that account and signs
 *   it in. `code` is the one of SETUP_CODE, which the installer shows to whoever runs it:
 *   without it, the first one of the network to open the page would own the installation.
 *
 * Once somebody can enter as an administrator there is nothing here, whatever the code.
 */
import { setupBodySchema, type SetupReason, type SetupState } from '@centinela/shared';
import express, { Router } from 'express';
import type { Pool } from 'pg';
import type { Config } from '../config.js';
import { withTransaction } from '../db/sql.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { safeEqual } from '../security/compare.js';
import { createRateLimiter } from '../security/rate-limit.js';
import { createFirstAdministrator, hasAdministrator } from './accounts.js';
import { recordAudit } from './audit.js';
import { conflict } from './conflicts.js';
import { originOf } from './guard.js';
import { hasPasskeys } from './passkeys.js';
import { refusePassword, type PasswordWork } from './password.js';
import type { Refusals } from './refusals.js';
import { createSessionStarter, sessionInfo } from './router.js';
import type { SessionStore } from './sessions.js';
import type { SessionStreams } from './streams.js';

const BODY_LIMIT = '8kb';

export interface SetupRouterOptions {
  config: Config;
  pool: Pool;
  sessions: SessionStore;
  refusals: Refusals;
  passwords: PasswordWork;
  streams: SessionStreams;
  /** Resolves once the account of the configuration is as the configuration says. */
  ready: () => Promise<void>;
}

function refused(status: number, reason: SetupReason, detail: string, message: string): HttpError {
  return new HttpError(status, detail, [{ path: reason, message }]);
}

export function createSetupRouter(options: SetupRouterOptions): Router {
  const { config, pool, refusals, passwords } = options;
  const { setupCode } = config;
  const router = Router();
  const startSession = createSessionStarter(options);
  /** An administrator who can enter is never the last one to leave, so it is asked until then. */
  let done = setupCode === null;

  async function needed(): Promise<boolean> {
    if (!done) {
      await options.ready();
      done = await hasAdministrator(pool);
    }
    return !done;
  }

  const alreadyDone = () =>
    refused(409, 'setup-done', 'There is an administrator already', 'sign in, or ask them');

  router.get('/auth/setup', async (_req, res) => {
    const response: SetupState = {
      needed: await needed(),
      passkeys: await hasPasskeys(pool),
      provider: config.provider?.name ?? null,
    };
    res.json(response);
  });

  router.post(
    '/auth/setup',
    createRateLimiter(
      config.rateLimits.auth,
      'Too many requests to create the first account; slow down and retry later',
    ),
    express.json({ limit: BODY_LIMIT }),
    async (req, res) => {
      if (setupCode === null || !(await needed())) throw alreadyDone();
      refusals.check(req);
      const { code, username, name, password } = validate(setupBodySchema, req.body, 'body');
      refusals.check(req, username);
      if (!safeEqual(code, setupCode)) {
        const answer = refused(
          403,
          'setup-code',
          'That is not the code of this installation',
          'it is the one of SETUP_CODE',
        );
        return refusals.refuse(req, username, answer, { reason: 'setup-code' });
      }
      refusePassword(password, { username, current: '' });
      const passwordHash = await passwords.hash(password);
      const created = await withTransaction(pool, async (client) => {
        const result = await createFirstAdministrator(client, { username, name, passwordHash });
        if (result?.ok) {
          await recordAudit(client, {
            actor: username,
            action: 'account.create',
            target: result.account.id,
            origin: originOf(req, res),
            details: { username, role: 'admin', first: true },
          });
        }
        return result;
      });
      if (created === null) throw alreadyDone();
      if (!created.ok) throw conflict(created.reason);
      done = true;
      refusals.clear(req, username);
      const session = await startSession(
        req,
        res,
        { id: created.account.id, passwordVersion: 1 },
        'password',
      );
      if (session === undefined) throw new HttpError(401, 'Sign in to continue');
      res.status(201).json(await sessionInfo(pool, session, config.secondFactor));
    },
  );

  return router;
}
