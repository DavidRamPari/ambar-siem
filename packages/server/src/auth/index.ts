/**
 * Authentication for the HTTP layer (session S6), built once per app by `createApp`: accounts
 * and their second factor (S32), session store and guard, CSRF check, login lockout,
 * session-bound live streams, passkeys and the provider of the organization (S40), the keys of
 * programs (S41), the ingest token verifier, and the
 * `/auth`, `/accounts`, `/keys`, `/tokens` and `/audit` routers.
 */
import { createHmac } from 'node:crypto';
import { Router, type RequestHandler } from 'express';
import type { Pool } from 'pg';
import { ConfigError, type Config } from '../config.js';
import type { Logger } from '../logger.js';
import type { Records } from '../records/index.js';
import { createAccountsRouter } from './accounts-router.js';
import { retireConfigurationAccount, writeConfigurationAccount } from './accounts.js';
import { createAdminRouter } from './admin-router.js';
import { workingAmong } from './api-keys.js';
import { createChallenges } from './challenges.js';
import { createConfirmations } from './confirm.js';
import { authOf, createSessionGuard, type SessionGuard } from './guard.js';
import { createIngestTokenVerifier, type IngestCredential } from './ingest-tokens.js';
import { createKeyCheck } from './key-check.js';
import { createKeysRouter } from './keys-router.js';
import { createSignInLockout } from './lockout.js';
import { createOwnAccountRouter } from './own-account-router.js';
import { createPasskeysRouter } from './passkeys-router.js';
import { createPasswordWork } from './password.js';
import { createNoProviderRouter, createProviderRouter } from './provider-router.js';
import { createProvider } from './provider.js';
import { createRefusals } from './refusals.js';
import { createAuthRouter } from './router.js';
import { createSecondFactors } from './second-factor.js';
import { createSessionsRouter } from './sessions-router.js';
import { createSessionStore, type SessionStore } from './sessions.js';
import { createSetupRouter } from './setup-router.js';
import { createSessionStreams, type SessionStreams } from './streams.js';

export interface Auth extends SessionGuard {
  sessions: SessionStore;
  streams: SessionStreams;
  /**
   * Bearer token check for `POST /api/ingest` (environment token or an active stored
   * token): the credential with its scope, or null.
   */
  verifyIngestToken: (token: string) => Promise<IngestCredential | null>;
  /**
   * Leaves the account of the configuration as the configuration says, once. The guard and the
   * sign-in wait for it; `index.ts` asks for it first, to say at the start what is wrong.
   */
  ready: () => Promise<void>;
  /** `/auth/login` and `/auth/setup` (public), `/auth/me`, `/auth/logout`, and one's own account. */
  authRouter: Router;
  /**
   * `/accounts`, `/keys`, `/tokens` and `/audit`; mount behind `requireSession` and
   * `requireCsrf`.
   */
  adminRouter: Router;
  /** Ties a `GET /stream` response to its session: a handler of that route, after the guard. */
  trackStreams: RequestHandler;
}

export function sessionStoreFor(config: Config, pool: Pool): SessionStore {
  return createSessionStore({
    pool,
    secret: config.sessionSecret,
    idleMs: config.session.idleMs,
    maxAgeMs: config.session.maxAgeMs,
  });
}

/** Says when ADMIN_PASSWORD_HASH is another one than last time, without giving it away. */
function configurationMark(sessionSecret: string, passwordHash: string): Buffer {
  return createHmac('sha256', sessionSecret)
    .update(`configuration-account:${passwordHash}`, 'utf8')
    .digest();
}

/** Resolves once it was done; after a failure (no database yet) the next call tries again. */
export function configurationAccountWriter(config: Config, pool: Pool): () => Promise<void> {
  const { admin, sessionSecret, previous } = config;
  const write =
    admin === null
      ? () => retireConfigurationAccount(pool).then(() => true)
      : () =>
          writeConfigurationAccount(pool, {
            username: admin.username,
            mark: configurationMark(sessionSecret, admin.passwordHash),
            // While the secret changes, the one before says that the password is the same.
            markBefore:
              previous.sessionSecret === null
                ? null
                : configurationMark(previous.sessionSecret, admin.passwordHash),
          });
  let done: Promise<void> | undefined;
  return () => {
    done ??= write().then(
      (written) => {
        if (written) return;
        throw new ConfigError(['ADMIN_USERNAME: an account of the dashboard has this name']);
      },
      (err: unknown) => {
        done = undefined;
        throw err;
      },
    );
    return done;
  };
}

export function createAuth({
  config,
  pool,
  records,
  logger,
}: {
  config: Config;
  pool: Pool;
  records: Records;
  logger: Logger;
}): Auth {
  const ready = configurationAccountWriter(config, pool);
  const sessions = sessionStoreFor(config, pool);
  const guard = createSessionGuard({
    sessions,
    keys: createKeyCheck(pool, config.rateLimits),
    secret: config.sessionSecret,
    secondFactorPolicy: config.secondFactor,
    ready,
    isProduction: config.isProduction,
  });
  const streams = createSessionStreams(
    (res) => {
      const { session, with: sent } = authOf(res);
      return { ...session, isKey: 'key' in sent };
    },
    {
      stillOpen: async (owners) => {
        const hashes = (isKey: boolean) =>
          owners.filter((owner) => owner.isKey === isKey).map(({ idHash }) => idHash);
        return [
          ...(await sessions.openAmong(hashes(false))),
          ...(await workingAmong(pool, hashes(true))),
        ];
      },
    },
  );
  const refusals = createRefusals({ pool, lockout: createSignInLockout(config.login) });
  const passwords = createPasswordWork();
  const secondFactors = createSecondFactors({
    sessionSecret: config.sessionSecret,
    limits: { max: config.login.maxFailures, lockMs: config.login.lockoutMs },
  });
  const parts = {
    config,
    pool,
    sessions,
    guard,
    refusals,
    passwords,
    secondFactors,
    streams,
    ready,
  };
  const confirmations = createConfirmations(parts);
  const challenges = createChallenges(config);
  const authRouter = Router();
  // The first one has the limits of all of them.
  authRouter.use(createAuthRouter(parts));
  authRouter.use(createSetupRouter(parts));
  authRouter.use(createPasskeysRouter({ ...parts, confirmations, challenges }));
  authRouter.use(createOwnAccountRouter({ ...parts, confirmations }));
  authRouter.use(createSessionsRouter(parts));
  authRouter.use(
    config.provider === null
      ? createNoProviderRouter(parts)
      : createProviderRouter({
          ...parts,
          confirmations,
          logger,
          issuer: config.provider.issuer,
          provider: createProvider({
            settings: config.provider,
            isProduction: config.isProduction,
          }),
        }),
  );
  const adminRouter = Router();
  adminRouter.use(createAccountsRouter(parts));
  adminRouter.use(createKeysRouter({ pool, streams }));
  adminRouter.use(createAdminRouter({ pool, records }));
  return {
    ...guard,
    ready,
    sessions,
    streams,
    verifyIngestToken: createIngestTokenVerifier(pool, config.ingestToken, config.syslog.token),
    authRouter,
    adminRouter,
    trackStreams: streams.track,
  };
}
