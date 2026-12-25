/**
 * Signing in with the provider of the organization (S40, ARCHITECTURE §12.4):
 *
 * - `GET /api/auth/login/provider?next=`: a page that the browser goes to, and which sends it on.
 * - `GET /api/auth/login/provider/return`: where the provider sends it back. It leaves the browser
 *   signed in, asking for the code of the second factor, or in the sign-in page with the reason.
 * - `POST /api/auth/login/provider/code` `{ code }`: the second factor of the account.
 * - `GET /api/auth/provider`: with whom one's own account opens; `POST /api/auth/provider/link`
 *   `{ password, code? }`: where to go to connect it; `DELETE /api/auth/provider`.
 *
 * The server keeps nothing of whoever is on the way. What it has to remember goes in a cookie of
 * the browser that began, sealed and for ten minutes: nobody can end in their browser what began
 * in another one.
 */
import {
  providerCodeBodySchema,
  providerLinkBodySchema,
  type OwnProvider,
  type ProviderLink,
  type ProviderProblem,
} from '@centinela/shared';
import express, { Router, type CookieOptions, type Request, type Response } from 'express';
import { z } from 'zod';
import { withTransaction } from '../db/sql.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import type { Logger } from '../logger.js';
import { safeEqual } from '../security/compare.js';
import { cookieMode, readCookie } from '../security/cookies.js';
import { deriveKey, seal, unseal } from '../security/seal.js';
import { accountById, recordSignIn, type SignInAccount } from './accounts.js';
import { recordAudit } from './audit.js';
import type { Confirmations } from './confirm.js';
import { authOf, originOf } from './guard.js';
import {
  accountOf,
  linkIdentity,
  linkedTo,
  recordIdentityUse,
  unlinkIdentity,
} from './identities.js';
import { ProviderError, journeySchema, type Identity, type Provider } from './provider.js';
import { lockedOut } from './refusals.js';
import { createSessionStarter, sessionInfo, type AuthRouterOptions } from './router.js';

const BODY_LIMIT = '8kb';
const ON_THE_WAY_MS = 10 * 60_000;
const OWNER = 'centinela:provider:v1';

const memorySchema = z.object({
  until: z.number(),
  of: z.discriminatedUnion('what', [
    /** To sign in, and then go to `next`. */
    journeySchema.extend({ what: z.literal('sign-in'), next: z.string() }),
    /** To connect the account whose password was just asked for, in this session. */
    journeySchema.extend({
      what: z.literal('link'),
      account: z.string(),
      passwordVersion: z.number(),
      session: z.string(),
    }),
    /** It was somebody, and their code is missing. */
    z.object({
      what: z.literal('code'),
      account: z.string(),
      passwordVersion: z.number(),
      shownAs: z.string(),
    }),
  ]),
});
type Memory = z.infer<typeof memorySchema>['of'];

/** A page of the dashboard, and never of another place. */
const PAGE = /^\/(?![/\\])[\x21-\x7e]{0,1000}$/;
const pageOr = (home: string, asked: unknown): string =>
  typeof asked === 'string' && PAGE.test(asked) ? asked : home;

export interface ProviderRouterOptions extends AuthRouterOptions {
  provider: Provider;
  issuer: string;
  confirmations: Confirmations;
  logger: Logger;
}

/** Where there is no provider in the configuration: each of its routes says that there is none. */
export function createNoProviderRouter({ guard }: Pick<AuthRouterOptions, 'guard'>): Router {
  const router = Router();
  const own = [guard.requireSession(), guard.requireCsrf];
  const none = (): never => {
    throw new HttpError(404, 'There is no provider to sign in with', [
      { path: 'SIGN_IN_ISSUER', message: 'is not in the configuration' },
    ]);
  };
  router.get('/auth/login/provider', none);
  router.get('/auth/login/provider/return', none);
  router.post('/auth/login/provider/code', none);
  router.get('/auth/provider', ...own, (_req, res) => {
    const response: OwnProvider = { provider: null };
    res.json(response);
  });
  router.post('/auth/provider/link', ...own, none);
  router.delete('/auth/provider', ...own, none);
  return router;
}

export function createProviderRouter(options: ProviderRouterOptions): Router {
  const { config, pool, sessions, guard, refusals, secondFactors, provider, issuer, logger } =
    options;
  const router = Router();
  const startSession = createSessionStarter(options);
  const key = deriveKey(config.sessionSecret, OWNER);

  // ---- the cookie of whoever is on the way --------------------------------------------------

  function cookie(req: Request): { name: string; options: CookieOptions } {
    const { secure } = cookieMode(req, config.isProduction);
    return {
      name: secure ? '__Host-centinela-provider' : 'centinela-local-provider',
      // `lax`, because the provider is the one that sends the browser back.
      options: { httpOnly: true, secure, sameSite: 'lax', path: '/' },
    };
  }
  function remember(req: Request, res: Response, of: Memory): void {
    const { name, options } = cookie(req);
    const text = JSON.stringify({ until: Date.now() + ON_THE_WAY_MS, of });
    const value = seal(key, text, OWNER).toString('base64url');
    res.cookie(name, value, { ...options, maxAge: ON_THE_WAY_MS });
  }
  function forget(req: Request, res: Response): void {
    const { name, options } = cookie(req);
    res.clearCookie(name, options);
  }
  function remembered(req: Request): Memory | undefined {
    const value = readCookie(req.headers.cookie, cookie(req).name);
    const text = value && unseal(key, Buffer.from(value, 'base64url'), OWNER);
    if (!text) return undefined;
    // One of another version of Ámbar may be written in another way.
    const { data: memory } = memorySchema.safeParse(JSON.parse(text));
    return memory === undefined || memory.until < Date.now() ? undefined : memory.of;
  }

  // ---- signing in ---------------------------------------------------------------------------

  /** The account as it was when it was found: not disabled since, nor with another password. */
  async function stillGood(id: string, passwordVersion?: number) {
    const account = await accountById(pool, id);
    const good =
      account !== undefined &&
      !account.disabled &&
      (passwordVersion ?? account.passwordVersion) === account.passwordVersion;
    return good ? account : undefined;
  }

  const enter = (req: Request, res: Response, account: SignInAccount, shownAs: string) =>
    startSession(req, res, account, 'provider', async (tx) => {
      await recordSignIn(tx, account.id);
      await recordIdentityUse(tx, account.id, shownAs);
      await recordAudit(tx, {
        actor: account.username,
        action: 'auth.login',
        origin: originOf(req, res),
        details: { provider: provider.name, as: shownAs },
      });
    });

  router.get('/auth/login/provider', async (req, res) => {
    const next = pageOr('/', req.query['next']);
    try {
      const { url, journey } = await provider.begin();
      remember(req, res, { what: 'sign-in', next, ...journey });
      res.redirect(303, url);
    } catch (error) {
      leaveWith(res, '/login', failure(error), next);
    }
  });

  /** Leaves the browser in a page of the dashboard, which says what happened. */
  function leaveWith(res: Response, page: string, problem: ProviderProblem, next?: string): void {
    const query = new URLSearchParams({ problem });
    if (next !== undefined && next !== '/') query.set('next', next);
    res.redirect(303, `${page}?${query.toString()}`);
  }

  function failure(error: unknown): ProviderProblem {
    if (!(error instanceof ProviderError)) throw error;
    logger.warn({ provider: provider.name, reason: error.message }, 'the provider did not help');
    return 'failed';
  }

  router.get('/auth/login/provider/return', async (req, res) => {
    const memory = remembered(req);
    forget(req, res);
    if (memory === undefined || memory.what === 'code') return leaveWith(res, '/login', 'late');
    const page = memory.what === 'link' ? '/account' : '/login';
    const next = memory.what === 'link' ? undefined : memory.next;
    const { state, code, error } = req.query;
    if (typeof state !== 'string' || !safeEqual(state, memory.state)) {
      return leaveWith(res, page, 'late', next);
    }
    if (typeof error === 'string') {
      const said = /^[a-z_]{1,60}$/.test(error) ? error : 'something else';
      logger.info({ provider: provider.name, said }, 'nobody came back from the provider');
      return leaveWith(res, page, error === 'access_denied' ? 'cancelled' : 'failed', next);
    }
    if (typeof code !== 'string' || code === '') return leaveWith(res, page, 'failed', next);
    let identity: Identity;
    try {
      identity = await provider.finish(code, memory);
    } catch (reason) {
      return leaveWith(res, page, failure(reason), next);
    }
    if (memory.what === 'link') return link(req, res, memory, identity);
    return signIn(req, res, memory.next, identity);
  });

  async function signIn(req: Request, res: Response, next: string, identity: Identity) {
    const found = await accountOf(pool, identity);
    const account = found === undefined ? undefined : await stillGood(found);
    try {
      refusals.check(req);
      if (account === undefined) {
        const username = found === undefined ? null : (await accountById(pool, found))?.username;
        await refusals.refuse(req, username ?? null, new HttpError(401, 'No account'), {
          reason: found === undefined ? 'provider-unlinked' : 'disabled',
          provider: provider.name,
          as: identity.shownAs,
        });
        return;
      }
    } catch (error) {
      if (!(error instanceof HttpError)) throw error;
      return leaveWith(res, '/login', error.status === 429 ? 'wait' : 'unlinked', next);
    }
    const { id, passwordVersion, secondFactor } = account;
    if (secondFactor !== null && !provider.asksSecondFactor) {
      remember(req, res, { what: 'code', account: id, passwordVersion, shownAs: identity.shownAs });
      const query = new URLSearchParams({ step: 'code', ...(next === '/' ? {} : { next }) });
      return res.redirect(303, `/login?${query.toString()}`);
    }
    const session = await enter(req, res, account, identity.shownAs);
    if (session === undefined) return leaveWith(res, '/login', 'unlinked', next);
    res.redirect(303, next);
  }

  router.post(
    '/auth/login/provider/code',
    express.json({ limit: BODY_LIMIT }),
    async (req, res) => {
      await options.ready();
      refusals.check(req);
      const { code } = validate(providerCodeBodySchema, req.body, 'body');
      const memory = remembered(req);
      const account =
        memory?.what === 'code'
          ? await stillGood(memory.account, memory.passwordVersion)
          : undefined;
      if (memory?.what !== 'code' || account === undefined) {
        forget(req, res);
        throw new HttpError(401, 'That took too long', [
          { path: 'provider-late', message: 'begin again with the provider' },
        ]);
      }
      const { username } = account;
      refusals.check(req, username);
      if (account.secondFactor !== null) {
        const checked = await secondFactors.check(pool, account, code);
        if (!checked.ok) {
          if (checked.reason === 'code-locked') {
            throw lockedOut(checked.retryAfterMs, checked.reason);
          }
          const answer = new HttpError(401, 'The code is not right', [
            { path: checked.reason, message: 'try with the next one, or with a recovery code' },
          ]);
          return refusals.refuse(req, username, answer, { reason: checked.reason });
        }
      }
      refusals.clear(req, username);
      forget(req, res);
      const session = await enter(req, res, account, memory.shownAs);
      if (session === undefined) throw new HttpError(401, 'Sign in to continue');
      res.json(await sessionInfo(pool, session, config.secondFactor));
    },
  );

  // ---- one's own account ----------------------------------------------------------------------

  const own = [guard.requireSession(), guard.requireCsrf, express.json({ limit: BODY_LIMIT })];

  router.get('/auth/provider', ...own, async (_req, res) => {
    const { id } = authOf(res).session.account;
    const response: OwnProvider = {
      provider: { name: provider.name, linked: await linkedTo(pool, id, issuer) },
    };
    res.json(response);
  });

  router.post('/auth/provider/link', ...own, async (req, res) => {
    const { password, code } = validate(providerLinkBodySchema, req.body, 'body');
    const { account: signedIn, idHash } = authOf(res).session;
    const account = await options.confirmations.confirmBoth(req, signedIn, password, code);
    let url: string;
    try {
      const begun = await provider.begin();
      ({ url } = begun);
      remember(req, res, {
        what: 'link',
        account: account.id,
        passwordVersion: account.passwordVersion,
        session: idHash.toString('base64url'),
        ...begun.journey,
      });
    } catch (error) {
      failure(error);
      throw new HttpError(502, `${provider.name} does not answer as expected`);
    }
    const response: ProviderLink = { url };
    res.json(response);
  });

  async function link(
    req: Request,
    res: Response,
    memory: Extract<Memory, { what: 'link' }>,
    identity: Identity,
  ) {
    const account = await stillGood(memory.account, memory.passwordVersion);
    // The cookie of the session does not come from another page, so it is asked by what it was.
    const open = await sessions.isOpen(memory.account, Buffer.from(memory.session, 'base64url'));
    if (account === undefined || !open) return leaveWith(res, '/account', 'late');
    const linked = await withTransaction(pool, async (tx) => {
      if (!(await linkIdentity(tx, account, identity))) return false;
      await recordAudit(tx, {
        actor: account.username,
        action: 'auth.provider_link',
        origin: originOf(req, res),
        details: { provider: provider.name, as: identity.shownAs },
      });
      return true;
    });
    if (!linked) return leaveWith(res, '/account', 'taken');
    res.redirect(303, '/account');
  }

  router.delete('/auth/provider', ...own, async (req, res) => {
    const { account } = authOf(res).session;
    const removed = await withTransaction(pool, async (tx) => {
      const shownAs = await unlinkIdentity(tx, account.id);
      if (shownAs === undefined) return false;
      await recordAudit(tx, {
        actor: account.username,
        action: 'auth.provider_unlink',
        origin: originOf(req, res),
        details: { provider: provider.name, as: shownAs },
      });
      return true;
    });
    if (!removed) throw new HttpError(404, 'This account is not connected');
    res.status(204).end();
  });

  return router;
}
