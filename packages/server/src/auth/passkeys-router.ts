/**
 * To sign in with a passkey, and those of one's own account (S40, ARCHITECTURE §12.3):
 *
 * - `POST /api/auth/login/passkey/challenge`: what to sign.
 * - `POST /api/auth/login/passkey` `{ credentialId, clientData, authenticatorData, signature }`:
 *   signs in. The device asked for a finger, a face or a PIN, so there is no password nor code.
 * - `GET /api/auth/passkeys`, `POST /api/auth/passkeys/draft` `{ password, code? }`: what a browser
 *   needs to make one, `POST /api/auth/passkeys`: keeps it, `DELETE /api/auth/passkeys/:id`.
 *
 * The draft asks for the password, and for a code when there is a second factor, because a passkey
 * opens the account without them.
 */
import {
  passkeyCreateBodySchema,
  passkeyDraftBodySchema,
  passkeyLoginBodySchema,
  uuidParamsSchema,
  type Passkey,
  type PasskeyChallenge,
  type PasskeyDraft,
  type PasskeyList,
  type SignInReason,
} from '@centinela/shared';
import express, { Router } from 'express';
import { withTransaction } from '../db/sql.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { accountById, recordSignIn, type SignInAccount } from './accounts.js';
import { recordAudit } from './audit.js';
import type { Challenge, Challenges } from './challenges.js';
import { conflict } from './conflicts.js';
import type { Confirmations } from './confirm.js';
import { authOf, originOf } from './guard.js';
import {
  createPasskey,
  credentialsOf,
  findPasskey,
  listPasskeys,
  recordPasskeyUse,
  removePasskey,
} from './passkeys.js';
import { createSessionStarter, sessionInfo, type AuthRouterOptions } from './router.js';
import { checkPasskey, readClientData, readNewPasskey, type ClientData } from './webauthn.js';

const BODY_LIMIT = '32kb';
const SIGN_IN = 'sign-in';
/** For one account, with the password that was asked for. */
const newOf = ({ id, passwordVersion }: Pick<SignInAccount, 'id' | 'passwordVersion'>) =>
  `new-passkey:${id}:${passwordVersion}`;

export interface PasskeysRouterOptions extends AuthRouterOptions {
  challenges: Challenges;
  confirmations: Confirmations;
}

const DETAILS: Record<Extract<SignInReason, `passkey-${string}`>, [string, string]> = {
  'passkey-unknown': ['That passkey opens no account here', 'it was removed, or never added'],
  'passkey-late': ['That took too long', 'ask for another challenge and sign it'],
  'passkey-wrong': ['That passkey could not be checked', 'what it says is not right'],
  'passkey-copied': ['That passkey has been copied', 'it has signed fewer times than it had'],
};
type PasskeyReason = keyof typeof DETAILS;

function refusal(status: number, reason: PasskeyReason): HttpError {
  const [detail, message] = DETAILS[reason];
  return new HttpError(status, detail, [{ path: reason, message }]);
}

const bytes = (text: string): Buffer => Buffer.from(text, 'base64url');

export function createPasskeysRouter(options: PasskeysRouterOptions): Router {
  const { config, pool, guard, refusals, challenges, confirmations } = options;
  const router = Router();
  const startSession = createSessionStarter(options);

  /** What the page said to the passkey, with a challenge of here that is still good. */
  function readAnswer(
    clientData: Buffer,
    type: 'webauthn.create' | 'webauthn.get',
    purpose: string,
    status: number,
  ): { client: ClientData; challenge: Challenge } {
    const client = readClientData(clientData, type);
    if (client === undefined) throw refusal(status, 'passkey-wrong');
    const challenge = challenges.read(client.challenge, purpose);
    if (challenge === undefined) throw refusal(status, 'passkey-late');
    return { client, challenge };
  }

  router.post('/auth/login/passkey/challenge', (_req, res) => {
    const response: PasskeyChallenge = { challenge: challenges.issue(SIGN_IN) };
    res.json(response);
  });

  router.post('/auth/login/passkey', express.json({ limit: BODY_LIMIT }), async (req, res) => {
    await options.ready();
    refusals.check(req);
    const body = validate(passkeyLoginBodySchema, req.body, 'body');
    const said = {
      clientData: bytes(body.clientData),
      authenticatorData: bytes(body.authenticatorData),
      signature: bytes(body.signature),
    };
    const { client, challenge } = readAnswer(said.clientData, 'webauthn.get', SIGN_IN, 401);
    const passkey = await findPasskey(pool, bytes(body.credentialId));
    if (passkey === undefined || passkey.account.disabled) {
      const reason = passkey === undefined ? 'passkey-unknown' : 'disabled';
      const username = passkey?.account.username ?? null;
      return refusals.refuse(req, username, refusal(401, 'passkey-unknown'), { reason });
    }
    const { account, name } = passkey;
    const refuse = (reason: PasskeyReason) =>
      refusals.refuse(req, account.username, refusal(401, reason), { reason, passkey: name });
    const checked = checkPasskey(passkey, client, said);
    if (!checked.ok) return refuse(`passkey-${checked.reason}`);

    if (!(await challenges.spend(pool, challenge))) return refuse('passkey-late');
    if (!(await recordPasskeyUse(pool, passkey.id, checked.signCount))) {
      return refuse('passkey-wrong');
    }

    const session = await startSession(req, res, account, 'passkey', async (tx) => {
      await recordSignIn(tx, account.id);
      await recordAudit(tx, {
        actor: account.username,
        action: 'auth.login',
        origin: originOf(req, res),
        details: { passkey: name },
      });
    });
    // Disabled, or with another password, since it was looked for.
    if (session === undefined) throw refusal(401, 'passkey-unknown');
    refusals.clear(req, account.username);
    res.json(await sessionInfo(pool, session, config.secondFactor));
  });

  const own = [guard.requireSession(), guard.requireCsrf, express.json({ limit: BODY_LIMIT })];

  router.get('/auth/passkeys', ...own, async (_req, res) => {
    const { id } = authOf(res).session.account;
    const response: PasskeyList = { items: await listPasskeys(pool, id) };
    res.json(response);
  });

  router.post('/auth/passkeys/draft', ...own, async (req, res) => {
    const { password, code } = validate(passkeyDraftBodySchema, req.body, 'body');
    const { account: signedIn } = authOf(res).session;
    const account = await confirmations.confirmBoth(req, signedIn, password, code);
    const { id, username } = account;
    const response: PasskeyDraft = {
      challenge: challenges.issue(newOf(account)),
      user: {
        // What the passkey says of whose it is, to whoever has it: nothing of the person.
        id: Buffer.from(id, 'utf8').toString('base64url'),
        name: username,
        displayName: signedIn.name === '' ? username : signedIn.name,
      },
      exclude: (await credentialsOf(pool, id)).map((credential) =>
        credential.toString('base64url'),
      ),
    };
    res.json(response);
  });

  router.post('/auth/passkeys', ...own, async (req, res) => {
    const { name, algorithm, ...body } = validate(passkeyCreateBodySchema, req.body, 'body');
    const account = await accountById(pool, authOf(res).session.account.id);
    if (account === undefined) throw new HttpError(401, 'Sign in to continue');
    const { client, challenge } = readAnswer(
      bytes(body.clientData),
      'webauthn.create',
      newOf(account),
      400,
    );
    const made = readNewPasskey(client, {
      credentialId: bytes(body.credentialId),
      authenticatorData: bytes(body.authenticatorData),
      publicKey: bytes(body.publicKey),
      algorithm,
    });
    if (made === undefined) throw refusal(400, 'passkey-wrong');
    if (!(await challenges.spend(pool, challenge))) throw refusal(400, 'passkey-late');
    const passkey: Passkey = await withTransaction(pool, async (tx) => {
      const created = await createPasskey(tx, account, name, made);
      if (!created.ok) throw conflict(created.reason);
      const { id, origin, synced } = created.passkey;
      await recordAudit(tx, {
        actor: account.username,
        action: 'auth.passkey_add',
        target: id,
        origin: originOf(req, res),
        details: { name, address: origin, synced },
      });
      return created.passkey;
    });
    res.status(201).json(passkey);
  });

  router.delete('/auth/passkeys/:id', ...own, async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const { account } = authOf(res).session;
    const removed = await withTransaction(pool, async (tx) => {
      const name = await removePasskey(tx, id, account.id);
      if (name === undefined) return false;
      await recordAudit(tx, {
        actor: account.username,
        action: 'auth.passkey_remove',
        target: id,
        origin: originOf(req, res),
        details: { name },
      });
      return true;
    });
    if (!removed) throw new HttpError(404, 'Passkey not found');
    res.status(204).end();
  });

  return router;
}
