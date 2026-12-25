/**
 * The accounts of the others (S32, ARCHITECTURE §9), for administrators:
 *
 * - `GET /api/accounts`: all of them, those that are disabled last.
 * - `POST /api/accounts` `{ username, name?, role }`: a new one, with a temporary password that
 *   is shown once and that its owner changes when signing in.
 * - `PATCH /api/accounts/:id` `{ name?, role?, disabled? }`: takes effect at once.
 * - `POST /api/accounts/:id/password`: another temporary password.
 * - `POST /api/accounts/:id/second-factor/off`: for whoever lost the phone and the codes.
 */
import {
  accountCreateBodySchema,
  accountUpdateBodySchema,
  uuidParamsSchema,
  type AccountConflict,
  type AccountList,
  type AccountWithPassword,
} from '@centinela/shared';
import { Router } from 'express';
import type { Pool } from 'pg';
import { withTransaction } from '../db/sql.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { clientIp } from '../security/client-ip.js';
import {
  createAccount,
  listAccounts,
  removeSecondFactor,
  updateAccount,
  writePassword,
} from './accounts.js';
import { recordAudit, type JsonValue } from './audit.js';
import { authOf } from './guard.js';
import { conflict } from './own-account-router.js';
import type { PasswordWork } from './password.js';
import { randomCode } from './random-code.js';
import { allow } from './roles.js';
import type { SessionStreams } from './streams.js';

const CONFLICTS: Record<AccountConflict, string> = {
  'username-taken': 'another account has this user name',
  'too-many': 'there are too many accounts',
  'own-account': 'somebody else has to do this to your account',
  configuration: 'this account is of the configuration',
  'second-factor-required': 'the configuration asks for a second factor',
};

function refused(reason: AccountConflict | 'not-found'): HttpError {
  return reason === 'not-found'
    ? new HttpError(404, 'Account not found')
    : conflict(reason, CONFLICTS[reason]);
}

export interface AccountsRouterOptions {
  pool: Pool;
  passwords: PasswordWork;
  streams: SessionStreams;
}

export function createAccountsRouter({ pool, passwords, streams }: AccountsRouterOptions): Router {
  const router = Router();

  router.get('/accounts', allow('admin'), async (_req, res) => {
    const response: AccountList = { items: await listAccounts(pool) };
    res.json(response);
  });

  router.post('/accounts', allow('admin'), async (req, res) => {
    const { username, name, role } = validate(accountCreateBodySchema, req.body, 'body');
    const { username: actor } = authOf(res).session.account;
    const temporaryPassword = randomCode();
    const passwordHash = await passwords.hash(temporaryPassword);
    const created = await withTransaction(pool, async (client) => {
      const result = await createAccount(client, {
        username,
        name,
        role,
        passwordHash,
        createdBy: actor,
      });
      if (result.ok) {
        await recordAudit(client, {
          actor,
          action: 'account.create',
          target: result.account.id,
          ip: clientIp(req),
          details: { username, name, role },
        });
      }
      return result;
    });
    if (!created.ok) throw refused(created.reason);
    const response: AccountWithPassword = { account: created.account, temporaryPassword };
    res.status(201).json(response);
  });

  router.patch('/accounts/:id', allow('admin'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const change = validate(accountUpdateBodySchema, req.body, 'body');
    const by = authOf(res).session.account;
    const updated = await withTransaction(pool, async (client) => {
      const result = await updateAccount(client, id, change, by);
      if (result.ok) {
        const { before, account } = result;
        const details: Record<string, JsonValue> = { username: account.username };
        if (account.name !== before.name) details['name'] = account.name;
        if (account.role !== before.role) {
          details['role'] = account.role;
          details['roleBefore'] = before.role;
        }
        const disabled = account.disabledAt !== null;
        if (disabled !== (before.disabledAt !== null)) details['disabled'] = disabled;
        if (Object.keys(details).length > 1) {
          await recordAudit(client, {
            actor: by.username,
            action: 'account.update',
            target: id,
            ip: clientIp(req),
            details,
          });
        }
      }
      return result;
    });
    if (!updated.ok) throw refused(updated.reason);
    if (updated.account.disabledAt !== null) streams.endAccount(id);
    res.json(updated.account);
  });

  router.post('/accounts/:id/password', allow('admin'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const by = authOf(res).session.account;
    if (id === by.id) throw refused('own-account');
    const temporaryPassword = randomCode();
    const passwordHash = await passwords.hash(temporaryPassword);
    const written = await withTransaction(pool, async (client) => {
      const result = await writePassword(client, id, { passwordHash, temporary: true });
      if (result.ok) {
        await recordAudit(client, {
          actor: by.username,
          action: 'account.password',
          target: id,
          ip: clientIp(req),
          details: { username: result.account.username },
        });
      }
      return result;
    });
    if (!written.ok) throw refused(written.reason);
    streams.endAccount(id);
    const response: AccountWithPassword = { account: written.account, temporaryPassword };
    res.json(response);
  });

  router.post('/accounts/:id/second-factor/off', allow('admin'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const by = authOf(res).session.account;
    // One's own asks for the password and a code.
    if (id === by.id) throw refused('own-account');
    const account = await withTransaction(pool, async (client) => {
      const before = await removeSecondFactor(client, id);
      if (before === undefined) return undefined;
      if (before.secondFactor) {
        await recordAudit(client, {
          actor: by.username,
          action: 'account.second_factor_off',
          target: id,
          ip: clientIp(req),
          details: { username: before.username },
        });
      }
      return { ...before, secondFactor: false };
    });
    if (account === undefined) throw refused('not-found');
    res.json(account);
  });

  return router;
}
