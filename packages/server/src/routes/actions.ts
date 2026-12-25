/**
 * What can be asked for in a case (S36, ARCHITECTURE §7.6 and §9): the programs of the
 * organization that a signed webhook tells to do something. As with the notifications, the
 * address is only ever written, and no answer, log line or row of the audit log has it.
 */
import {
  MAX_ACTIONS,
  actionCreateBodySchema,
  actionUpdateBodySchema,
  uuidParamsSchema,
  type ActionConflict,
  type ActionCreated,
  type ActionList,
} from '@centinela/shared';
import { Router } from 'express';
import type { Pool, PoolClient } from 'pg';
import { v7 as uuidv7 } from 'uuid';
import { recordAudit } from '../auth/audit.js';
import { authOf } from '../auth/guard.js';
import { allow } from '../auth/roles.js';
import { withTransaction } from '../db/sql.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { newSigningSecret } from '../notify/webhook.js';
import {
  countActions,
  deleteAction,
  getAction,
  insertAction,
  isActionNameTaken,
  listActions,
  updateAction,
  type StoredAction,
  type WrittenAction,
} from '../response/store.js';
import { clientIp } from '../security/client-ip.js';

const conflict = (reason: ActionConflict, message: string) =>
  new HttpError(409, 'The action cannot be so', [{ path: reason, message }]);
const notFound = () => new HttpError(404, 'Action not found');

/** What the audit log keeps of an action: what everybody sees of it. */
const detailsOf = ({
  description,
  target,
  approvers,
  host,
}: Omit<WrittenAction, 'credentials'>) => ({
  description,
  target,
  approvers,
  host,
});

export function createActionsRouter({
  pool,
  responder,
}: Pick<AppDeps, 'pool' | 'responder'>): Router {
  const router = Router();
  const testing = new Set<string>();

  async function find(db: Pool | PoolClient, id: string): Promise<StoredAction> {
    const found = await getAction(db, id);
    if (found === undefined) throw notFound();
    return found;
  }

  /** One at a time, so that the names and how many there are do not change meanwhile. */
  const inTurn = (client: PoolClient) =>
    client.query(`SELECT pg_advisory_xact_lock(hashtext('centinela.actions'))`);

  router.get('/actions', allow('viewer'), async (_req, res) => {
    const response: ActionList = { items: (await listActions(pool)).map(({ shown }) => shown) };
    res.json(response);
  });

  router.post('/actions', allow('admin'), async (req, res) => {
    const { credentials, ...body } = validate(actionCreateBodySchema, req.body, 'body');
    const id = uuidv7();
    const signingSecret = newSigningSecret();
    const action = await withTransaction(pool, async (client) => {
      await inTurn(client);
      if ((await countActions(client)) >= MAX_ACTIONS) {
        throw conflict('too-many', `at most ${MAX_ACTIONS}`);
      }
      if (await isActionNameTaken(client, body.name)) {
        throw conflict('name-taken', 'another one has this name');
      }
      const written = {
        ...body,
        credentials: responder.seal(id, { ...credentials, secret: signingSecret }),
        host: new URL(credentials.url).host,
        enabled: true,
      };
      await insertAction(client, id, written, new Date());
      await recordAudit(client, {
        actor: authOf(res).session.account.username,
        action: 'action.create',
        target: id,
        ip: clientIp(req),
        details: { name: body.name, ...detailsOf(written) },
      });
      return find(client, id);
    });
    const response: ActionCreated = { action: action.shown, signingSecret };
    res.status(201).json(response);
  });

  router.patch('/actions/:id', allow('admin'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const body = validate(actionUpdateBodySchema, req.body, 'body');
    const { action, signingSecret } = await withTransaction(pool, async (client) => {
      await inTurn(client);
      const before = await find(client, id);
      const { shown } = before;
      if (body.name !== undefined && (await isActionNameTaken(client, body.name, id))) {
        throw conflict('name-taken', 'another one has this name');
      }
      let { credentials } = before;
      let secret: string | null = null;
      if (body.credentials !== undefined) {
        // One that goes to another address is signed with the key that it had.
        const kept = responder.open(before)?.secret;
        if (kept === undefined) secret = newSigningSecret();
        const { url } = body.credentials;
        credentials = responder.seal(id, { url, secret: kept ?? secret ?? '' });
      }
      const after = {
        name: body.name ?? shown.name,
        description: body.description ?? shown.description,
        target: body.target ?? shown.target,
        approvers: body.approvers ?? shown.approvers,
        enabled: body.enabled ?? shown.enabled,
        credentials,
        host: body.credentials === undefined ? shown.host : new URL(body.credentials.url).host,
      };
      await updateAction(client, id, after, new Date());
      await recordAudit(client, {
        actor: authOf(res).session.account.username,
        action: 'action.update',
        target: id,
        ip: clientIp(req),
        details: {
          name: after.name,
          ...(after.name !== shown.name && { nameBefore: shown.name }),
          enabled: after.enabled,
          ...detailsOf(after),
          ...(body.credentials !== undefined && { credentials: 'replaced' }),
        },
      });
      return { action: await find(client, id), signingSecret: secret };
    });
    const response: ActionCreated = { action: action.shown, signingSecret };
    res.json(response);
  });

  router.delete('/actions/:id', allow('admin'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    await withTransaction(pool, async (client) => {
      const { shown } = await find(client, id);
      await deleteAction(client, id);
      await recordAudit(client, {
        actor: authOf(res).session.account.username,
        action: 'action.delete',
        target: id,
        ip: clientIp(req),
        details: { name: shown.name, host: shown.host },
      });
    });
    res.status(204).end();
  });

  router.post('/actions/:id/test', allow('admin'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const action = await find(pool, id);
    if (testing.has(id)) throw new HttpError(409, 'A test of this action is already running');
    testing.add(id);
    try {
      const result = await responder.test(action);
      await withTransaction(pool, (client) =>
        recordAudit(client, {
          actor: authOf(res).session.account.username,
          action: 'action.test',
          target: id,
          ip: clientIp(req),
          details: { name: action.shown.name, ok: result.ok, error: result.error?.code ?? null },
        }),
      );
      res.json(result);
    } finally {
      testing.delete(id);
    }
  });

  return router;
}
