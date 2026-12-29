/**
 * Where Ámbar tells people about new alerts and cases (S34, ARCHITECTURE §7.4 and §9).
 *
 * What can be used to send, an address with a secret in it, a token or a password, is only
 * ever written: no answer, log line or row of the audit log has it.
 */
import { isDeepStrictEqual } from 'node:util';
import {
  MAX_DESTINATIONS,
  destinationCreateBodySchema,
  destinationUpdateBodySchema,
  emailSettingsSchema,
  uuidParamsSchema,
  type Destination,
  type DestinationConflict,
  type DestinationCreated,
  type DestinationKind,
  type DestinationList,
  type DestinationMessages,
} from '@centinela/shared';
import { Router } from 'express';
import type { Pool, PoolClient } from 'pg';
import { v7 as uuidv7 } from 'uuid';
import type { z } from 'zod';
import { recordAudit, type JsonValue } from '../auth/audit.js';
import { authOf, originOf } from '../auth/guard.js';
import { allow } from '../auth/roles.js';
import { withTransaction } from '../db/sql.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { readerOf } from '../notify/index.js';
import {
  countDestinations,
  deleteDestination,
  forgetWaiting,
  getDestination,
  insertDestination,
  isNameTaken,
  lastMessages,
  listDestinations,
  updateDestination,
  type StoredDestination,
  noteSummary,
} from '../notify/store.js';
import { textOf } from '../notify/text.js';
import { lastSummary } from '../notify/time.js';
import { newSigningSecret } from '../notify/webhook.js';

type CreateBody = z.output<typeof destinationCreateBodySchema>;

/** How many of the last messages are shown. */
const SHOWN_MESSAGES = 20;

const conflict = (reason: DestinationConflict, message: string) =>
  new HttpError(409, 'The destination cannot be so', [{ path: reason, message }]);
const notFound = () => new HttpError(404, 'Destination not found');

/** The host that gets the messages, which is not a secret. */
function hostOf({
  kind,
  settings,
  credentials,
}: Pick<CreateBody, 'kind' | 'settings' | 'credentials'>) {
  if (kind === 'email') return (settings as { host: string }).host;
  if (kind === 'telegram') return 'api.telegram.org';
  return new URL((credentials as { url: string }).url).host;
}

/** What the audit log keeps of a destination: what everybody sees of it. */
const detailsOf = (
  shown: Pick<Destination, 'settings' | 'rules' | 'language' | 'dashboardUrl'>,
) => ({
  settings: shown.settings as Record<string, JsonValue>,
  rules: shown.rules as unknown as Record<string, JsonValue>,
  language: shown.language,
  dashboardUrl: shown.dashboardUrl,
});

export function createDestinationsRouter({ pool, notifier }: Pick<AppDeps, 'pool' | 'notifier'>) {
  const router = Router();
  const testing = new Set<string>();

  async function find(db: Pool | PoolClient, id: string): Promise<StoredDestination> {
    const found = await getDestination(db, id);
    if (found === undefined) throw notFound();
    return found;
  }

  /** What is sealed for a kind, with a key of its own for a webhook that has none yet. */
  function sealed(
    id: string,
    kind: DestinationKind,
    credentials: CreateBody['credentials'],
    secret: string | null,
  ): Buffer {
    const all = kind === 'webhook' ? { ...credentials, secret: secret ?? '' } : credentials;
    return notifier.seal({ id, kind }, all);
  }

  router.get('/destinations', allow('viewer'), async (_req, res) => {
    const { items, unreadable } = await listDestinations(pool);
    const response: DestinationList = { items: items.map(({ shown }) => shown), unreadable };
    res.json(response);
  });

  router.post('/destinations', allow('admin'), async (req, res) => {
    const body = validate(destinationCreateBodySchema, req.body, 'body');
    const { kind, name, settings, credentials, language, rules, dashboardUrl } = body;
    const id = uuidv7();
    const now = new Date();
    const signingSecret = kind === 'webhook' ? newSigningSecret() : null;
    const destination = await withTransaction(pool, async (client) => {
      // One at a time, so that the name and the number are still so when it is written.
      await client.query(`SELECT pg_advisory_xact_lock(hashtext('centinela.destinations'))`);
      if ((await countDestinations(client)) >= MAX_DESTINATIONS) {
        throw conflict('too-many', `at most ${MAX_DESTINATIONS}`);
      }
      if (await isNameTaken(client, name))
        throw conflict('name-taken', 'another one has this name');
      await insertDestination(
        client,
        {
          id,
          kind,
          // The first summary is the next one: not the one of a time that has passed.
          summaryDay: lastSummary(rules, now),
          now,
        },
        {
          name,
          settings,
          credentials: sealed(id, kind, credentials, signingSecret),
          host: hostOf(body),
          language,
          rules,
          dashboardUrl,
          enabled: true,
        },
      );
      await recordAudit(client, {
        actor: authOf(res).session.account.username,
        action: 'destination.create',
        target: id,
        origin: originOf(req, res),
        details: { kind, name, ...detailsOf(body) },
      });
      return find(client, id);
    });
    const response: DestinationCreated = { destination: destination.shown, signingSecret };
    res.status(201).json(response);
  });

  router.patch('/destinations/:id', allow('admin'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const body = validate(destinationUpdateBodySchema, req.body, 'body');
    const { destination, signingSecret } = await withTransaction(pool, async (client) => {
      await client.query(`SELECT pg_advisory_xact_lock(hashtext('centinela.destinations'))`);
      const before = await find(client, id);
      const { shown } = before;
      if (body.kind !== shown.kind) throw conflict('other-kind', `it is of ${shown.kind}`);
      if (body.name !== undefined && (await isNameTaken(client, body.name, id))) {
        throw conflict('name-taken', 'another one has this name');
      }
      // The password of a mail server goes to whoever the settings name. Whoever changes that
      // name has never seen the password, and would read it in a server of their own: for
      // another server it is written again. The other kinds have their address in the secret.
      const mail = emailSettingsSchema.safeParse(body.settings).data;
      if (
        shown.kind === 'email' &&
        body.credentials === undefined &&
        mail !== undefined &&
        mail.host.toLowerCase() !== shown.settings.host.toLowerCase()
      ) {
        const known = notifier.open(before);
        if (known?.kind === 'email' && known.credentials.password !== '') {
          throw new HttpError(400, 'Invalid body', [
            { path: 'credentials.password', message: 'write it again for another mail server' },
          ]);
        }
      }
      const after = {
        name: body.name ?? shown.name,
        settings: body.settings ?? shown.settings,
        language: body.language ?? shown.language,
        rules: body.rules ?? shown.rules,
        dashboardUrl: body.dashboardUrl === undefined ? shown.dashboardUrl : body.dashboardUrl,
        enabled: body.enabled ?? shown.enabled,
      };
      let { credentials } = before;
      let secret: string | null = null;
      if (body.credentials !== undefined) {
        // A webhook that goes to another address signs with the key that it had.
        const known = notifier.open(before);
        const kept = known?.kind === 'webhook' ? known.credentials.secret : null;
        if (shown.kind === 'webhook' && kept === null) secret = newSigningSecret();
        credentials = sealed(id, shown.kind, body.credentials, kept ?? secret);
      }
      const host =
        shown.kind === 'email' || body.credentials !== undefined
          ? hostOf({ ...body, settings: after.settings } as CreateBody)
          : shown.host;
      const now = new Date();
      const moved =
        body.credentials !== undefined || !isDeepStrictEqual(after.settings, shown.settings);
      await updateDestination(client, id, { ...after, credentials, host }, { now, moved });
      if (summaryChanged(shown.rules, after.rules)) {
        await noteSummary(client, id, lastSummary(after.rules, now));
      }
      if (!after.enabled) await forgetWaiting(client, id);
      await recordAudit(client, {
        actor: authOf(res).session.account.username,
        action: 'destination.update',
        target: id,
        origin: originOf(req, res),
        details: {
          kind: shown.kind,
          name: after.name,
          ...(body.name !== undefined && body.name !== shown.name && { nameBefore: shown.name }),
          ...(body.enabled !== undefined && { enabled: body.enabled }),
          ...detailsOf(after),
          ...(body.credentials !== undefined && { credentials: 'replaced' }),
        },
      });
      return { destination: await find(client, id), signingSecret: secret };
    });
    const response: DestinationCreated = { destination: destination.shown, signingSecret };
    res.json(response);
  });

  router.delete('/destinations/:id', allow('admin'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    await withTransaction(pool, async (client) => {
      const { rows } = await client.query<{ kind: string; name: string }>(
        // Also one that this version cannot read.
        'SELECT kind, name FROM destinations WHERE id = $1',
        [id],
      );
      const [known] = rows;
      if (known === undefined || !(await deleteDestination(client, id))) throw notFound();
      await recordAudit(client, {
        actor: authOf(res).session.account.username,
        action: 'destination.delete',
        target: id,
        origin: originOf(req, res),
        details: { kind: known.kind, name: known.name },
      });
    });
    res.status(204).end();
  });

  router.post('/destinations/:id/test', allow('admin'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const destination = await find(pool, id);
    if (testing.has(id)) throw new HttpError(409, 'A test of this destination is already running');
    testing.add(id);
    try {
      const result = await notifier.test(destination);
      await withTransaction(pool, (client) =>
        recordAudit(client, {
          actor: authOf(res).session.account.username,
          action: 'destination.test',
          target: id,
          origin: originOf(req, res),
          details: {
            name: destination.shown.name,
            ok: result.ok,
            error: result.error?.code ?? null,
          },
        }),
      );
      res.json(result);
    } finally {
      testing.delete(id);
    }
  });

  router.get('/destinations/:id/messages', allow('viewer'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const { shown } = await find(pool, id);
    const reader = readerOf(shown);
    const messages = await lastMessages(pool, id, SHOWN_MESSAGES);
    const response: DestinationMessages = {
      items: messages.flatMap(({ id: messageId, content, createdAt, sentAt }) =>
        content === null
          ? []
          : {
              id: messageId,
              title: textOf(content, reader, createdAt).title,
              createdAt: createdAt.toISOString(),
              sentAt: sentAt?.toISOString() ?? null,
            },
      ),
    };
    res.json(response);
  });

  return router;
}

/** Whether it gets another summary, or at another time: then the first one is the next one. */
const summaryChanged = (before: Destination['rules'], after: Destination['rules']): boolean =>
  (['summaryAt', 'summaryOf', 'timeZone'] as const).some((key) => before[key] !== after[key]);
