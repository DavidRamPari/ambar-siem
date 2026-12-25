/**
 * The keys of everybody's programs, for administrators (S41, ARCHITECTURE §12.2). Each person
 * makes and ends their own in `own-account-router.ts`.
 *
 * - `GET /api/keys`: those that work and those that ended in the last days; never their secrets.
 * - `POST /api/keys/:id/revoke`: ends one, whoever made it (idempotent).
 */
import { uuidParamsSchema, type ApiKeyList } from '@centinela/shared';
import { Router, type Request, type Response } from 'express';
import type { Pool } from 'pg';
import { withTransaction } from '../db/sql.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { listKeys, revokeKey } from './api-keys.js';
import { recordAudit } from './audit.js';
import { askerOf } from './guard.js';
import { allow } from './roles.js';
import type { SessionStreams } from './streams.js';

export interface KeysRouterOptions {
  pool: Pool;
  streams: SessionStreams;
}

/** Ends the key of the path, if it is of `accountId` or of anybody, and answers how it is. */
export async function answerRevoked(
  { pool, streams }: KeysRouterOptions,
  req: Request,
  res: Response,
  accountId: string | null,
): Promise<void> {
  const { id } = validate(uuidParamsSchema, req.params, 'path');
  const revoked = await withTransaction(pool, async (client) => {
    const result = await revokeKey(client, id, accountId);
    if (result?.changed) {
      const { name, prefix, username } = result.key;
      await recordAudit(client, {
        ...askerOf(req, res),
        action: 'key.revoke',
        target: id,
        details: { name, prefix, username },
      });
    }
    return result;
  });
  if (revoked === undefined) throw new HttpError(404, 'Key not found');
  streams.endSession(revoked.idHash);
  res.json(revoked.key);
}

export function createKeysRouter(options: KeysRouterOptions): Router {
  const router = Router();

  router.get('/keys', allow('admin'), async (_req, res) => {
    const response: ApiKeyList = { items: await listKeys(options.pool, null) };
    res.json(response);
  });

  router.post('/keys/:id/revoke', allow('admin'), (req, res) =>
    answerRevoked(options, req, res, null),
  );

  return router;
}
