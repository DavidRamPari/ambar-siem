/**
 * Where one's own account is signed in (S40, ARCHITECTURE §9), to end what one forgot in another
 * place or does not know:
 *
 * - `GET /api/auth/sessions`: the browsers where it is, with their address and when they were used.
 * - `POST /api/auth/sessions/:id/end`: ends one of them, and its live alerts.
 * - `POST /api/auth/sessions/end-others`: ends all but this one.
 */
import { uuidParamsSchema, type OwnSessionList, type SessionsEnded } from '@centinela/shared';
import { Router, type Request, type Response } from 'express';
import type { Pool } from 'pg';
import { withTransaction } from '../db/sql.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { recordAudit } from './audit.js';
import { askerOf, authOf, type SessionGuard } from './guard.js';
import type { SessionStore } from './sessions.js';
import type { SessionStreams } from './streams.js';

export function createSessionsRouter({
  pool,
  sessions,
  guard,
  streams,
}: {
  pool: Pool;
  sessions: SessionStore;
  guard: SessionGuard;
  streams: SessionStreams;
}): Router {
  const router = Router();
  const own = [guard.requireSession(), guard.requireCsrf];

  /** Ends them with their streams, and writes it down; how many there were. */
  async function end(
    req: Request,
    res: Response,
    which: { id: string } | { except: Buffer },
  ): Promise<number> {
    const { account } = authOf(res).session;
    const ended = await withTransaction(pool, async (client) => {
      const hashes = await sessions.end(client, account.id, which);
      if (hashes.length > 0) {
        await recordAudit(client, {
          ...askerOf(req, res),
          action: 'auth.sessions_end',
          details: { sessions: hashes.length },
        });
      }
      return hashes;
    });
    for (const hash of ended) streams.endSession(hash);
    return ended.length;
  }

  router.get('/auth/sessions', ...own, async (_req, res) => {
    const { account, idHash } = authOf(res).session;
    const response: OwnSessionList = { items: await sessions.listOf(account.id, idHash) };
    res.json(response);
  });

  router.post('/auth/sessions/end-others', ...own, async (req, res) => {
    const { idHash } = authOf(res).session;
    const response: SessionsEnded = { ended: await end(req, res, { except: idHash }) };
    res.json(response);
  });

  router.post('/auth/sessions/:id/end', ...own, async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    if ((await end(req, res, { id })) === 0) throw new HttpError(404, 'Session not found');
    res.status(204).end();
  });

  return router;
}
