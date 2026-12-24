import {
  archiveQuerySchema,
  releaseBodySchema,
  restoreBodySchema,
  type ArchiveResponse,
} from '@centinela/shared';
import { Router, type Request, type Response } from 'express';
import type { Asker } from '../archive/index.js';
import { authOf } from '../auth/guard.js';
import { allow } from '../auth/roles.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { clientIp } from '../security/client-ip.js';

/** `/api/archive`: days that left the database, and the way back (ARCHITECTURE §8.8 and §9). */
export function createArchiveRouter({ archive }: Pick<AppDeps, 'archive'>): Router {
  const router = Router();
  const asker = (req: Request, res: Response): Asker => ({
    actor: authOf(res).session.account.username,
    ip: clientIp(req),
  });

  router.get('/archive', allow('viewer'), async (req, res) => {
    const range = validate(archiveQuerySchema, req.query, 'query');
    res.json((await archive.read(range)) satisfies ArchiveResponse);
  });

  /** They come back one after another, once this has answered. */
  router.post('/archive/restore', allow('analyst'), async (req, res) => {
    const { keepDays, ...range } = validate(restoreBodySchema, req.body, 'body');
    if (archive.dir === null) throw new HttpError(409, 'The server keeps no archive');
    if ((await archive.restore(range, keepDays, asker(req, res))) === 0) {
      throw new HttpError(404, 'No day of that range is in the archive');
    }
    res.status(202).json((await archive.read(range)) satisfies ArchiveResponse);
  });

  /** Those that are back leave with the next run of the retention, within minutes. */
  router.post('/archive/release', allow('analyst'), async (req, res) => {
    const range = validate(releaseBodySchema, req.body, 'body');
    await archive.release(range, asker(req, res));
    res.json((await archive.read(range)) satisfies ArchiveResponse);
  });

  return router;
}
