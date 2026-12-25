import {
  archiveQuerySchema,
  releaseBodySchema,
  restoreBodySchema,
  type ArchiveResponse,
} from '@centinela/shared';
import { Router } from 'express';
import { askerOf } from '../auth/guard.js';
import { allow } from '../auth/roles.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';

/** `/api/archive`: days that left the database, and the way back (ARCHITECTURE §8.8 and §9). */
export function createArchiveRouter({ archive, room }: Pick<AppDeps, 'archive' | 'room'>): Router {
  const router = Router();

  router.get('/archive', allow('viewer'), async (req, res) => {
    const range = validate(archiveQuerySchema, req.query, 'query');
    res.json((await archive.read(range)) satisfies ArchiveResponse);
  });

  /** They come back one after another, once this has answered. */
  router.post('/archive/restore', allow('analyst'), async (req, res) => {
    const { keepDays, ...range } = validate(restoreBodySchema, req.body, 'body');
    if (archive.dir === null) throw new HttpError(409, 'The server keeps no archive');
    if (await room.isFull())
      throw new HttpError(503, 'There is no room left in the disk for events');
    if ((await archive.restore(range, keepDays, askerOf(req, res))) === 0) {
      throw new HttpError(404, 'No day of that range is in the archive');
    }
    res.status(202).json((await archive.read(range)) satisfies ArchiveResponse);
  });

  /** Those that are back leave with the next run of the retention, within minutes. */
  router.post('/archive/release', allow('analyst'), async (req, res) => {
    const range = validate(releaseBodySchema, req.body, 'body');
    await archive.release(range, askerOf(req, res));
    res.json((await archive.read(range)) satisfies ArchiveResponse);
  });

  return router;
}
