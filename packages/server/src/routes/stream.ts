import { Router, type RequestHandler } from 'express';
import { allow } from '../auth/roles.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';

/**
 * `GET /api/stream`: live alert changes as Server-Sent Events (ARCHITECTURE §10). `track` ties
 * each one to the session or the key that opened it, which is what ends it.
 */
export function createStreamRouter({ hub }: Pick<AppDeps, 'hub'>, track: RequestHandler): Router {
  const router = Router();
  router.get('/stream', allow('viewer'), track, (_req, res) => {
    if (!hub.attach(res)) {
      throw new HttpError(503, 'Too many live connections; try again later');
    }
  });
  return router;
}
