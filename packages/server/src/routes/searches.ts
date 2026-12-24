import {
  MAX_SAVED_SEARCHES,
  parseSearch,
  savedSearchBodySchema,
  uuidParamsSchema,
  type SavedSearchList,
} from '@centinela/shared';
import { Router } from 'express';
import { recordAudit } from '../auth/audit.js';
import { authOf } from '../auth/guard.js';
import { allow } from '../auth/roles.js';
import { deleteSavedSearch, listSavedSearches, saveSearch } from '../db/saved-searches.js';
import { withTransaction } from '../db/sql.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { clientIp } from '../security/client-ip.js';
import { searchProblem } from './query.js';

/** Searches kept by name, for everyone who uses the dashboard (ARCHITECTURE §9). */
export function createSearchesRouter({ pool }: Pick<AppDeps, 'pool'>): Router {
  const router = Router();

  router.get('/searches', allow('viewer'), async (_req, res) => {
    const response: SavedSearchList = { items: await listSavedSearches(pool) };
    res.json(response);
  });

  router.post('/searches', allow('analyst'), async (req, res) => {
    const body = validate(savedSearchBodySchema, req.body, 'body');
    const parsed = parseSearch(body.q);
    if (!parsed.ok) {
      const message = searchProblem(parsed.error);
      throw new HttpError(400, 'Invalid body', [{ path: 'q', message }]);
    }
    const actor = authOf(res).session.account.username;
    const saved = await withTransaction(pool, async (client) => {
      const result = await saveSearch(client, body, actor);
      if (typeof result !== 'string') {
        await recordAudit(client, {
          actor,
          action: 'search.save',
          target: result.id,
          ip: clientIp(req),
          details: { name: result.name, q: result.q },
        });
      }
      return result;
    });
    if (saved === 'taken') throw new HttpError(409, 'A saved search with this name exists');
    if (saved === 'full') {
      throw new HttpError(409, `At most ${MAX_SAVED_SEARCHES} saved searches; delete one first`);
    }
    res.status(201).json(saved);
  });

  router.delete('/searches/:id', allow('analyst'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const actor = authOf(res).session.account.username;
    const deleted = await withTransaction(pool, async (client) => {
      const search = await deleteSavedSearch(client, id);
      if (search !== undefined) {
        await recordAudit(client, {
          actor,
          action: 'search.delete',
          target: id,
          ip: clientIp(req),
          details: { name: search.name, q: search.q },
        });
      }
      return search;
    });
    if (deleted === undefined) throw new HttpError(404, 'Saved search not found');
    res.status(204).end();
  });

  return router;
}
