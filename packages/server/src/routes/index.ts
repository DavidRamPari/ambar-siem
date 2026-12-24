/**
 * Router registry: every `/api` route is mounted here, in this order:
 * health → ingest (own body parsers, limits and credentials) → auth (sign-in is public) →
 * session guard and CSRF check → rules of the dashboard and the inventory (longer bodies) →
 * JSON body parser → resource routers.
 *
 * Everything after the guard requires the dashboard session, including routes added
 * later: an unauthenticated request is refused before its body is read.
 */
import express, { Router } from 'express';
import type { Auth } from '../auth/index.js';
import { createPlaybookRouter } from '../content/router.js';
import type { AppDeps } from '../deps.js';
import { createIngestRouter } from '../ingest/router.js';
import { createAlertsRouter } from './alerts.js';
import { createArchiveRouter } from './archive.js';
import { createAttackRouter } from './attack.js';
import { createConnectorsRouter } from './connectors.js';
import { createEntitiesRouter, createInventoryRouter } from './entities.js';
import { createEventsRouter } from './events.js';
import { createExceptionsRouter } from './exceptions.js';
import { createHealthRouter } from './health.js';
import { createHostsRouter } from './hosts.js';
import { createHuntsRouter } from './hunts.js';
import { createIndicatorsRouter } from './indicators.js';
import { createNotImplementedRouter } from './not-implemented.js';
import { createOwnRulesRouter } from './own-rules.js';
import { createRulesRouter } from './rules.js';
import { createSearchesRouter } from './searches.js';
import { createStatsRouter } from './stats.js';
import { createStreamRouter } from './stream.js';

/** Largest JSON body the API accepts (triage notes, bulk id lists). */
export const JSON_BODY_LIMIT = '100kb';

export function createApiRouter(deps: AppDeps, auth: Auth): Router {
  const router = Router();
  router.use(createHealthRouter(deps));
  router.use(createIngestRouter(deps, auth));
  router.use(auth.authRouter);
  router.use(auth.requireSession(), auth.requireCsrf);
  // Before the JSON parser: a rule and an inventory can be longer than any other body.
  router.use(createOwnRulesRouter(deps));
  router.use(createInventoryRouter(deps));
  router.use(express.json({ limit: JSON_BODY_LIMIT }));
  router.use(createEventsRouter(deps));
  router.use(createSearchesRouter(deps));
  router.use(createAlertsRouter(deps));
  router.use(createRulesRouter(deps));
  router.use(createHuntsRouter(deps));
  router.use(createExceptionsRouter(deps));
  router.use(createArchiveRouter(deps));
  router.use(createPlaybookRouter(deps));
  router.use(createStatsRouter(deps));
  router.use(createAttackRouter(deps));
  router.use(createHostsRouter(deps));
  router.use(createEntitiesRouter(deps));
  router.use(createIndicatorsRouter(deps));
  router.use(createConnectorsRouter(deps));
  router.use(auth.trackStreams, createStreamRouter(deps));
  router.use(auth.adminRouter);
  router.use(createNotImplementedRouter());
  return router;
}
