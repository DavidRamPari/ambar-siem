/**
 * Router registry: every `/api` route is mounted here, in this order:
 * health and metrics (a token of their own) → ingest (own body parsers, limits and
 * credentials) → what the syslog collector asks (its token) → auth (sign-in is public) →
 * session guard and CSRF check → rules of the dashboard and the inventory (longer bodies) →
 * JSON body parser → resource routers.
 *
 * Everything after the guard requires the dashboard session, or the key of a program (S41),
 * including routes added later: an unauthenticated request is refused before its body is read.
 * Each route says which role it needs (S32), and the server does not start with one that does
 * not. No key has the role of an administrator.
 */
import express, { Router } from 'express';
import type { Auth } from '../auth/index.js';
import { assertRoles } from '../auth/roles.js';
import { createPlaybookRouter } from '../content/router.js';
import type { AppDeps } from '../deps.js';
import { createIngestRouter } from '../ingest/router.js';
import { createActionsRouter } from './actions.js';
import { createAlertsRouter } from './alerts.js';
import { createArchiveRouter } from './archive.js';
import { createAttackRouter } from './attack.js';
import { createCaseSummaryRouter } from './case-summary.js';
import { createCasesRouter } from './cases.js';
import { createConnectorsRouter } from './connectors.js';
import { createDestinationsRouter } from './destinations.js';
import { createCollectorRouter, createDevicesRouter } from './devices.js';
import { createEntitiesRouter, createInventoryRouter } from './entities.js';
import { createEventsRouter } from './events.js';
import { createExceptionsRouter } from './exceptions.js';
import { createHealthRouter } from './health.js';
import { createHostsRouter } from './hosts.js';
import { createHuntsRouter } from './hunts.js';
import { createIndicatorsRouter } from './indicators.js';
import { createNotImplementedRouter } from './not-implemented.js';
import { createOwnRulesRouter } from './own-rules.js';
import { createReportsRouter } from './reports.js';
import { createResponseRouter } from './response.js';
import { createRulesRouter } from './rules.js';
import { createSearchesRouter } from './searches.js';
import { createStatsRouter } from './stats.js';
import { createMetricsRouter, createStatusRouter } from './status.js';
import { createStreamRouter } from './stream.js';

/** Largest JSON body the API accepts (triage notes, bulk id lists). */
export const JSON_BODY_LIMIT = '100kb';

/** For no role in particular: without a session, or for whoever has one. */
const OPEN_ROUTES: ReadonlySet<string> = new Set([
  'GET /health',
  'GET /metrics',
  'POST /ingest',
  'POST /collector/devices',
  'POST /auth/login',
  'GET /auth/setup',
  'POST /auth/setup',
  'GET /auth/me',
  'POST /auth/logout',
  'POST /auth/password',
  'POST /auth/second-factor/draft',
  'POST /auth/second-factor',
  'POST /auth/second-factor/off',
  'POST /auth/recovery-codes',
  'GET /auth/keys',
  'POST /auth/keys',
  'POST /auth/keys/:id/revoke',
  'POST /auth/login/passkey/challenge',
  'POST /auth/login/passkey',
  'GET /auth/passkeys',
  'POST /auth/passkeys/draft',
  'POST /auth/passkeys',
  'DELETE /auth/passkeys/:id',
  'GET /auth/sessions',
  'POST /auth/sessions/end-others',
  'POST /auth/sessions/:id/end',
  'GET /auth/login/provider',
  'GET /auth/login/provider/return',
  'POST /auth/login/provider/code',
  'GET /auth/provider',
  'POST /auth/provider/link',
  'DELETE /auth/provider',
]);

export function createApiRouter(deps: AppDeps, auth: Auth): Router {
  const router = Router();
  router.use(createHealthRouter(deps));
  router.use(createMetricsRouter(deps));
  router.use(createIngestRouter(deps, auth));
  router.use(createCollectorRouter(deps));
  router.use(auth.authRouter);
  router.use(auth.requireSession({ keys: true }), auth.requireCsrf);
  // Before the JSON parser: a rule and an inventory can be longer than any other body.
  router.use(createOwnRulesRouter(deps));
  router.use(createInventoryRouter(deps));
  router.use(express.json({ limit: JSON_BODY_LIMIT }));
  router.use(createEventsRouter(deps));
  router.use(createSearchesRouter(deps));
  router.use(createAlertsRouter(deps));
  router.use(createCasesRouter(deps));
  router.use(createCaseSummaryRouter(deps));
  router.use(createResponseRouter(deps));
  router.use(createActionsRouter(deps));
  router.use(createReportsRouter(deps));
  router.use(createDestinationsRouter(deps));
  router.use(createRulesRouter(deps));
  router.use(createHuntsRouter(deps));
  router.use(createExceptionsRouter(deps));
  router.use(createArchiveRouter(deps));
  router.use(createPlaybookRouter(deps));
  router.use(createStatsRouter(deps));
  router.use(createStatusRouter(deps));
  router.use(createAttackRouter(deps));
  router.use(createHostsRouter(deps));
  router.use(createDevicesRouter(deps));
  router.use(createEntitiesRouter(deps));
  router.use(createIndicatorsRouter(deps));
  router.use(createConnectorsRouter(deps));
  router.use(createStreamRouter(deps, auth.trackStreams));
  router.use(auth.adminRouter);
  router.use(createNotImplementedRouter());
  assertRoles(router, OPEN_ROUTES);
  return router;
}
