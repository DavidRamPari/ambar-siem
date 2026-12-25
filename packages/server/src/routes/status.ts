import { Router } from 'express';
import type { Status } from '@centinela/shared';
import { allow } from '../auth/roles.js';
import type { AppDeps } from '../deps.js';
import { METRICS_CONTENT_TYPE } from '../health/metrics.js';
import { HttpError } from '../http/problem.js';
import { requireBearer } from '../security/bearer.js';
import { safeEqual } from '../security/compare.js';
import { createWindowCounter } from '../security/rate-limit.js';

/** `GET /api/status`: how Ámbar itself is, for the page of Health (S46, ARCHITECTURE §7.7). */
export function createStatusRouter({ health }: Pick<AppDeps, 'health'>): Router {
  const router = Router();
  router.get('/status', allow('viewer'), async (_req, res) => {
    const status: Status = await health.read();
    res.json(status);
  });
  return router;
}

/**
 * `GET /api/metrics`: the same for Prometheus, with the token of `METRICS_TOKEN`. Without that
 * variable the answer is that there are none, so whoever sets it up knows what is missing.
 */
export function createMetricsRouter({
  config,
  health,
}: Pick<AppDeps, 'config' | 'health'>): Router {
  const router = Router();
  const { metricsToken } = config;
  if (metricsToken === null) {
    router.get('/metrics', () => {
      throw new HttpError(404, 'There are no metrics: METRICS_TOKEN is not set');
    });
    return router;
  }
  router.get(
    '/metrics',
    requireBearer({
      realm: 'centinela-metrics',
      verify: (token) => Promise.resolve(safeEqual(token, metricsToken) ? true : null),
      failures: createWindowCounter(config.rateLimits.auth),
    }),
    async (_req, res) => {
      const text = await health.metrics();
      res.set('Content-Type', METRICS_CONTENT_TYPE).set('Cache-Control', 'no-store').send(text);
    },
  );
  return router;
}
