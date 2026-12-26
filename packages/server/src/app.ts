/**
 * Express application factory: security headers, request logging, authentication, `/api`,
 * problem+json errors.
 */
import express, { type Express } from 'express';
import { pinoHttp } from 'pino-http';
import { createAuth } from './auth/index.js';
import { PROVIDER_RETURN_PATH } from './auth/provider-settings.js';
import type { AppDeps } from './deps.js';
import { createErrorHandler, notFoundHandler } from './http/errors.js';
import { createApiRouter } from './routes/index.js';
import { apiSecurityHeaders } from './security/headers.js';

/** What a provider sends in the address opens an account, for a moment (S40). */
function withoutProviderCode<T extends { url: string; query?: unknown }>(req: T): T {
  return req.url.startsWith(`${PROVIDER_RETURN_PATH}?`)
    ? { ...req, url: PROVIDER_RETURN_PATH, query: '[redacted]' }
    : req;
}

export function createApp(deps: AppDeps): Express {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', deps.config.trustProxy);
  // Plain `key=value` parsing: no nested objects from attacker-shaped query strings.
  app.set('query parser', 'simple');

  app.use(apiSecurityHeaders());
  app.use(
    pinoHttp({
      logger: deps.logger,
      serializers: { req: withoutProviderCode },
      autoLogging: { ignore: (req) => req.url === '/api/health' },
      // Prometheus asks every few seconds; what is worth a line is who is refused.
      customLogLevel: (req, res) =>
        req.url === '/api/metrics' && res.statusCode === 200 ? 'silent' : 'info',
    }),
  );

  app.use('/api', createApiRouter(deps, createAuth(deps)));
  app.use(notFoundHandler);
  app.use(createErrorHandler(deps.logger));
  return app;
}
