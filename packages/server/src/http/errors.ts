import type { ErrorRequestHandler, RequestHandler } from 'express';
import { ZodError } from 'zod';
import { isDatabaseAway } from '../db/away.js';
import type { Logger } from '../logger.js';
import { HttpError, problem, sendProblem, zodFieldErrors } from './problem.js';

/** Body-parser and http-errors style errors carry a numeric `status` and a `type`. */
function clientErrorOf(err: unknown): { status: number; type: string | undefined } | undefined {
  if (typeof err !== 'object' || err === null) return undefined;
  const { status, type } = err as { status?: unknown; type?: unknown };
  if (typeof status !== 'number' || status < 400 || status > 499) return undefined;
  return { status, type: typeof type === 'string' ? type : undefined };
}

const BODY_ERROR_DETAILS: Record<string, string> = {
  'entity.too.large': 'Request body is too large',
  'entity.parse.failed': 'Request body is not valid JSON',
  'encoding.unsupported': 'Unsupported content encoding',
  'charset.unsupported': 'Unsupported charset',
};

/** Long enough for a database that starts again, and short for whoever is waiting to send. */
const AWAY_RETRY_AFTER_SECONDS = 10;

/** `404` problem for any route nobody handled. */
export const notFoundHandler: RequestHandler = (req, res) => {
  sendProblem(res, problem(404, `No route for ${req.method} ${req.path}`));
};

/**
 * Renders every error as problem+json; server errors never leak internals to the client. While the
 * database cannot be used, whoever asks is told to come back: a shipper keeps its events then, and
 * some of them drop what was answered with a `500`.
 */
export function createErrorHandler(logger: Logger): ErrorRequestHandler {
  return (err: unknown, req, res, next) => {
    if (res.headersSent) {
      next(err);
      return;
    }
    if (err instanceof HttpError) {
      if (err.headers !== undefined) res.set(err.headers);
      sendProblem(res, problem(err.status, err.detail, err.errors));
      return;
    }
    if (err instanceof ZodError) {
      sendProblem(res, problem(400, 'Invalid request', zodFieldErrors(err)));
      return;
    }
    const clientError = clientErrorOf(err);
    if (clientError) {
      const detail =
        clientError.type === undefined ? undefined : BODY_ERROR_DETAILS[clientError.type];
      sendProblem(res, problem(clientError.status, detail));
      return;
    }
    if (isDatabaseAway(err)) {
      logger.error({ err, method: req.method, path: req.path }, 'the database cannot be used');
      res.set('Retry-After', String(AWAY_RETRY_AFTER_SECONDS));
      sendProblem(
        res,
        problem(503, 'The database cannot be used now; try again later', [
          { path: 'database', message: 'cannot be used now' },
        ]),
      );
      return;
    }
    logger.error({ err, method: req.method, path: req.path }, 'unhandled error');
    sendProblem(res, problem(500, 'An unexpected error occurred'));
  };
}
