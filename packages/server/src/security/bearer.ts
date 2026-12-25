import type { RequestHandler, Response } from 'express';
import { HttpError } from '../http/problem.js';
import { clientIp } from './client-ip.js';
import { sendRateLimited, type WindowCounter } from './rate-limit.js';

const BEARER = /^Bearer ([\x21-\x7e]{1,512})$/;

export const TOO_MANY_FAILURES = 'Too many requests without a valid token; retry later';

export interface BearerOptions<T> {
  /** What the browser is told that the token is for. */
  realm: string;
  /** What the token gives, or null when it is not one. */
  verify: (token: string) => Promise<T | null>;
  /** Requests without a valid token, per client address. */
  failures: WindowCounter;
  accept?: (res: Response, credential: T) => void;
}

/**
 * `Authorization: Bearer <token>`; a missing or rejected token is a `401` problem.
 *
 * Requests without a valid token are counted per client address (S11). An address that
 * reached its limit is answered `429` with `Retry-After` until its window ends, without
 * looking at the token it sends: otherwise a guesser past the limit could still find one.
 *
 * A request is counted before its token is checked, which can take a database round trip, and
 * takes its count back when the token is valid or cannot be checked (S11-R03). Counted after
 * the check, guesses sent at once were all checked while none had been counted yet.
 */
export function requireBearer<T>(options: BearerOptions<T>): RequestHandler {
  const { failures } = options;
  return async (req, res, next) => {
    const address = clientIp(req) ?? 'unknown';
    const wait = failures.wait(address);
    if (wait > 0) {
      sendRateLimited(res, wait, TOO_MANY_FAILURES);
      return;
    }
    const window = failures.add(address);
    const match = BEARER.exec(req.get('authorization') ?? '');
    let credential: T | null;
    try {
      credential = match ? await options.verify(match[1] ?? '') : null;
    } catch (err) {
      // The database failed, not the guess: the request was not refused for its token.
      failures.remove(address, window);
      throw err;
    }
    if (credential === null) {
      res.set('WWW-Authenticate', `Bearer realm="${options.realm}"`);
      next(new HttpError(401, 'A valid bearer token is required'));
      return;
    }
    failures.remove(address, window);
    options.accept?.(res, credential);
    next();
  };
}
