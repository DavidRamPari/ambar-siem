/**
 * Checks the key of a request (S41, ARCHITECTURE §12.2). Whoever tries keys has as many tries a
 * minute as whoever tries passwords, counted as `requireBearer` does: before the key is looked
 * for, so that a burst does not get ahead of the count. A key that works has a budget of its own.
 */
import type { KeyEnding } from '@centinela/shared';
import type { Request, Response } from 'express';
import type { Pool } from 'pg';
import type { Config } from '../config.js';
import { HttpError } from '../http/problem.js';
import { clientKey } from '../security/client-ip.js';
import { createWindowCounter } from '../security/rate-limit.js';
import { findKey, type KeyInUse } from './api-keys.js';

export interface KeyCheck {
  /** The key `sent`; throws `401`, or `429` for whoever has to wait. */
  check(req: Request, res: Response, sent: string): Promise<KeyInUse>;
}

const WHY: Record<KeyEnding, string> = {
  revoked: 'somebody ended it',
  expired: 'its days are over',
  password: 'its account has another password since it was made',
  disabled: 'its account is disabled',
};

const wait = (seconds: number, detail: string) =>
  new HttpError(429, detail, undefined, { 'Retry-After': String(seconds) });

export function createKeyCheck(pool: Pool, { auth, key }: Config['rateLimits']): KeyCheck {
  const failures = createWindowCounter(auth);
  const requests = createWindowCounter(key);
  return {
    async check(req, res, sent) {
      const client = clientKey(req);
      const blocked = failures.wait(client);
      if (blocked > 0) throw wait(blocked, 'Too many requests without a valid key; retry later');
      const window = failures.add(client);
      let found: Awaited<ReturnType<typeof findKey>>;
      try {
        found = await findKey(pool, sent);
      } catch (err) {
        // The database failed, not the key.
        failures.remove(client, window);
        throw err;
      }
      if (found === undefined || typeof found === 'string') {
        res.set('WWW-Authenticate', 'Bearer realm="ambar-api"');
        throw new HttpError(
          401,
          'This key does not work',
          found === undefined ? undefined : [{ path: found, message: WHY[found] }],
        );
      }
      failures.remove(client, window);
      const busy = requests.wait(found.id);
      if (busy > 0) throw wait(busy, 'This key asks too much; retry later');
      requests.add(found.id);
      return found;
    },
  };
}
