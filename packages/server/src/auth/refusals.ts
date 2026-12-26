/**
 * What happens when a password or a code is wrong, at the sign-in and wherever an account is
 * asked for it again: it is counted, written to the audit log and answered.
 */
import type { SignInReason } from '@centinela/shared';
import type { Request } from 'express';
import type { Pool } from 'pg';
import { withTransaction } from '../db/sql.js';
import { HttpError } from '../http/problem.js';
import { clientIp, clientKey } from '../security/client-ip.js';
import { recordAudit, type JsonValue } from './audit.js';
import type { SignInLockout } from './lockout.js';

/** `429` with `Retry-After` for whoever has to wait. */
export function lockedOut(retryAfterMs: number, reason?: SignInReason): HttpError {
  return new HttpError(
    429,
    'Too many failed sign-in attempts; try again later',
    reason && [{ path: reason, message: 'too many wrong codes' }],
    { 'Retry-After': String(Math.max(1, Math.ceil(retryAfterMs / 1000))) },
  );
}

export interface Refusals {
  /** Throws when the client has to wait, or has to as `username`. */
  check(req: Request, username?: string): void;
  /**
   * Counts the failure and writes it down; throws `answer`, or that they have to wait now. The
   * user name is null when nobody said one, as with a passkey that is of nobody (S40).
   */
  refuse(
    req: Request,
    username: string | null,
    answer: HttpError,
    details?: Record<string, JsonValue>,
  ): Promise<never>;
  /** The password, and the code if there is one, were right. */
  clear(req: Request, username: string): void;
}

export function createRefusals({
  pool,
  lockout,
}: {
  pool: Pool;
  lockout: SignInLockout;
}): Refusals {
  return {
    check(req, username) {
      const state = lockout.check(clientKey(req), username);
      if (state.locked) throw lockedOut(state.retryAfterMs);
    },

    async refuse(req, username, answer, details = {}) {
      // Before the guard, or for one's own account: never with a key.
      const origin = { ip: clientIp(req), key: null };
      const after = lockout.recordFailure(clientKey(req), username ?? '');
      // One transaction, failure first: the lockout row never exists without the failed
      // sign-in that caused it, and `seq` orders them as written.
      await withTransaction(pool, async (client) => {
        await recordAudit(client, {
          actor: username,
          origin,
          action: 'auth.login_failed',
          details,
        });
        if (after.locked) {
          await recordAudit(client, {
            actor: username,
            origin,
            action: 'auth.lockout',
            details: { seconds: Math.ceil(after.retryAfterMs / 1000) },
          });
        }
      });
      throw after.locked ? lockedOut(after.retryAfterMs) : answer;
    },

    clear: (req, username) => lockout.recordSuccess(clientKey(req), username),
  };
}
