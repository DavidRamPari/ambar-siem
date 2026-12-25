/**
 * Live streams (`GET /api/stream`) belong to the session that opened them: signing out
 * ends that session's streams, and every stream ends when its session reaches its absolute
 * expiry. Those of an account end when it is disabled or gets another password (S32). Without
 * this, an SSE connection opened with a stolen or expired cookie would keep receiving alerts
 * after the session is gone.
 *
 * Those of a key end the same way (S41), and it has a few at once: one program that opens more
 * and more would leave everybody without live alerts.
 */
import type { RequestHandler, Response } from 'express';
import { HttpError } from '../http/problem.js';

export const MAX_STREAMS_PER_KEY = 4;
/** The longest that a timer waits, 24 days. A key can last longer, and its program asks again. */
const MAX_TIMER_MS = 2 ** 31 - 1;

export interface SessionStreams {
  /**
   * A handler of the stream route itself, after the session guard and before the stream begins.
   * It is not put in front of the route to look at the address by itself: Express also takes
   * `/stream/` and `/STREAM` to the route, and a stream that came so was of no session, so
   * nothing ended it.
   */
  readonly track: RequestHandler;
  /** End every stream of a session (sign-out). */
  endSession(idHash: Buffer): void;
  /** End every stream of an account, but for those of the session `except`. */
  endAccount(accountId: string, except?: Buffer): void;
  /** Open streams being tracked (for tests). */
  readonly size: number;
}

export interface StreamOwner {
  idHash: Buffer;
  account: { id: string };
  expiresAt: Date;
  /** Of a program, and not of a browser. */
  isKey: boolean;
}

export function createSessionStreams(
  ownerOf: (res: Response) => StreamOwner,
  now: () => number = Date.now,
): SessionStreams {
  const bySession = new Map<string, { accountId: string; streams: Set<Response> }>();
  let size = 0;

  function end(res: Response): void {
    if (!res.writableEnded) res.end();
  }

  const track: RequestHandler = (_req, res, next) => {
    const { idHash, account, expiresAt, isKey } = ownerOf(res);
    const key = idHash.toString('hex');
    const own = bySession.get(key) ?? { accountId: account.id, streams: new Set<Response>() };
    const set = own.streams;
    if (isKey && set.size >= MAX_STREAMS_PER_KEY) {
      throw new HttpError(429, 'This key has too many live connections; close one first');
    }
    bySession.set(key, own);
    set.add(res);
    size += 1;
    const left = Math.min(Math.max(0, expiresAt.getTime() - now()), MAX_TIMER_MS);
    const timer = setTimeout(() => end(res), left);
    timer.unref();
    res.once('close', () => {
      clearTimeout(timer);
      if (set.delete(res)) size -= 1;
      if (set.size === 0 && bySession.get(key) === own) bySession.delete(key);
    });
    next();
  };

  return {
    track,
    endSession(idHash) {
      for (const res of bySession.get(idHash.toString('hex'))?.streams ?? []) end(res);
    },
    endAccount(accountId, except) {
      for (const [key, own] of bySession) {
        if (own.accountId !== accountId || key === except?.toString('hex')) continue;
        for (const res of own.streams) end(res);
      }
    },
    get size() {
      return size;
    },
  };
}
