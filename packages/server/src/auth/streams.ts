/**
 * Live streams (`GET /api/stream`) belong to the session that opened them: signing out
 * ends that session's streams, and every stream ends when its session reaches its absolute
 * expiry. Those of an account end when it is disabled or gets another password (S32). Without
 * this, an SSE connection opened with a stolen or expired cookie would keep receiving alerts
 * after the session is gone.
 *
 * Those of a key end the same way (S41), and it has a few at once: one program that opens more
 * and more would leave everybody without live alerts.
 *
 * What another process ends, as `npm run accounts` does, is only in the database, and so is a
 * session that nobody has used for too long. While there are streams the database is asked once a
 * minute, for all of them at once, which of their owners are still there (S56-02).
 */
import type { RequestHandler, Response } from 'express';
import { HttpError } from '../http/problem.js';

export const MAX_STREAMS_PER_KEY = 4;
/** The longest that a timer waits, 24 days. A key can last longer, and its program asks again. */
const MAX_TIMER_MS = 2 ** 31 - 1;
/** How long a stream can outlive what opened it. */
export const STREAM_LOOK_MS = 60_000;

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

/** What the streams of one session, or of one key, are of. */
export interface StreamsOwner {
  idHash: Buffer;
  isKey: boolean;
}

export interface SessionStreamsOptions {
  /** The hashes of the owners that still open something. */
  stillOpen: (owners: readonly StreamsOwner[]) => Promise<readonly Buffer[]>;
  lookMs?: number;
  now?: () => number;
}

export function createSessionStreams(
  ownerOf: (res: Response) => StreamOwner,
  { stillOpen, lookMs = STREAM_LOOK_MS, now = Date.now }: SessionStreamsOptions,
): SessionStreams {
  const bySession = new Map<string, StreamsOwner & { accountId: string; streams: Set<Response> }>();
  let size = 0;
  let timer: NodeJS.Timeout | undefined;
  let isLooking = false;

  function end(res: Response): void {
    if (!res.writableEnded) res.end();
  }

  async function look(): Promise<void> {
    if (isLooking) return;
    isLooking = true;
    const owners = [...bySession.values()];
    try {
      const open = new Set((await stillOpen(owners)).map((hash) => hash.toString('hex')));
      for (const { idHash, streams } of owners) {
        if (open.has(idHash.toString('hex'))) continue;
        for (const res of streams) end(res);
      }
    } catch {
      // Without its database the server has no alerts to send either. The next look says it.
    } finally {
      isLooking = false;
    }
  }

  /** There is nothing to ask when nobody has a stream. */
  function lookWhileOpen(): void {
    if (size === 0) {
      clearInterval(timer);
      timer = undefined;
    } else if (timer === undefined) {
      timer = setInterval(() => void look(), lookMs);
      timer.unref();
    }
  }

  const track: RequestHandler = (_req, res, next) => {
    const { idHash, account, expiresAt, isKey } = ownerOf(res);
    const key = idHash.toString('hex');
    const own = bySession.get(key) ?? {
      idHash,
      isKey,
      accountId: account.id,
      streams: new Set<Response>(),
    };
    const set = own.streams;
    if (isKey && set.size >= MAX_STREAMS_PER_KEY) {
      throw new HttpError(429, 'This key has too many live connections; close one first');
    }
    bySession.set(key, own);
    set.add(res);
    size += 1;
    lookWhileOpen();
    const left = Math.min(Math.max(0, expiresAt.getTime() - now()), MAX_TIMER_MS);
    const last = setTimeout(() => end(res), left);
    last.unref();
    res.once('close', () => {
      clearTimeout(last);
      if (set.delete(res)) size -= 1;
      if (set.size === 0 && bySession.get(key) === own) bySession.delete(key);
      lookWhileOpen();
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
