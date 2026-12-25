/**
 * The searches of a request, and what is answered when one is not made (S20): its time ran out,
 * there were too many, or whoever asked for it left.
 */
import type { Response } from 'express';
import {
  SearchAbandoned,
  SearchTimeout,
  TooManySearches,
  type RunSearch,
  type createSearches,
} from '../db/search-reader.js';
import { HttpError } from '../http/problem.js';

/** Aborted when the client goes away without its answer. */
function leftBy(res: Response): AbortSignal {
  const left = new AbortController();
  if (res.destroyed) left.abort();
  res.once('close', () => {
    if (!res.writableFinished) left.abort();
  });
  return left.signal;
}

/** What a busy server asks of whoever searches; most searches take much less. */
const BUSY_RETRY_AFTER_SECONDS = 5;

/** The answer to a search that was not made, when it is a matter of the search. */
function asAnswer(err: unknown, res: Response): unknown {
  if (err instanceof SearchTimeout) {
    return new HttpError(422, `The search took longer than ${err.ms / 1000} seconds`, [
      { path: 'q', message: 'ask for a shorter period, or add a word or a value to look for' },
    ]);
  }
  if (err instanceof TooManySearches) {
    if (!res.headersSent) res.set('Retry-After', String(BUSY_RETRY_AFTER_SECONDS));
    return new HttpError(503, 'Too many searches at the same moment; try again in a few seconds');
  }
  // Nobody reads this one. The log shows it with the number nginx gives to the same thing.
  if (err instanceof SearchAbandoned) return new HttpError(499, 'The client left');
  return err;
}

/** Runs the searches of a request, for as long as somebody waits for its answer. */
export function searchesOf(searches: ReturnType<typeof createSearches>, res: Response): RunSearch {
  const run = searches(leftBy(res));
  return async (search) => {
    try {
      return await run(search);
    } catch (err) {
      throw asAnswer(err, res);
    }
  };
}
