import { once } from 'node:events';
import {
  eventExportQuerySchema,
  eventHistogramQuerySchema,
  eventsQuerySchema,
  eventValuesQuerySchema,
  MAX_EXPORTED_EVENTS,
  uuidParamsSchema,
  type EventHistogram,
  type EventsQuery,
  type EventValues,
} from '@centinela/shared';
import { Router, type Response } from 'express';
import { recordAudit } from '../auth/audit.js';
import { authOf } from '../auth/guard.js';
import { allow } from '../auth/roles.js';
import { EXPORT_TYPES, exportEvents } from '../db/event-export.js';
import {
  countEvents,
  eventHistogram,
  frequentValues,
  getEvent,
  listEvents,
  type EventConditions,
} from '../db/events-read.js';
import {
  createSearches,
  SearchAbandoned,
  SearchTimeout,
  TooManySearches,
  type RunSearch,
} from '../db/search-reader.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { clientIp } from '../security/client-ip.js';
import { checkIp, checkSearch, parseCursor, resolveTimeRange } from './query.js';

/** What a query asks of the events, checked; the same for a page, for counts and for a file. */
function conditionsOf(query: Omit<EventsQuery, 'cursor' | 'limit'>): EventConditions {
  return {
    ...resolveTimeRange(query),
    source: query.source,
    host: query.host,
    user: query.user,
    ip: checkIp(query.ip),
    action: query.action,
    outcome: query.outcome,
    search: checkSearch(query.q),
  };
}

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

/**
 * Events (ARCHITECTURE §9): search with keyset pagination, one event, how many a search finds
 * and when, the most frequent values of their fields, and a file with them.
 */
export function createEventsRouter({
  pool,
  searchLimits,
}: Pick<AppDeps, 'pool' | 'searchLimits'>): Router {
  const router = Router();
  const searches = createSearches(pool, searchLimits);

  /** Runs the searches of a request, for as long as somebody waits for its answer. */
  function searchesOf(res: Response): RunSearch {
    const run = searches(leftBy(res));
    return async (search) => {
      try {
        return await run(search);
      } catch (err) {
        throw asAnswer(err, res);
      }
    };
  }

  router.get('/events', allow('viewer'), async (req, res) => {
    const query = validate(eventsQuerySchema, req.query, 'query');
    const filter = {
      ...conditionsOf(query),
      after: parseCursor(query.cursor),
      limit: query.limit,
    };
    res.json(await searchesOf(res)((db) => listEvents(db, filter)));
  });

  router.get('/events/values', allow('viewer'), async (req, res) => {
    const query = validate(eventValuesQuerySchema, req.query, 'query');
    const conditions = conditionsOf(query);
    const values: EventValues = await searchesOf(res)((db) =>
      frequentValues(db, query.fields, conditions, query.limit),
    );
    res.json(values);
  });

  router.get('/events/histogram', allow('viewer'), async (req, res) => {
    const query = validate(eventHistogramQuerySchema, req.query, 'query');
    const conditions = conditionsOf(query);
    const histogram: EventHistogram = await searchesOf(res)((db) =>
      eventHistogram(db, conditions, query),
    );
    res.json(histogram);
  });

  router.get('/events/export', allow('analyst'), async (req, res) => {
    const query = validate(eventExportQuerySchema, req.query, 'query');
    const { format, ...asked } = query;
    // Asked with the end of the period fixed, so every page is of the same events.
    const conditions = conditionsOf(query);
    const run = searchesOf(res);
    const found = await run((db) => countEvents(db, conditions, MAX_EXPORTED_EVENTS + 1));
    const partial = found > MAX_EXPORTED_EVENTS;
    await recordAudit(pool, {
      actor: authOf(res).session.account.username,
      action: 'events.export',
      ip: clientIp(req),
      details: {
        ...Object.fromEntries(Object.entries(asked).filter(([, value]) => value !== undefined)),
        from: conditions.from.toISOString(),
        to: conditions.to.toISOString(),
        format,
        events: Math.min(found, MAX_EXPORTED_EVENTS),
      },
    });
    const day = conditions.to.toISOString().slice(0, 10);
    const name = `events-${day}${partial ? `-newest-${MAX_EXPORTED_EVENTS}` : ''}.${format}`;
    res.setHeader('Content-Type', EXPORT_TYPES[format]);
    res.setHeader('Content-Disposition', `attachment; filename="${name}"`);
    try {
      for await (const piece of exportEvents(run, conditions, format)) {
        if (!res.write(piece)) await Promise.race([once(res, 'drain'), once(res, 'close')]);
      }
    } catch (err) {
      // Otherwise the connection is cut, so half a file is never taken for a whole one.
      if (!res.destroyed) throw err;
    }
    res.end();
  });

  router.get('/events/:id', allow('viewer'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const event = await getEvent(pool, id);
    if (!event) throw new HttpError(404, 'Event not found');
    res.json(event);
  });

  return router;
}
