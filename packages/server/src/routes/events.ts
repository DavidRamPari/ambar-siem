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
import { Router } from 'express';
import { recordAudit } from '../auth/audit.js';
import { withTransaction } from '../db/sql.js';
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
import { createSearches } from '../db/search-reader.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { writePiece } from '../http/write-piece.js';
import { clientIp } from '../security/client-ip.js';
import { checkIp, checkSearch, parseCursor, resolveTimeRange } from './query.js';
import { searchesOf } from './searching.js';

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

  router.get('/events', allow('viewer'), async (req, res) => {
    const query = validate(eventsQuerySchema, req.query, 'query');
    const filter = {
      ...conditionsOf(query),
      after: parseCursor(query.cursor),
      limit: query.limit,
    };
    res.json(await searchesOf(searches, res)((db) => listEvents(db, filter)));
  });

  router.get('/events/values', allow('viewer'), async (req, res) => {
    const query = validate(eventValuesQuerySchema, req.query, 'query');
    const conditions = conditionsOf(query);
    const values: EventValues = await searchesOf(
      searches,
      res,
    )((db) => frequentValues(db, query.fields, conditions, query.limit));
    res.json(values);
  });

  router.get('/events/histogram', allow('viewer'), async (req, res) => {
    const query = validate(eventHistogramQuerySchema, req.query, 'query');
    const conditions = conditionsOf(query);
    const histogram: EventHistogram = await searchesOf(
      searches,
      res,
    )((db) => eventHistogram(db, conditions, query));
    res.json(histogram);
  });

  router.get('/events/export', allow('analyst'), async (req, res) => {
    const query = validate(eventExportQuerySchema, req.query, 'query');
    const { format, ...asked } = query;
    // Asked with the end of the period fixed, so every page is of the same events.
    const conditions = conditionsOf(query);
    const run = searchesOf(searches, res);
    const found = await run((db) => countEvents(db, conditions, MAX_EXPORTED_EVENTS + 1));
    const partial = found > MAX_EXPORTED_EVENTS;
    await withTransaction(pool, (client) =>
      recordAudit(client, {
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
      }),
    );
    const day = conditions.to.toISOString().slice(0, 10);
    const name = `events-${day}${partial ? `-newest-${MAX_EXPORTED_EVENTS}` : ''}.${format}`;
    res.setHeader('Content-Type', EXPORT_TYPES[format]);
    res.setHeader('Content-Disposition', `attachment; filename="${name}"`);
    try {
      for await (const piece of exportEvents(run, conditions, format)) await writePiece(res, piece);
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
