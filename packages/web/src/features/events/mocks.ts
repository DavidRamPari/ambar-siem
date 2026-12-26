/**
 * MSW handlers for the events and the saved searches, used in tests and with
 * VITE_USE_MOCKS=true. Queries are validated with the shared schemas and searches with the
 * shared parser, as the server does.
 */
import {
  eventExportQuerySchema,
  eventHistogramQuerySchema,
  eventsQuerySchema,
  eventValuesQuerySchema,
  parseSearch,
  savedSearchBodySchema,
  SEARCH_ERRORS,
  uuidParamsSchema,
  type SavedSearch,
} from '@centinela/shared';
import { http, HttpResponse } from 'msw';
import type { z } from 'zod';
import type { MockDb } from '../../mocks/fixtures/build';
import { eventHistogram, eventValues, listEvents } from '../../mocks/queries';
import { jsonBody, problem, queryObject, validationProblem } from '../../mocks/respond';
import { audit, MOCK_USERNAME, mockActor } from '../auth/mocks';

const HOUR = 60 * 60 * 1000;

const mockId = (n: number) => `01930f6e-8a4b-7c2d-9e1f-5ea4c${n.toString(16).padStart(7, '0')}`;

const initialSearches = (): SavedSearch[] => [
  {
    id: mockId(1),
    name: 'Failed sign-ins',
    q: 'action:ssh_login outcome:failure',
    createdBy: MOCK_USERNAME,
    createdAt: new Date(Date.now() - 50 * HOUR).toISOString(),
  },
  {
    id: mockId(2),
    name: 'Web errors without the health check',
    q: 'sc-status>=500 not "GET /health"',
    createdBy: MOCK_USERNAME,
    createdAt: new Date(Date.now() - 3 * HOUR).toISOString(),
  },
];

let searches = initialSearches();
let nextId = 10;

export function resetEventsMock(): void {
  searches = initialSearches();
  nextId = 10;
}

/** The saved searches the mock has now (tests read and change it). */
export function mockSearches(): SavedSearch[] {
  return searches;
}

function mistakeIn(q: string | undefined) {
  const parsed = parseSearch(q ?? '');
  if (parsed.ok) return undefined;
  const { code, position } = parsed.error;
  const message = `${SEARCH_ERRORS[code]} (character ${position + 1})`;
  return problem(400, 'Bad Request', 'Invalid query', [{ path: 'q', message }]);
}

export function createEventsHandlers(getDb: () => MockDb) {
  /** A route that answers a query about the events with what `answer` makes of it. */
  const query = <T extends z.ZodType<{ q?: string | undefined }>>(
    path: string,
    schema: T,
    answer: (db: MockDb, query: z.infer<T>) => Response,
  ) =>
    http.get(path, ({ request }) => {
      const parsed = schema.safeParse(queryObject(request));
      if (!parsed.success) return validationProblem(parsed.error);
      return mistakeIn(parsed.data.q) ?? answer(getDb(), parsed.data);
    });

  return [
    query('/api/events', eventsQuerySchema, (db, asked) =>
      HttpResponse.json(listEvents(db, asked)),
    ),
    query('/api/events/values', eventValuesQuerySchema, (db, asked) =>
      HttpResponse.json(eventValues(db, asked)),
    ),
    query('/api/events/histogram', eventHistogramQuerySchema, (db, asked) =>
      HttpResponse.json(eventHistogram(db, asked)),
    ),
    // One JSON object per line whatever the format: enough to see that something downloads.
    query('/api/events/export', eventExportQuerySchema, (db, asked) => {
      const { items } = listEvents(db, { ...asked, limit: 200 });
      return new HttpResponse(items.map((event) => `${JSON.stringify(event)}\n`).join(''), {
        headers: {
          'Content-Type': 'application/x-ndjson; charset=utf-8',
          'Content-Disposition': 'attachment; filename="events.ndjson"',
        },
      });
    }),

    http.get('/api/events/:id', ({ params }) => {
      const parsed = uuidParamsSchema.safeParse(params);
      if (!parsed.success) return validationProblem(parsed.error);
      const event = getDb().events.find((e) => e.id === parsed.data.id);
      return event ? HttpResponse.json(event) : problem(404, 'Not Found', 'No such event.');
    }),

    http.get('/api/searches', () =>
      HttpResponse.json({
        items: [...searches].sort((a, b) => (a.name.toLowerCase() < b.name.toLowerCase() ? -1 : 1)),
      }),
    ),

    http.post('/api/searches', async ({ request }) => {
      const body = savedSearchBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const mistake = mistakeIn(body.data.q);
      if (mistake) return mistake;
      const { name, q } = body.data;
      if (searches.some((search) => search.name.toLowerCase() === name.toLowerCase())) {
        return problem(409, 'Conflict', 'A saved search with this name exists');
      }
      nextId += 1;
      const saved: SavedSearch = {
        id: mockId(nextId),
        name,
        q,
        createdBy: mockActor(),
        createdAt: new Date().toISOString(),
      };
      searches = [...searches, saved];
      audit({
        actor: mockActor(),
        action: 'search.save',
        target: saved.id,
        details: { name, q },
      });
      return HttpResponse.json(saved, { status: 201 });
    }),

    http.delete('/api/searches/:id', ({ params }) => {
      const parsed = uuidParamsSchema.safeParse(params);
      if (!parsed.success) return validationProblem(parsed.error);
      const search = searches.find(({ id }) => id === parsed.data.id);
      if (!search) return problem(404, 'Not Found', 'Saved search not found');
      searches = searches.filter(({ id }) => id !== search.id);
      audit({
        actor: mockActor(),
        action: 'search.delete',
        target: search.id,
        details: { name: search.name, q: search.q },
      });
      return new HttpResponse(null, { status: 204 });
    }),
  ];
}
