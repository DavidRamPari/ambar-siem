/**
 * MSW handlers for the archive of events (S22), used in tests and with VITE_USE_MOCKS=true.
 * The month before the events of the mock is archived, and of the days that are asked for one
 * is back each time somebody looks.
 */
import {
  archiveQuerySchema,
  releaseBodySchema,
  restoreBodySchema,
  type ArchivedDay,
  type ArchiveResponse,
} from '@centinela/shared';
import { http, HttpResponse } from 'msw';
import { jsonBody, problem, queryObject, validationProblem } from '../../mocks/respond';
import { audit, MOCK_USERNAME } from '../auth/mocks';

const DAY_MS = 24 * 60 * 60 * 1000;
/** The days that the mock has archived, back from now. */
export const ARCHIVED = { from: 70, to: 41 } as const;

export const dayAgo = (n: number): string =>
  new Date(Date.now() - n * DAY_MS).toISOString().slice(0, 10);

const newDays = (): ArchivedDay[] =>
  Array.from({ length: ARCHIVED.from - ARCHIVED.to + 1 }, (_, index) => {
    const events = 41_200 + ((index * 7919) % 9000);
    return {
      day: dayAgo(ARCHIVED.from - index),
      events,
      bytes: events * 62,
      storedBytes: events * 1100,
      state: 'archived',
      until: null,
      problem: null,
    };
  });

let archive: ArchiveResponse = { enabled: true, problem: null, days: newDays() };

export function resetArchiveMock(): void {
  archive = { enabled: true, problem: null, days: newDays() };
}

/** What the mock has now (tests read and change it). */
export const mockArchive = (): ArchiveResponse => archive;

interface Range {
  from?: string | undefined;
  to?: string | undefined;
}
const within =
  ({ from = '', to = '9' }: Range) =>
  ({ day }: ArchivedDay) =>
    day >= from && day <= to;

/** Changes the days of a range; returns how many it has. */
function change(range: Range, changed: (day: ArchivedDay) => ArchivedDay): number {
  const inside = within(range);
  archive = { ...archive, days: archive.days.map((day) => (inside(day) ? changed(day) : day)) };
  return archive.days.filter(inside).length;
}

const answer = (range: Range) =>
  HttpResponse.json({ ...archive, days: archive.days.filter(within(range)) });

/** What the server does by itself: a day comes back, and those whose time is over leave. */
function goOn(): void {
  const next = archive.days.filter(({ state }) => state === 'waiting').at(-1)?.day;
  change({}, (day) => {
    if (day.day === next) return { ...day, state: 'restored' };
    const over = day.state === 'restored' && Date.parse(day.until ?? '') <= Date.now();
    return over ? { ...day, state: 'archived', until: null } : day;
  });
}

export function createArchiveHandlers() {
  return [
    http.get('/api/archive', ({ request }) => {
      const query = archiveQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      const response = answer(query.data);
      goOn();
      return response;
    }),

    http.post('/api/archive/restore', async ({ request }) => {
      const body = restoreBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const { keepDays, ...range } = body.data;
      if (!archive.enabled) return problem(409, 'Conflict', 'The server keeps no archive');
      const until = new Date(Date.now() + keepDays * DAY_MS).toISOString();
      const days = change(range, (day) => ({
        ...day,
        state: day.state === 'restored' ? 'restored' : 'waiting',
        until,
        problem: null,
      }));
      if (days === 0) {
        return problem(404, 'Not Found', 'No day of that range is in the archive');
      }
      audit({
        actor: MOCK_USERNAME,
        action: 'events.restore',
        target: null,
        details: { ...range, days, keepDays },
      });
      return new HttpResponse(answer(range).body, {
        status: 202,
        headers: { 'content-type': 'application/json' },
      });
    }),

    http.post('/api/archive/release', async ({ request }) => {
      const body = releaseBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const now = new Date().toISOString();
      const asked = archive.days
        .filter(within(body.data))
        .filter(({ state }) => state !== 'archived');
      change(body.data, (day) =>
        day.state === 'restored'
          ? { ...day, until: now }
          : { ...day, state: 'archived', until: null, problem: null },
      );
      if (asked.length > 0) {
        audit({
          actor: MOCK_USERNAME,
          action: 'events.release',
          target: null,
          details: { ...body.data, days: asked.length },
        });
      }
      return answer(body.data);
    }),
  ];
}
