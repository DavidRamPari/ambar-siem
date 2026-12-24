/**
 * The dashboard with no server behind it, for the demo on the web (docs/decisions/S51.md). What it
 * asks of the API is answered in the page by the same handlers as in the tests, with data that is
 * invented. Nothing that somebody does there leaves their browser, and it is as it was when they
 * open it again.
 */
import { playbookQuerySchema, type PlaybookResponse } from '@centinela/shared';
import { getResponse, http, HttpResponse } from 'msw';
import { API_BASE } from '../api/client';
import { MOCK_PASSWORD, MOCK_USERNAME } from '../features/auth/mocks';
import type { LiveSource } from '../features/live/live-source';
import { createMockDb } from '../mocks/fixtures/build';
import { handlers, mockDb, replaceMockDb } from '../mocks/handlers';
import { createMockLiveSource } from '../mocks/live';
import { problem, queryObject } from '../mocks/respond';

/** Of a company on any day. */
const ORDINARY = { today: 2_400, before: 2_300 };

/** What `scripts/online-demo.ts` writes for each rule: its guide, in both languages. */
type Guide = Pick<PlaybookResponse, 'generated'> & {
  readonly playbooks: Record<PlaybookResponse['lang'], PlaybookResponse['playbook']>;
};

/** The guides are the real ones. Each is a file next to the page. */
const guides = (ask: typeof fetch) =>
  http.get(`${API_BASE}/rules/:id/playbook`, async ({ params, request }) => {
    const { lang } = playbookQuerySchema.parse(queryObject(request));
    const none = () => problem(404, 'Not Found', 'No playbook for this rule');
    const rule = mockDb().rules.find(({ id }) => id === params['id']);
    if (!rule) return none();
    const file = await ask(`${import.meta.env.BASE_URL}playbooks/${rule.id}.json`);
    if (!file.ok) return none();
    const { playbooks, generated } = (await file.json()) as Guide;
    const { id, title, author, url, license } = rule;
    const answer: PlaybookResponse = {
      ruleId: id,
      lang,
      playbook: playbooks[lang],
      rule: { title, author, url, license },
      generated,
      ruleChanged: null,
    };
    return HttpResponse.json(answer);
  });

/** Whoever signs out comes back in with any name and any password. */
const anybody = http.post(`${API_BASE}/auth/login`, ({ request }) => {
  const body = JSON.stringify({ username: MOCK_USERNAME, password: MOCK_PASSWORD });
  return getResponse(handlers, new Request(request, { body }));
});

/** Takes the place of the server for the requests of the page, and gives its live alerts. */
export function startDemo(): LiveSource {
  replaceMockDb(createMockDb({ ordinary: ORDINARY }));
  const ask = window.fetch.bind(window);
  const all = [guides(ask), anybody, ...handlers];
  window.fetch = async (input, init) => {
    const request = new Request(input, init);
    if (!new URL(request.url).pathname.startsWith(`${API_BASE}/`)) return ask(request);
    return (await getResponse(all, request)) ?? new Response(null, { status: 404 });
  };
  return createMockLiveSource(mockDb);
}
