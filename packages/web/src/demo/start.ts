/**
 * The dashboard with no server behind it, for the demo on the web (docs/decisions/S51.md). What it
 * asks of the API is answered in the page by the same handlers as in the tests, with data that is
 * invented. Nothing that somebody does there leaves their browser, and it is as it was when they
 * open it again.
 */
import {
  inShortQuerySchema,
  playbookQuerySchema,
  type InShortResponse,
  type PlaybookResponse,
} from '@centinela/shared';
import { getResponse, http, HttpResponse } from 'msw';
import { API_BASE } from '../api/client';
import { takeAnyPassword } from '../features/auth/account-mocks';
import type { LiveSource } from '../features/live/live-source';
import { initialLanguage, isLanguage } from '../i18n';
import { downloadText } from '../lib/download';
import { createMockDb } from '../mocks/fixtures/build';
import { handlers, mockDb, replaceMockDb } from '../mocks/handlers';
import { createMockLiveSource } from '../mocks/live';
import { problem, queryObject } from '../mocks/respond';
import { sayIn } from './words';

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

/** And so is what each one says in a sentence, all in one file. */
const inShort = (ask: typeof fetch) =>
  http.get(`${API_BASE}/playbooks/in-short`, async ({ request }) => {
    const { lang, rules } = inShortQuerySchema.parse(queryObject(request));
    const file = await ask(`${import.meta.env.BASE_URL}playbooks/in-short.json`);
    const said = (file.ok ? await file.json() : {}) as Record<string, Record<string, string>>;
    const items = rules.flatMap((ruleId) => {
      const text = said[ruleId]?.[lang];
      return text === undefined ? [] : [{ ruleId, text }];
    });
    return HttpResponse.json({ items } satisfies InShortResponse);
  });

/**
 * A link to a file of the API is followed by the browser and not by the page, and here there is
 * nobody to answer it: the page asks for the file and offers it.
 */
function offerFiles(event: MouseEvent): void {
  const link = event.target instanceof Element ? event.target.closest('a[download]') : null;
  if (!(link instanceof HTMLAnchorElement) || !link.pathname.startsWith(`${API_BASE}/`)) return;
  event.preventDefault();
  void window.fetch(link.href).then(async (answer) => {
    const given = /filename="([^"]+)"/.exec(answer.headers.get('content-disposition') ?? '')?.[1];
    const type = answer.headers.get('content-type') ?? undefined;
    if (answer.ok) downloadText(given ?? link.download, await answer.text(), type);
  });
}

/** An answer, with what the people of the company wrote in the language of the page. */
async function inItsLanguage(answer: Response): Promise<Response> {
  if (!/^application\/json\b/.test(answer.headers.get('content-type') ?? '')) return answer;
  const { lang } = document.documentElement;
  const said = sayIn(isLanguage(lang) ? lang : initialLanguage(), await answer.json());
  const { status, headers } = answer;
  return new Response(JSON.stringify(said), { status, headers });
}

/** Takes the place of the server for the requests of the page, and gives its live alerts. */
export function startDemo(): LiveSource {
  replaceMockDb(createMockDb({ ordinary: ORDINARY }));
  // Whoever signs out comes back in with any name and any password: as one of the accounts, to
  // see what it sees, or as the first.
  takeAnyPassword();
  const ask = window.fetch.bind(window);
  const all = [guides(ask), inShort(ask), ...handlers];
  window.fetch = async (input, init) => {
    const request = new Request(input, init);
    if (!new URL(request.url).pathname.startsWith(`${API_BASE}/`)) return ask(request);
    const answer = await getResponse(all, request);
    return answer ? inItsLanguage(answer) : new Response(null, { status: 404 });
  };
  document.addEventListener('click', offerFiles);
  return createMockLiveSource(mockDb);
}
