/** Asking an AI for the summary of a case (S37): what is seen before, what is sent and what stays. */
import { SUMMARY_ERRORS, type CaseSummaryBody, type SummaryWriter } from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import { mockCaseOf, mockSummaryWriter } from '../src/features/cases/mocks';
import { summaryProblem } from '../src/features/cases/problem';
import { ApiError } from '../src/api/client';
import { mockDb } from '../src/mocks/handlers';
import { problem } from '../src/mocks/respond';
import { violations } from './axe';
import { renderApp } from './render';
import { server } from './setup';

const INSIDE: SummaryWriter = { host: '10.0.0.5:11434', model: 'small:8b', inside: true };
const OUTSIDE: SummaryWriter = { host: 'ai.example.com', model: 'big-1', inside: false };

function openCase() {
  const db = mockDb();
  for (const { id } of db.alerts) {
    const found = mockCaseOf(db, id);
    if (found?.state === 'open') return { ...found, path: `/cases/${found.id}` };
  }
  throw new Error('there is no open case');
}

/** The bodies of what is asked for. */
function captureAsked() {
  const asked: CaseSummaryBody[] = [];
  server.events.on('request:start', ({ request }) => {
    if (request.method !== 'POST' || !request.url.endsWith('/summary')) return;
    void request
      .clone()
      .json()
      .then((body: CaseSummaryBody) => asked.push(body));
  });
  return asked;
}

const timeline = () => screen.findByRole('list', { name: 'What happened and what was done' });
const openDrawer = async (user: ReturnType<typeof userEvent.setup>) => {
  await user.click(await screen.findByRole('button', { name: 'Ask for a summary' }));
  return screen.findByRole('dialog', { name: 'Ask an AI for a summary' });
};

describe('the summary that an AI writes', () => {
  it('is not spoken of where the server has no AI', async () => {
    renderApp({ path: openCase().path, language: 'en' });
    await timeline();
    expect(screen.queryByRole('button', { name: 'Ask for a summary' })).toBeNull();
    expect(document.body).not.toHaveTextContent(/\bAI\b/);
  });

  it('shows all that is going to be sent, sends that, and leaves what comes back in the case', async () => {
    mockSummaryWriter(OUTSIDE);
    const asked = captureAsked();
    const user = userEvent.setup();
    const { path, title } = openCase();
    renderApp({ path, language: 'en' });
    const drawer = await openDrawer(user);
    expect(drawer).toHaveTextContent('big-1 writes it, in ai.example.com. It is outside of');
    const sent = await within(drawer).findByLabelText('This is all that is sent');
    expect(sent).toHaveTextContent('PERSON-1 did');
    expect(sent).not.toHaveTextContent(title);
    expect(drawer).toHaveTextContent('2 names have a label in their place');
    expect(await violations()).toEqual([]);

    // With what people wrote, the text is another one, and so is what is sent.
    await user.click(within(drawer).getByRole('checkbox', { name: 'Send what people wrote too' }));
    await waitFor(() => expect(sent).toHaveTextContent(title));
    expect(asked).toEqual([]);
    await user.click(within(drawer).getByRole('button', { name: 'Send it and ask' }));

    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(asked).toEqual([
      { lang: 'en', written: true, sha256: expect.stringMatching(/^1\d{63}$/) as string },
    ]);
    const entry = (
      await within(await timeline()).findByText(/^An AI \(big-1\) wrote this summary\./)
    ).closest('li');
    expect(entry).toHaveTextContent('asked for it');
    expect(entry).toHaveTextContent('Somebody guessed a password and got in.');
    expect(entry).toHaveTextContent('An AI can be wrong.');
  });

  it('says how much of what people wrote is hidden', async () => {
    mockSummaryWriter(OUTSIDE);
    const user = userEvent.setup();
    const { path } = openCase();
    server.use(
      http.get(`/api${path}/summary`, ({ request }) => {
        const written = new URL(request.url).searchParams.get('written') === 'true';
        return HttpResponse.json({
          writer: OUTSIDE,
          instructions: 'Write it.',
          facts: written ? 'The USER-1 USER-2 was patched' : 'CASE 7',
          labels: 8,
          written: written ? { words: 1036, labels: 12 } : { words: 0, labels: 0 },
          sha256: '0'.repeat(64),
        });
      }),
    );
    renderApp({ path, language: 'en' });
    const drawer = await openDrawer(user);
    await within(drawer).findByText('CASE 7');
    expect(drawer).not.toHaveTextContent('In what people wrote');
    await user.click(within(drawer).getByRole('checkbox', { name: 'Send what people wrote too' }));
    await waitFor(() =>
      expect(drawer).toHaveTextContent('In what people wrote, 12 of 1,036 words are labels.'),
    );
  });

  it('says so when nothing leaves the network, in Spanish too', async () => {
    mockSummaryWriter(INSIDE);
    const user = userEvent.setup();
    renderApp({ path: openCase().path, language: 'es' });
    await user.click(await screen.findByRole('button', { name: 'Pedir un resumen' }));
    const drawer = await screen.findByRole('dialog', { name: 'Pedir un resumen a una IA' });
    expect(drawer).toHaveTextContent(
      'Lo escribe small:8b, en 10.0.0.5:11434. Está en tu propia red, así que nada sale de ella.',
    );
  });

  it('shows the new text when the case changed while somebody was reading', async () => {
    mockSummaryWriter(OUTSIDE);
    const user = userEvent.setup();
    const { id, path } = openCase();
    renderApp({ path, language: 'en' });
    const drawer = await openDrawer(user);
    const sent = await within(drawer).findByLabelText('This is all that is sent');
    const before = sent.textContent;
    await fetch(`/api/cases/${id}/comments`, { method: 'POST', body: '{"text":"Look here"}' });
    await user.click(within(drawer).getByRole('button', { name: 'Send it and ask' }));
    expect(
      await within(drawer).findByText(/^Somebody did something in the case while you were reading/),
    ).toBeInTheDocument();
    expect(sent.textContent).not.toBe(before);
    // And now that one can be sent.
    await user.click(within(drawer).getByRole('button', { name: 'Send it and ask' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  });

  it('says why there is none, and it can be asked for again', async () => {
    mockSummaryWriter(OUTSIDE);
    server.use(
      http.post(
        '/api/cases/:id/summary',
        () =>
          problem(502, 'It was not written', undefined, [{ path: 'not_allowed', message: '401' }]),
        { once: true },
      ),
    );
    const user = userEvent.setup();
    renderApp({ path: openCase().path, language: 'en' });
    const drawer = await openDrawer(user);
    await within(drawer).findByLabelText('This is all that is sent');
    await user.click(within(drawer).getByRole('button', { name: 'Send it and ask' }));
    expect(
      await within(drawer).findByText(
        'ai.example.com did not take the key. Whoever installed Ámbar has to change it. It answered 401.',
      ),
    ).toBeInTheDocument();
    await user.click(within(drawer).getByRole('button', { name: 'Send it and ask' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  });

  it('has words for everything that can go wrong', () => {
    const { i18n } = renderApp({ path: '/cases', language: 'en' });
    for (const code of SUMMARY_ERRORS) {
      const error = new ApiError(502, {
        type: 'about:blank',
        title: 'Bad Gateway',
        status: 502,
        errors: [{ path: code, message: '' }],
      });
      expect(summaryProblem(i18n.t, error, 'ai.example.com')).toContain('ai.example.com');
    }
  });

  it('is in the report of the case, where it says that an AI wrote it', async () => {
    mockSummaryWriter(OUTSIDE);
    const { id } = openCase();
    const draft = (await (await fetch(`/api/cases/${id}/summary`)).json()) as { sha256: string };
    await fetch(`/api/cases/${id}/summary`, {
      method: 'POST',
      body: JSON.stringify({ sha256: draft.sha256 }),
    });
    renderApp({ path: `/cases/${id}/report`, language: 'en' });
    expect(await screen.findByText(/^An AI \(big-1\) wrote this summary\./)).toBeInTheDocument();
    expect(screen.getByText(/Somebody guessed a password and got in\./)).toBeInTheDocument();
  });
});
