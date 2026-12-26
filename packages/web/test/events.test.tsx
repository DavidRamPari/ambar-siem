import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mockSearches } from '../src/features/events/mocks';
import { mockDb } from '../src/mocks/handlers';
import { currentSearch, renderApp } from './render';
import { server } from './setup';
import { phoneWindow, wideWindow } from './viewport';

async function eventRows() {
  const table = await screen.findByRole('table', { name: /Events, newest first/ });
  return within(table).getAllByRole('row').slice(1);
}

const searchBox = (name = 'Search the events') => screen.getByRole('textbox', { name });

/** Query strings of every GET /api/events the page sends. */
function recordEventRequests(): URLSearchParams[] {
  const seen: URLSearchParams[] = [];
  server.events.on('request:start', ({ request }) => {
    const url = new URL(request.url);
    if (url.pathname === '/api/events') seen.push(url.searchParams);
  });
  return seen;
}

describe('events page', () => {
  it('reads its search from the URL and sends it to the API', async () => {
    const requests = recordEventRequests();
    renderApp({
      path: `/events?q=${encodeURIComponent('host:db-01 outcome:failure')}&range=7d`,
      language: 'en',
    });
    const rows = await eventRows();
    expect(rows.length).toBeGreaterThan(0);
    for (const row of rows) expect(row).toHaveTextContent('db-01');

    expect(searchBox()).toHaveValue('host:db-01 outcome:failure');
    expect(screen.getByLabelText('Time range')).toHaveValue('7d');
    const last = requests.at(-1);
    expect(last?.get('q')).toBe('host:db-01 outcome:failure');
    expect(Date.now() - Date.parse(last?.get('from') ?? '')).toBeGreaterThan(6.9 * 24 * 3600_000);
  });

  it('writes in the box what a link names by itself', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({
      path: '/events?q=Failed&ip=203.0.113.45&source=linux_auth&host=',
      language: 'en',
    });
    await eventRows();
    expect(searchBox()).toHaveValue('Failed ip:203.0.113.45 source:linux_auth');
    await user.type(searchBox(), ' user:root{Enter}');
    expect(router.state.location.search).toBe(
      `?${new URLSearchParams({ q: 'Failed ip:203.0.113.45 source:linux_auth user:root' }).toString()}`,
    );
    expect(searchBox()).toHaveFocus();
  });

  it('searches with Enter or the button, and clears', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/events', language: 'en' });
    await eventRows();
    await user.type(searchBox(), 'ip:203.0.113.45 "Failed password"');
    expect(router.state.location.search).toBe('');
    await user.click(screen.getByRole('button', { name: 'Search' }));
    expect(currentSearch(router).get('q')).toBe('ip:203.0.113.45 "Failed password"');
    await waitFor(async () => {
      const rows = await eventRows();
      expect(rows).toHaveLength(12);
      for (const row of rows) expect(row).toHaveTextContent('203.0.113.45');
    });
    await user.click(screen.getByRole('button', { name: 'Clear the search' }));
    expect(router.state.location.search).toBe('');
    expect(searchBox()).toHaveValue('');
    expect(searchBox()).toHaveFocus();
  });

  it('points at a mistake before asking anything, until it is corrected', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/events', language: 'en' });
    await eventRows();
    const requests = recordEventRequests();
    await user.type(searchBox(), 'user:(root or');
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    await user.keyboard('{Enter}');
    const problem = screen.getByRole('alert');
    expect(problem).toHaveTextContent('Something is missing here (character 14).');
    expect(searchBox()).toBeInvalid();
    expect(searchBox()).toHaveAccessibleDescription(problem.textContent ?? '');
    expect(router.state.location.search).toBe('');
    expect(requests).toEqual([]);

    await user.type(searchBox(), ' admin)');
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(searchBox()).toBeValid();
    await user.keyboard('{Enter}');
    expect(currentSearch(router).get('q')).toBe('user:(root or admin)');
  });

  it('says what is wrong with the search of a link, and asks for nothing', async () => {
    const requests = recordEventRequests();
    renderApp({ path: '/events?q=%22never+closed', language: 'en' });
    expect(await screen.findByText('This search has a mistake')).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent(
      'This quote is never closed (character 1).',
    );
    expect(requests).toEqual([]);
  });

  it('draws fields and operators apart, in a copy that only the eyes find', async () => {
    renderApp({ path: '/events?q=user%3Aroot+or+%3Cb%3E', language: 'en' });
    await eventRows();
    const copy = document.querySelector('[data-search-copy]');
    expect(copy).toHaveAttribute('aria-hidden', 'true');
    expect(copy?.textContent.replace('\u200b', '')).toBe('user:root or <b>');
    const pieces = [...(copy?.children ?? [])].map((piece) => [piece.textContent, piece.className]);
    expect(pieces).toEqual([
      ['user', 'text-link'],
      [':root ', ''],
      ['or', 'text-accent-text'],
      [' <b>', ''],
    ]);
  });

  it('teaches the language with examples to start from', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/events', language: 'en' });
    await eventRows();
    await user.click(screen.getByRole('button', { name: 'How to search' }));
    await user.click(screen.getByRole('button', { name: 'Use the example user:root' }));
    expect(searchBox()).toHaveValue('user:root');
    expect(searchBox()).toHaveFocus();
    // It is there to be changed: nothing is searched for yet.
    expect(router.state.location.search).toBe('');
  });

  it('pages through results with the keyset cursor', async () => {
    const user = userEvent.setup();
    const requests = recordEventRequests();
    renderApp({ path: '/events', language: 'en' });
    expect(await eventRows()).toHaveLength(50);
    await user.click(screen.getByRole('button', { name: 'Load more' }));
    await waitFor(async () => expect(await eventRows()).toHaveLength(100));
    expect(requests.at(-1)?.get('cursor')).toMatch(/^[A-Za-z0-9_-]+$/);
  });

  it('opens the drawer from the keyboard, traps focus and closes with Escape', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/events', language: 'en' });
    const rows = await eventRows();
    rows[0]?.focus();
    await user.keyboard('{ArrowDown}{ArrowDown}{ArrowUp}');
    expect(rows[1]).toHaveFocus();
    await user.keyboard('{Enter}');

    const dialog = await screen.findByRole('dialog', { name: 'Event detail' });
    const id = rows[1]?.getAttribute('data-row-id') ?? '';
    expect(currentSearch(router).get('event')).toBe(id);
    expect(await within(dialog).findByText(id)).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Close' })).toHaveFocus();

    // Tab cycles inside the dialog.
    for (let i = 0; i < 8; i += 1) {
      await user.tab();
      expect(dialog.contains(document.activeElement)).toBe(true);
    }
    await user.tab({ shift: true });
    expect(dialog.contains(document.activeElement)).toBe(true);

    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(currentSearch(router).get('event')).toBeNull();
    expect(rows[1]).toHaveFocus();
  });

  it('opens one event from a link and shows its raw message and fields', async () => {
    const event = mockDb().events.find((e) => e.action === 'sudo_not_in_sudoers');
    renderApp({ path: `/events?event=${event?.id ?? ''}`, language: 'en' });
    const dialog = await screen.findByRole('dialog', { name: 'Event detail' });
    expect(await within(dialog).findByText(event?.message ?? 'missing')).toBeInTheDocument();
    expect(within(dialog).getByText('sudo.command')).toBeInTheDocument();
  });

  it('begins with the whole of the line that the list cuts, once (S54)', async () => {
    const long = `/usr/bin/curl -s ${'a'.repeat(400)} -o /tmp/k.sh`;
    const { events } = mockDb();
    const run = events.find((e) => e.fields['process.command_line'] !== undefined);
    if (!run) throw new Error('the mock has no such event');
    run.message = '<Event></Event>';
    run.fields = { ...run.fields, 'process.command_line': long };
    delete run.fields['file.path'];
    delete run.fields['destination.ip'];
    renderApp({ path: `/events?event=${run.id}`, language: 'en' });
    const dialog = within(await screen.findByRole('dialog', { name: 'Event detail' }));
    expect(await dialog.findByLabelText('What it says')).toHaveTextContent(long);
    expect(dialog.getByLabelText('Raw message')).toHaveTextContent('<Event></Event>');
  });

  it('says a line that is all there is only once (S54)', async () => {
    const event = mockDb().events.find((e) => e.action === 'sudo_not_in_sudoers');
    if (!event) throw new Error('the mock has no such event');
    event.message = 'something that no parser knows';
    renderApp({ path: `/events?event=${event.id}`, language: 'en' });
    const dialog = within(await screen.findByRole('dialog', { name: 'Event detail' }));
    expect(await dialog.findAllByText('something that no parser knows')).toHaveLength(1);
    expect(dialog.queryByLabelText('What it says')).toBeNull();
  });

  it('says when the command line of the parent process was completed (S15b)', async () => {
    const event = mockDb().events.find((e) => e.source === 'sysmon_linux');
    renderApp({ path: `/events?event=${event?.id ?? ''}`, language: 'en' });
    const dialog = await screen.findByRole('dialog', { name: 'Event detail' });
    expect(
      await within(dialog).findByText(/Sysmon logged only “\/bin\/bash”\. Ámbar took the rest/),
    ).toBeInTheDocument();
    const row = within(dialog).getByRole('rowheader', { name: 'ParentCommandLine' }).closest('tr');
    expect(row).toHaveTextContent('/bin/bash /opt/inventario/bin/export-stock');
    // The buttons are beside the value, in its cell: a column of their own left it no room.
    const cell = within(row as HTMLElement).getByRole('cell');
    expect(within(cell).getAllByRole('button')).toHaveLength(3);
    // What the machine wrote is still what it wrote.
    const raw = within(dialog).getByText(/^\d{4}-.*sysmon: <Event>/);
    expect(raw).toHaveTextContent('<Data Name="ParentCommandLine">/bin/bash</Data>');
  });

  it('narrows the search from the drawer of an event', async () => {
    const user = userEvent.setup();
    const event = mockDb().events.find((e) => e.action === 'sudo_not_in_sudoers');
    const { router } = renderApp({
      path: `/events?q=sudo&event=${event?.id ?? ''}`,
      language: 'en',
    });
    const dialog = await screen.findByRole('dialog', { name: 'Event detail' });
    const name = `Keep the events with user ${event?.user ?? ''}`;
    await user.click(await within(dialog).findByRole('button', { name }));
    expect(currentSearch(router).get('q')).toBe(`sudo user:${event?.user ?? ''}`);
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(searchBox()).toHaveValue(`sudo user:${event?.user ?? ''}`);
  });

  it('shows the events as cards on a phone, each opening its drawer', async () => {
    const restore = phoneWindow();
    try {
      const user = userEvent.setup();
      const { router } = renderApp({ path: '/events', language: 'en' });
      const list = await screen.findByRole('list', { name: /Events, newest first/ });
      expect(screen.queryByRole('table')).not.toBeInTheDocument();
      const cards = within(list).getAllByRole('button');
      expect(cards).toHaveLength(50);
      const first = cards[0] as HTMLElement;
      const id = first.closest('li')?.getAttribute('data-row-id') ?? '';
      const event = mockDb().events.find((e) => e.id === id);
      expect(first).toHaveTextContent(event?.host ?? 'missing');
      await user.click(first);
      expect(await screen.findByRole('dialog', { name: 'Event detail' })).toBeInTheDocument();
      expect(currentSearch(router).get('event')).toBe(id);
    } finally {
      restore();
    }
  });

  it('is ready to write in from the magnifying glass of a phone (S54)', async () => {
    const restore = phoneWindow();
    try {
      const user = userEvent.setup();
      const { router } = renderApp({ path: '/alerts', language: 'es' });
      await user.click(await screen.findByRole('link', { name: 'Buscar eventos' }));
      await waitFor(() => expect(searchBox('Busca en los eventos')).toHaveFocus());
      // Again from there, and not when somebody comes by another way.
      await user.click(screen.getByRole('button', { name: 'Buscar' }));
      await user.click(screen.getByRole('link', { name: 'Buscar eventos' }));
      await waitFor(() => expect(searchBox('Busca en los eventos')).toHaveFocus());
      await act(() => router.navigate('/alerts'));
      await screen.findByRole('heading', { level: 1, name: 'Alertas' });
      await act(() => router.navigate('/events'));
      expect(await screen.findByRole('list', { name: /^Eventos/ })).toBeVisible();
      expect(searchBox('Busca en los eventos')).not.toHaveFocus();
    } finally {
      restore();
    }
  });

  it('waits for a button to show the fields where there is no room beside the events', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/events?q=user%3Aroot', language: 'en' });
    await eventRows();
    expect(screen.queryByRole('region', { name: 'Fields' })).not.toBeInTheDocument();
    const button = screen.getByRole('button', { name: 'Fields' });
    expect(button).toHaveAttribute('aria-expanded', 'false');
    await user.click(button);
    expect(button).toHaveAttribute('aria-expanded', 'true');
    const [first] = await screen.findAllByRole('button', {
      name: /^Leave out the events with host/,
    });
    await user.click(first as HTMLElement);
    expect(currentSearch(router).get('q')).toMatch(/^user:root not host:/);
  });

  it('shows an error state when the API fails, with a retry', async () => {
    server.use(http.get('/api/events', () => new Response('boom', { status: 500 })));
    renderApp({ path: '/events', language: 'en' });
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('500');
    expect(within(alert).getByRole('button', { name: 'Try again' })).toBeInTheDocument();
  });

  it('says what to do when a search takes too long', async () => {
    const tooLong = () =>
      HttpResponse.json(
        {
          type: 'about:blank',
          title: 'Unprocessable Entity',
          status: 422,
          detail: 'The search took longer than 20 seconds',
          errors: [{ path: 'q', message: 'ask for a shorter period' }],
        },
        { status: 422, headers: { 'Content-Type': 'application/problem+json' } },
      );
    server.use(
      http.get('/api/events', tooLong),
      http.get('/api/events/histogram', tooLong),
      http.get('/api/events/values', tooLong),
    );
    const restore = wideWindow();
    try {
      renderApp({ path: '/events?q=*katz*', language: 'en' });
      const alert = await screen.findByRole('alert');
      expect(alert).toHaveTextContent('The search took too long');
      expect(alert).toHaveTextContent('Choose a shorter period');
      expect(
        await screen.findByText(/^There are too many events to count in time\. Choose/),
      ).toBeVisible();
      expect(screen.getByText('There are too many events to count in time.')).toBeVisible();
    } finally {
      restore();
    }
  });

  it('says that nothing matches, and offers to look further back', async () => {
    const restore = wideWindow();
    try {
      const user = userEvent.setup();
      const { router } = renderApp({ path: '/events', language: 'en' });
      expect(await screen.findByRole('region', { name: 'Fields' })).toBeVisible();
      expect(await screen.findByRole('table', { name: 'Events received' })).toBeInTheDocument();
      await act(() => router.navigate('/events?q=nothing-matches-this'));
      expect(await screen.findByText('No events')).toBeInTheDocument();
      // Neither a chart of nothing nor fields without values.
      expect(screen.queryByRole('region', { name: 'Fields' })).not.toBeInTheDocument();
      await waitFor(() =>
        expect(screen.queryByRole('table', { name: 'Events received' })).not.toBeInTheDocument(),
      );
      await user.click(screen.getByRole('button', { name: 'Search in the last 7 days' }));
      expect(router.state.location.search).toBe('?q=nothing-matches-this&range=7d');
      await user.click(await screen.findByRole('button', { name: 'Search in the last 30 days' }));
      await waitFor(() => expect(router.state.location.search).toContain('range=30d'));
      // There is nothing longer to offer.
      expect(screen.queryByRole('button', { name: /^Search in/ })).not.toBeInTheDocument();
    } finally {
      restore();
    }
  });
});

describe('what the events found have in common', () => {
  let restore: () => void;
  beforeEach(() => {
    restore = wideWindow();
  });
  afterEach(() => restore());

  const fields = () => screen.findByRole('region', { name: 'Fields' });
  const field = async (name: string) => within(await fields()).findByRole('region', { name });

  it('counts the values of the common fields, and keeps one or leaves it out', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/events', language: 'en' });
    const outcome = await field('outcome');
    const events = mockDb().events.filter((e) => Date.parse(e.ts) > Date.now() - 24 * 3600_000);
    const failures = events.filter((e) => e.outcome === 'failure').length;
    expect(outcome).toHaveTextContent(`failure${failures.toLocaleString('en-US')}`);

    const keep = { name: 'Keep the events with outcome failure' };
    await user.click(within(outcome).getByRole('button', keep));
    expect(currentSearch(router).get('q')).toBe('outcome:failure');
    await waitFor(async () =>
      expect(within(await field('outcome')).getByText('1 value')).toBeInTheDocument(),
    );
    expect(within(await field('outcome')).getByRole('button', keep)).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    // Pressing it again takes it back; the other one turns it around.
    const leave = { name: 'Leave out the events with outcome failure' };
    await user.click(within(await field('outcome')).getByRole('button', leave));
    expect(currentSearch(router).get('q')).toBe('not outcome:failure');
    await waitFor(async () =>
      expect(within(await field('outcome')).queryByText('failure')).not.toBeInTheDocument(),
    );
  });

  it('shows more values of a field on demand', async () => {
    const user = userEvent.setup();
    const requests: URLSearchParams[] = [];
    server.events.on('request:start', ({ request }) => {
      const url = new URL(request.url);
      if (url.pathname === '/api/events/values') requests.push(url.searchParams);
    });
    renderApp({ path: '/events?range=7d', language: 'en' });
    const ip = await field('ip');
    expect(within(ip).getAllByRole('listitem')).toHaveLength(5);
    await user.click(within(ip).getByRole('button', { name: 'More values' }));
    await waitFor(async () =>
      expect(within(await field('ip')).getAllByRole('listitem').length).toBeGreaterThan(5),
    );
    expect(requests.at(-1)?.get('fields')).toBe('ip');
    expect(requests.at(-1)?.get('limit')).toBe('50');
    await user.click(within(await field('ip')).getByRole('button', { name: 'Fewer values' }));
    expect(within(await field('ip')).getAllByRole('listitem')).toHaveLength(5);
  });

  it('adds a field of the logs, which stays in the URL, and removes it', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/events', language: 'en' });
    await user.type(within(await fields()).getByLabelText('Another field'), 'process.name{Enter}');
    expect(currentSearch(router).get('fields')).toBe('process.name');
    expect(within(await field('process.name')).getAllByRole('listitem').length).toBeGreaterThan(0);
    await user.type(within(await fields()).getByLabelText('Another field'), 'no,such{Enter}');
    expect(currentSearch(router).get('fields')).toBe('process.name,nosuch');
    expect(await field('nosuch')).toHaveTextContent('None of these events has it.');
    const remove = { name: 'Remove the field process.name' };
    await user.click(screen.getByRole('button', remove));
    expect(currentSearch(router).get('fields')).toBe('nosuch');
    await waitFor(async () =>
      expect(
        within(await fields()).queryByRole('region', { name: 'process.name' }),
      ).not.toBeInTheDocument(),
    );
  });
});

describe('how many events a search finds', () => {
  it('says the number and when they were, and links to files with them', async () => {
    renderApp({ path: '/events?q=outcome%3Afailure&range=7d', language: 'en' });
    const from = Date.now() - 7 * 24 * 3600_000;
    const found = mockDb().events.filter(
      (e) => e.outcome === 'failure' && Date.parse(e.ts) >= from,
    ).length;
    const number = await screen.findByText(found.toLocaleString('en-US'), { selector: 'strong' });
    expect(number.parentElement).toHaveTextContent(/events$/);
    const counted = within(await screen.findByRole('table', { name: 'Events received' }))
      .getAllByRole('cell')
      .reduce((sum, cell) => sum + Number(cell.textContent.replaceAll(',', '')), 0);
    expect(counted).toBe(found);

    const csv = screen.getByRole('link', { name: 'Download these events as CSV.' });
    const url = new URL(csv.getAttribute('href') ?? '', 'http://localhost');
    expect(url.pathname).toBe('/api/events/export');
    expect(url.searchParams.get('q')).toBe('outcome:failure');
    expect(url.searchParams.get('format')).toBe('csv');
    expect(Date.parse(url.searchParams.get('from') ?? '')).toBeGreaterThan(from - 60_000);
    expect(csv).toHaveAttribute('download');
    const json = screen.getByRole('link', { name: 'Download these events as JSON.' });
    expect(json.getAttribute('href')).toContain('format=ndjson');
  });

  it('warns that a file takes the newest ones when there are too many', async () => {
    server.use(
      http.get('/api/events/histogram', () => HttpResponse.json({ events: 250_000, overTime: [] })),
    );
    renderApp({ path: '/events', language: 'en' });
    expect(
      await screen.findByRole('link', {
        name: 'Download these events as CSV. The file takes the newest 100,000.',
      }),
    ).toBeInTheDocument();
  });

  it('offers no file when nothing is found', async () => {
    renderApp({ path: '/events?q=nothing-matches-this', language: 'en' });
    expect(await screen.findByText('No events')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /^Download/ })).not.toBeInTheDocument();
  });
});

describe('saved searches', () => {
  it('keeps the search by a name, for the next time', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/events?q=user%3Aroot', language: 'en' });
    await user.click(await screen.findByRole('button', { name: 'Save search' }));
    const name = screen.getByLabelText('Name of the search');
    expect(name).toHaveFocus();
    await user.type(name, 'FAILED sign-ins{Enter}');
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'There is already a saved search with that name.',
    );
    await user.clear(name);
    await user.type(name, 'What root did');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Saved as “What root did”')).toBeInTheDocument();
    expect(mockSearches().at(-1)).toMatchObject({ name: 'What root did', q: 'user:root' });
    // It is kept already, so there is nothing to save.
    await waitFor(() =>
      expect(screen.queryByRole('button', { name: 'Save search' })).not.toBeInTheDocument(),
    );
    expect(await screen.findByRole('button', { name: 'Saved (3)' })).toBeInTheDocument();
  });

  it('opens one over the period that is chosen', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/events?range=7d&q=other', language: 'en' });
    await user.click(await screen.findByRole('button', { name: 'Saved (2)' }));
    const list = screen.getByRole('list', { name: 'Saved searches' });
    await user.click(within(list).getByRole('button', { name: /^Failed sign-ins/ }));
    expect(currentSearch(router).get('q')).toBe('action:ssh_login outcome:failure');
    expect(currentSearch(router).get('range')).toBe('7d');
    expect(searchBox()).toHaveValue('action:ssh_login outcome:failure');
    expect(screen.queryByRole('list', { name: 'Saved searches' })).not.toBeInTheDocument();
  });

  it('forgets one at the second press', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/events', language: 'en' });
    await user.click(await screen.findByRole('button', { name: 'Saved (2)' }));
    await user.click(screen.getByRole('button', { name: 'Delete “Failed sign-ins”' }));
    expect(mockSearches()).toHaveLength(2);
    await user.click(screen.getByRole('button', { name: 'Delete' }));
    expect(await screen.findByRole('button', { name: 'Saved (1)' })).toBeInTheDocument();
    expect(mockSearches().map(({ name }) => name)).toEqual(['Web errors without the health check']);
  });
});
