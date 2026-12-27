/** Lists of threats (S27): the page, bringing a file, and what an alert says of its addresses. */
import {
  MAX_LIST_NAME_LENGTH,
  MAX_SEARCH_LENGTH,
  parseSearch,
  type IndicatorList,
  type KnownThreat,
} from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import { bodyOf, EMPTY_DRAFT, isPast } from '../src/features/threats/drafts';
import { eventsOfList } from '../src/features/threats/found';
import { mockThreats } from '../src/features/threats/mocks';
import { matchesSearch } from '../src/mocks/event-search';
import { mockDb } from '../src/mocks/handlers';
import { renderApp } from './render';
import { server } from './setup';
import { phoneWindow } from './viewport';

const GOOD = 'Bots que prueban contraseñas';

interface Sent {
  method: string;
  path: string;
  params: Record<string, string>;
  text: string;
}

/** What is asked of the lists, in order. */
function sent(): Sent[] {
  const requests: Sent[] = [];
  server.events.on('request:start', ({ request }) => {
    const { pathname, searchParams } = new URL(request.url);
    if (request.method === 'GET' || !pathname.startsWith('/api/indicators')) return;
    const one = {
      method: request.method,
      path: pathname.replace(/[0-9a-f-]{36}/, ':id'),
      params: Object.fromEntries(searchParams),
      text: '',
    };
    requests.push(one);
    void request
      .clone()
      .text()
      .then((text) => (one.text = text));
  });
  return requests;
}

function openPage(language: 'en' | 'es' = 'en') {
  const user = userEvent.setup();
  return { user, ...renderApp({ path: '/threats', language }) };
}

/** The row of a list, by its name. */
const rowOf = async (name: string) =>
  (await screen.findAllByRole('row')).find((row) => row.textContent.startsWith(name))!;

async function openList(name = GOOD) {
  const requests = sent();
  const view = openPage();
  await view.user.click(await rowOf(name));
  const dialog = within(await screen.findByRole('dialog', { name }));
  return { ...view, dialog, requests };
}

describe('the page', () => {
  it('says of each list what it has, what it found and whether it is good', async () => {
    openPage();
    expect(await rowOf(GOOD)).toHaveTextContent(/2 addresses, 1 name, 1 file212 events.*On$/);
    expect(await rowOf('Lista del año pasado')).toHaveTextContent(/1 name.*Past its date$/);
    expect(await rowOf('De un foro')).toHaveTextContent(/1 address10,000 events.*too much$/);
  });

  it('says what a list is for when there is none', async () => {
    server.use(http.get('/api/indicators/lists', () => HttpResponse.json({ items: [] })));
    openPage();
    expect(await screen.findByText('There are no lists yet')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Add a list' })).toBeEnabled();
  });

  it('says how the look at what is stored goes', async () => {
    const [, , list] = mockThreatsPage();
    const lookBack = {
      state: 'running' as const,
      from: '2026-12-01T00:00:00.000Z',
      to: '2026-12-11T00:00:00.000Z',
      doneFrom: '2026-12-07T00:00:00.000Z',
      events: 1_000,
      found: 0,
    };
    server.use(
      http.get('/api/indicators/lists', () =>
        HttpResponse.json({ items: [{ ...list, lookBack }] }),
      ),
    );
    openPage();
    expect(await screen.findByText('Looking in what is stored: 40%')).toBeVisible();
  });

  it('has a card for each list on a phone', async () => {
    const restore = phoneWindow();
    try {
      const { user } = openPage();
      const card = await screen.findByRole('button', { name: new RegExp(GOOD) });
      expect(screen.queryByRole('table')).toBeNull();
      await user.click(card);
      expect(await screen.findByRole('dialog', { name: GOOD })).toBeVisible();
    } finally {
      restore();
    }
  });
});

/** The lists as the mock has them, to change one. */
function mockThreatsPage(): IndicatorList[] {
  const list = (n: number): IndicatorList => ({
    id: `01a1c0de-0000-7000-8000-00000000000${n}`,
    name: `List ${n}`,
    origin: null,
    terms: null,
    enabled: true,
    days: null,
    goodUntil: null,
    counts: { address: 1, domain: 0, file: 0, expired: 0 },
    createdBy: 'admin',
    createdAt: '2026-12-01T00:00:00.000Z',
    broughtBy: 'admin',
    broughtAt: '2026-12-01T00:00:00.000Z',
    matches: 0,
    lastMatchAt: null,
    lookBack: null,
  });
  return [list(1), list(2), list(3)];
}

describe('a new list', () => {
  it('begins with its name, and says what a file has before it uses it', async () => {
    const requests = sent();
    const { user } = openPage();
    await user.click(await screen.findByRole('button', { name: 'Add a list' }));
    const form = within(await screen.findByRole('dialog', { name: 'New list' }));
    const next = form.getByRole('button', { name: 'Next' });
    expect(next).toBeDisabled();
    await user.type(form.getByLabelText(/^Name/), 'IPsum');
    await user.type(form.getByLabelText(/^Good for how many days/), '7');
    await user.click(next);

    const dialog = within(await screen.findByRole('dialog', { name: 'IPsum' }));
    expect(dialog.getByText('Nothing yet')).toBeVisible();
    await user.click(dialog.getByLabelText('Paste it here'));
    await user.paste('203.0.113.9 3\nhttps://drive.example/x\n10.0.0.1\nevil.example');
    await user.click(dialog.getByRole('button', { name: 'See what it has' }));
    expect(await dialog.findByText(/^1 address, 1 name\. New: 2\. They leave: 0\.$/)).toBeVisible();
    const wrong = dialog.getByText('Line 2:').closest('li')!;
    expect(wrong).toHaveTextContent(/^1 line: a whole web address.*https:\/\/drive\.example\/x$/);
    expect(dialog.getByText('Line 3:').closest('li')).toHaveTextContent(/private network/);

    await user.click(dialog.getByRole('button', { name: 'Use it' }));
    expect(await screen.findByText('List updated: IPsum')).toBeVisible();
    expect(await rowOf('IPsum')).toHaveTextContent(/1 address, 1 name.*On$/);
    const [made, look, use] = requests;
    expect(JSON.parse(made?.text ?? '')).toEqual({ name: 'IPsum', origin: '', terms: '', days: 7 });
    expect(look).toMatchObject({ params: { mode: 'replace', apply: 'false' } });
    expect(use).toMatchObject({ params: { mode: 'replace', apply: 'true' }, text: look?.text });
  });

  it('cannot have the name of another, and nothing that was written is lost', async () => {
    const { user } = openPage();
    await user.click(await screen.findByRole('button', { name: 'Add a list' }));
    const form = within(await screen.findByRole('dialog'));
    await user.type(form.getByLabelText(/^Name/), GOOD.toUpperCase());
    await user.type(form.getByLabelText(/^Terms of use/), 'CC0');
    await user.click(form.getByRole('button', { name: 'Next' }));
    expect(await form.findByRole('alert')).toHaveTextContent('Another list has that name.');
    expect(form.getByLabelText(/^Terms of use/)).toHaveValue('CC0');
  });

  it('takes a whole number of days, or none', () => {
    const draft = { ...EMPTY_DRAFT, name: ' Bots ' };
    expect(bodyOf(draft)).toEqual({ name: 'Bots', origin: '', terms: '', days: null });
    expect(bodyOf({ ...draft, days: '30' })).toMatchObject({ days: 30 });
    for (const days of ['0', '-1', '1.5', 'x', '100000'])
      expect(bodyOf({ ...draft, days })).toBeNull();
    expect(bodyOf({ ...draft, name: '  ' })).toBeNull();
    expect(isPast({ goodUntil: null })).toBe(false);
    expect(isPast({ goodUntil: '2026-01-01T00:00:00.000Z' })).toBe(true);
  });
});

describe('a list that is there', () => {
  it('takes a file as it is, in the place of what it had or added to it', async () => {
    const { user, dialog, requests } = await openList();
    const text = '198.51.100.77\n203.0.113.50\n';
    await user.upload(
      dialog.getByLabelText('Choose a file', { selector: 'input' }),
      new File([text], 'levels-3.txt', { type: 'text/plain' }),
    );
    expect(dialog.getByText('levels-3.txt')).toBeVisible();
    await user.click(dialog.getByRole('button', { name: 'See what it has' }));
    expect(await dialog.findByText(/New: 1\. They leave: 3\./)).toBeVisible();

    // What was said is of another way of doing it.
    await user.click(dialog.getByRole('button', { name: 'Added to what it has' }));
    expect(dialog.queryByRole('button', { name: 'Use it' })).toBeNull();
    await user.click(dialog.getByRole('button', { name: 'See what it has' }));
    expect(await dialog.findByText(/New: 1\. They leave: 0\./)).toBeVisible();
    await user.click(dialog.getByRole('button', { name: 'Use it' }));
    expect(await screen.findByText(`List updated: ${GOOD}`)).toBeVisible();
    expect(requests.map(({ params }) => `${params.mode} ${params.apply}`)).toEqual([
      'replace false',
      'add false',
      'add true',
    ]);
    await waitFor(() => expect(requests.at(-1)?.text).toBe(text));
  });

  it('says which lines go in without their date (S61)', async () => {
    server.use(
      http.post('/api/indicators/lists/:id/file', () =>
        HttpResponse.json({
          found: { address: 2, domain: 0, file: 0 },
          added: 2,
          removed: 0,
          problems: [
            { code: 'bad-date', lines: 2, examples: [{ line: 2, value: '31/12/2026' }] },
            { code: 'unknown', lines: 1, examples: [{ line: 9, value: '?' }] },
          ],
          applied: false,
        }),
      ),
    );
    const { user, dialog } = await openList();
    await user.click(dialog.getByLabelText('Paste it here'));
    await user.paste('ip,expires');
    await user.click(dialog.getByRole('button', { name: 'See what it has' }));
    const undated = (await dialog.findByText('Some lines go in without their date:'))
      .nextElementSibling!;
    expect(undated).toHaveTextContent(/^2 lines: its date is not written like.*31\/12\/2026$/);
    const out = dialog.getByText('Some lines cannot be used and stay out:').nextElementSibling!;
    expect(out.children).toHaveLength(1);
    expect(out).toHaveTextContent(/not an address, a name or a hash/);
  });

  it('changes nothing with a file that has nothing, and says why', async () => {
    const { user, dialog } = await openList();
    await user.click(dialog.getByLabelText('Paste it here'));
    await user.paste('Too many requests');
    await user.click(dialog.getByRole('button', { name: 'See what it has' }));
    expect(await dialog.findByText('There is nothing in it that can be used.')).toBeVisible();
    expect(dialog.queryByRole('button', { name: 'Use it' })).toBeNull();
  });

  it('is turned off and on in one click', async () => {
    const { user, dialog, requests } = await openList();
    await user.click(dialog.getByRole('checkbox', { name: 'Compare the events with this list' }));
    await waitFor(() => expect(dialog.getByText('Off')).toBeVisible());
    expect(JSON.parse(requests.at(-1)?.text ?? '')).toEqual({ enabled: false });
  });

  it('is searched by how an entry begins, and what a list says is text', async () => {
    const { user, dialog, container } = await openList();
    const inside = within(dialog.getByRole('region', { name: 'What it has' }));
    expect(await inside.findByText('203.0.113.0/24')).toBeVisible();
    expect(inside.getByText(/Botnet Sirena <b>vieja<\/b>/)).toBeVisible();
    expect(container.querySelector('b')).toBeNull();
    await user.type(inside.getByRole('searchbox', { name: /^Look for one/ }), 'PAGOS');
    await waitFor(() => expect(inside.queryByText('203.0.113.0/24')).toBeNull());
    expect(inside.getByText('pagos-seguros.example')).toBeVisible();
  });

  it('says what to do with one that finds too much', async () => {
    const { dialog } = await openList('De un foro');
    expect(dialog.getByText(/^10,000 events have had.*Take it out of the file, or/)).toBeVisible();
    // Which one it is, with its events one click away (S61).
    const most = within(await dialog.findByRole('region', { name: 'What it finds most' }));
    expect(await most.findByRole('listitem')).toHaveTextContent('192.0.2.1010,000 events');
    expect(most.getByRole('link', { name: '192.0.2.10' })).toHaveAttribute(
      'href',
      '/events?q=threat.indicator.value%3A192.0.2.10&range=30d',
    );
  });

  it('says how many more there are than those that find most, and nothing when nothing is left', async () => {
    const answer = (values: Array<{ value: string; events: number }>, different: number) =>
      http.get('/api/events/values', () =>
        HttpResponse.json({
          events: 212,
          complete: false,
          fields: [{ field: 'threat.indicator.value', events: 212, different, values }],
        }),
      );
    server.use(answer([{ value: '203.0.113.0/24', events: 200 }], 9));
    const { dialog, unmount } = await openList();
    expect(await dialog.findByText('And 8 more entries.')).toBeVisible();
    expect(dialog.getByText(/^In the last 30 days\. .*212/)).toBeVisible();
    expect(dialog.getByRole('link', { name: '203.0.113.0/24' })).toHaveAttribute(
      'href',
      // Between quotes: without them it would be a search for the addresses of the network.
      '/events?q=threat.indicator.value%3A%22203.0.113.0%2F24%22&range=30d',
    );
    unmount();
    server.use(answer([], 0));
    const again = await openList();
    await waitFor(() =>
      expect(again.dialog.queryByRole('region', { name: 'What it finds most' })).toBeNull(),
    );
  });

  it('is looked for in the events by its whole name, alone or among others', () => {
    const event = mockDb().events[0]!;
    const finds = (list: string, said: string) => {
      const parsed = parseSearch(eventsOfList(list));
      if (!parsed.ok) throw new Error(parsed.error.code);
      return matchesSearch(parsed.search, { ...event, fields: { 'threat.feed.name': said } });
    };
    const name = 'Un "foro", y más*';
    for (const said of [name, `${name}, Otra`, `Una, ${name}`, `Una, ${name}, Otra`]) {
      expect(finds(name, said), said).toBe(true);
    }
    for (const said of ['Otra', `x${name}`, `${name}x`, `Una, x${name}, Otra`]) {
      expect(finds(name, said), said).toBe(false);
    }
    expect(eventsOfList('"'.repeat(MAX_LIST_NAME_LENGTH)).length).toBeLessThan(MAX_SEARCH_LENGTH);
  });

  it('is deleted only when it is said twice', async () => {
    const { user, dialog, requests } = await openList();
    await user.click(dialog.getByRole('button', { name: 'Delete the list' }));
    expect(dialog.getByRole('alert')).toHaveTextContent('Its alerts stay.');
    expect(requests).toEqual([]);
    await user.click(dialog.getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(await screen.findByText(`List deleted: ${GOOD}`)).toBeVisible();
    expect(requests).toMatchObject([{ method: 'DELETE', path: '/api/indicators/lists/:id' }]);
    await waitFor(() => expect(screen.queryByText(GOOD)).toBeNull());
  });

  it('has no accessibility problems', async () => {
    const { dialog } = await openList();
    expect(await dialog.findAllByText('203.0.113.0/24')).toHaveLength(2);
    const { violations } = await axe.run(document.body, {
      runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] },
      rules: { 'color-contrast': { enabled: false } },
    });
    expect(violations.map(({ id }) => id)).toEqual([]);
  });
});

describe('what the lists say of an address', () => {
  const alertWith = (address: string) =>
    mockDb().alerts.find(({ entities }) => entities.ips.includes(address))!;

  it('is in its alert, with the list and the network that has it', async () => {
    const [threat] = mockDb()
      .alerts.flatMap(({ entities }) => mockThreats(entities.ips))
      .filter(({ value }) => value === '203.0.113.0/24');
    renderApp({ path: `/alerts/${alertWith(threat!.seen).id}`, language: 'en' });
    const known = within(await screen.findByRole('list', { name: 'In the threat lists' }));
    const [line] = known.getAllByRole('listitem');
    if (line === undefined) throw new Error('the alert says nothing of the lists');
    expect(line).toHaveTextContent(`${threat!.seen} is in 203.0.113.0/24, a network of the list`);
    expect(within(line).getByRole('link', { name: GOOD })).toHaveAttribute('href', '/threats');
    expect(line).toHaveTextContent('Botnet Sirena <b>vieja</b>');
    expect(line.querySelector('b')).toBeNull();
  });

  it('is in the page of the address too', async () => {
    renderApp({ path: '/risk/address/203.0.113.200', language: 'es' });
    const known = await screen.findByRole('list', { name: 'En las listas de amenazas' });
    expect(known).toHaveTextContent(GOOD);
  });

  it('never opens something that is not a page of the web', async () => {
    const [address] = mockDb().alerts.flatMap(({ entities }) => entities.ips);
    const [threat] = mockThreats(['203.0.113.1']);
    const id = alertWith(address!).id;
    const wrong: KnownThreat = { ...threat!, seen: address!, link: 'javascript:alert(1)' };
    const answer = await fetch(`${location.origin}/api/alerts/${id}`);
    const detail = (await answer.json()) as object;
    server.use(
      http.get(`/api/alerts/${id}`, () => HttpResponse.json({ ...detail, threats: [wrong] })),
    );
    const { container } = renderApp({ path: `/alerts/${id}`, language: 'en' });
    // The answer is not what was agreed, so nothing of it is shown.
    expect(await screen.findByRole('alert')).toBeVisible();
    expect(container.querySelector('a[href^="javascript"]')).toBeNull();
  });
});
