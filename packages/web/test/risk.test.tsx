/** Risk (S28): the list of who to look at first, the page of each one and the inventory. */
import type { Alert, EntityDetail, EntityList, InventoryBody } from '@centinela/shared';
import { RISK_IMPORTANCE } from '@centinela/shared';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import { entityPath } from '../src/features/entities/links';
import { mockEntity } from '../src/features/entities/mocks';
import { othersIn } from '../src/features/entities/others';
import { HOSTILE } from '../src/mocks/fixtures/build';
import { mockDb } from '../src/mocks/handlers';
import { currentSearch, renderApp } from './render';
import { server } from './setup';
import { phoneWindow } from './viewport';

/** The number of a cell, whatever is written beside it. */
const numberIn = (element: HTMLElement): number =>
  Number(/\d[\d,.]*/.exec(element.textContent)?.[0].replaceAll(/[,.]/g, '') ?? Number.NaN);

/** What is sent to a path with a method. */
function sent<T>(method: string, path: RegExp): T[] {
  const bodies: T[] = [];
  server.events.on('request:start', ({ request }) => {
    if (request.method === method && path.test(new URL(request.url).pathname)) {
      void request
        .clone()
        .json()
        .then((body) => bodies.push(body as T));
    }
  });
  return bodies;
}

function openList(path = '/risk', language: 'en' | 'es' = 'en') {
  const user = userEvent.setup();
  const view = renderApp({ path, language });
  return { user, ...view };
}

const rowsOf = (table: HTMLElement) => within(table).getAllByRole('row').slice(1);

describe('the list', () => {
  it('begins with the hosts that add up to most', async () => {
    openList();
    const table = await screen.findByRole('table', { name: 'Hosts by risk' });
    const points = rowsOf(table).map((row) => numberIn(within(row).getAllByRole('cell')[0]!));
    expect(points.length).toBeGreaterThan(2);
    expect(points).toEqual([...points].sort((a, b) => b - a));
    expect(points.at(-1)).toBeGreaterThan(0);
    // How many of each kind have points is in the tabs.
    const tabs = within(screen.getByRole('group', { name: 'What to list' }));
    const pressed = (name: string | RegExp) =>
      tabs.getByRole('button', { name }).getAttribute('aria-pressed');
    expect(pressed(`Hosts ${points.length}`)).toBe('true');
    expect(pressed(/^Users \d+$/)).toBe('false');
  });

  it('says where an address is, and whose data that is', async () => {
    const { user, router } = openList();
    await user.click(await screen.findByRole('button', { name: /^Addresses \d+$/ }));
    const table = await screen.findByRole('table', { name: 'Addresses by risk' });
    expect(currentSearch(router).get('kind')).toBe('address');
    expect(within(table).getAllByText('Netherlands').length).toBeGreaterThan(0);
    expect(screen.getByText(/^Countries by/)).toHaveTextContent('Countries by Ámbar (demo)');
  });

  it('gives the link that the license of a database asks for', async () => {
    const address = mockDb().alerts.flatMap(({ entities }) => entities.ips)[0]!;
    const list: EntityList = {
      items: [mockEntity(mockDb(), 'address', address)],
      total: 1,
      atRisk: { host: 0, user: 0, address: 1 },
      full: null,
      countries: { name: 'DB-IP', url: 'https://db-ip.com', builtAt: null },
    };
    server.use(http.get('/api/entities', () => HttpResponse.json(list)));
    openList('/risk?kind=address');
    const link = await screen.findByRole('link', { name: /^DB-IP/ });
    expect(link).toHaveAttribute('href', 'https://db-ip.com/');
  });

  it('finds by the name, the owner and the note, in what the address of the page says', async () => {
    const { user, router } = openList();
    await screen.findByRole('table', { name: 'Hosts by risk' });
    await user.type(screen.getByRole('searchbox', { name: /^Search by name/ }), 'lucía{Enter}');
    await waitFor(() => expect(currentSearch(router).get('q')).toBe('lucía'));
    const table = await screen.findByRole('table', { name: 'Hosts by risk' });
    await waitFor(() => expect(rowsOf(table)).toHaveLength(1));
    expect(rowsOf(table)[0]).toHaveTextContent('db-01');

    await user.clear(screen.getByRole('searchbox', { name: /^Search by name/ }));
    await waitFor(() => expect(currentSearch(router).get('q')).toBeNull());
  });

  it('has the ones without open alerts when it is asked for them', async () => {
    const { user, router } = openList('/risk?q=nobody-here');
    expect(await screen.findByText('Nothing matches “nobody-here”')).toBeVisible();
    await act(() => router.navigate('/risk'));
    const table = await screen.findByRole('table', { name: 'Hosts by risk' });
    const before = rowsOf(table).length;
    await user.click(screen.getByRole('checkbox', { name: 'Also those without open alerts' }));
    await waitFor(() => expect(currentSearch(router).get('show')).toBe('all'));
    await waitFor(() => expect(rowsOf(table).length).toBeGreaterThan(before));
    expect(within(table).getAllByText('No risk').length).toBeGreaterThan(0);
  });

  it('says that nobody asks for a look, and offers the inventory', async () => {
    mockDb().alerts.forEach((alert) => (alert.status = 'closed'));
    const { user } = openList();
    expect(await screen.findByText(/^Nobody here has open alerts/)).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'See the whole inventory' }));
    expect(await screen.findByRole('table', { name: 'Hosts by risk' })).toBeVisible();
  });

  it('says which host brings too many names', async () => {
    const list: EntityList = {
      items: [mockEntity(mockDb(), 'host', 'web-01')],
      total: 1,
      atRisk: { host: 1, user: 0, address: 0 },
      full: 'web-01',
      countries: null,
    };
    server.use(http.get('/api/entities', () => HttpResponse.json(list)));
    openList();
    expect(await screen.findByText(/^web-01 has brought more than 5,000/)).toBeVisible();
  });

  it('opens the page of one with the keyboard, and on a phone', async () => {
    const { user, router, unmount } = openList();
    const table = await screen.findByRole('table', { name: 'Hosts by risk' });
    const [first] = rowsOf(table);
    const name = first?.getAttribute('data-row-id')?.replace('host ', '') ?? '';
    act(() => first?.focus());
    await user.keyboard('{Enter}');
    expect(await screen.findByRole('heading', { level: 1, name })).toBeVisible();
    expect(router.state.location.pathname).toBe(`/risk/host/${name}`);
    unmount();

    const restore = phoneWindow();
    try {
      const phone = openList();
      const card = await screen.findByRole('button', { name: new RegExp(name) });
      expect(screen.queryByRole('table')).toBeNull();
      await phone.user.click(card);
      expect(await screen.findByRole('heading', { level: 1, name })).toBeVisible();
    } finally {
      restore();
    }
  });
});

describe('the page of one', () => {
  it('has a sum that anybody can check', async () => {
    openList('/risk/host/db-01');
    const table = await screen.findByRole('table', { name: 'Where the points come from' });
    const cells = rowsOf(table).map((row) => within(row).getAllByRole('cell').at(-1)!);
    const numbers = cells.map(numberIn);
    const total = numbers.pop();
    const sum = numbers.reduce((all, points) => all + points, 0);
    // Somebody said that it is critical, which counts twice.
    expect(within(table).getAllByText(`${sum} × 2, critical importance`)[0]).toBeVisible();
    expect(total).toBe(sum * RISK_IMPORTANCE.critical);
    expect(mockEntity(mockDb(), 'host', 'db-01').points).toBe(total);
  });

  it('keeps what is said of it, and the sum changes', async () => {
    const bodies = sent('PATCH', /entities\/host\/web-01$/);
    const { user } = openList('/risk/host/web-01');
    const save = await screen.findByRole('button', { name: 'Save' });
    expect(save).toBeDisabled();
    const before = mockEntity(mockDb(), 'host', 'web-01').points;
    await user.selectOptions(screen.getByLabelText('Importance'), 'Critical');
    await user.type(screen.getByLabelText('Who looks after it'), 'Ana');
    await user.click(save);
    expect(await screen.findByText('Saved')).toBeVisible();
    expect(bodies).toEqual([{ importance: 'critical', owner: 'Ana', note: '' }]);
    const table = screen.getByRole('table', { name: 'Where the points come from' });
    const total = rowsOf(table).at(-1)!;
    await waitFor(() =>
      expect(numberIn(within(total).getAllByRole('cell').at(-1)!)).toBe(before * 2),
    );
    // It has the focus still, so it only says that there is nothing to save (S61).
    expect(save).toHaveAttribute('aria-disabled', 'true');
  });

  it('says what went wrong when it is not kept', async () => {
    server.use(
      http.patch('/api/entities/:kind/:name', () =>
        HttpResponse.json(
          { type: 'about:blank', title: 'Conflict', status: 409, detail: 'No room' },
          { status: 409, headers: { 'Content-Type': 'application/problem+json' } },
        ),
      ),
    );
    const { user } = openList('/risk/host/web-01');
    await user.type(await screen.findByLabelText('Note'), 'x');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByRole('alert')).toBeVisible();
    expect(screen.getByLabelText('Note')).toHaveValue('x');
  });

  it('has nothing to say of an account that every machine has', async () => {
    openList('/risk/user/root');
    expect(await screen.findByText('Every machine has this account')).toBeVisible();
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
  });

  it('is there for a name that nobody has seen, and not for something else', async () => {
    const { unmount } = openList('/risk/user/nobody-knows');
    expect(await screen.findByText(/^Ámbar has never seen this user sign in/)).toBeVisible();
    expect(screen.getByText('No open alerts in the last month')).toBeVisible();
    unmount();
    openList('/risk/planet/mars');
    expect(await screen.findByText('There is no such page')).toBeVisible();
  });

  it('is the page of the name of its link, whatever an address would read in it', async () => {
    // The router reads `%2F` as a slash in what it has already decoded, so the link of the user
    // `a%2Fb` opened the page of `a/b`: another one, with none of its alerts.
    for (const name of ['a%2Fb', 'a/b', 'a%252Fb', '100%', 'a%41b', 'a?b#c', 'a b', '%']) {
      const { unmount } = openList(entityPath('user', name));
      expect(await screen.findByRole('heading', { level: 1, name })).toBeVisible();
      unmount();
    }
    // An address that somebody wrote by hand, with a `%` that encodes nothing.
    openList('/risk/user/100%25');
    expect(await screen.findByRole('heading', { level: 1, name: '100%' })).toBeVisible();
  });

  it('writes a name and a note that are markup as text', async () => {
    const path = `/risk/user/${encodeURIComponent(HOSTILE.img)}`;
    const { container, unmount } = openList(path);
    expect(await screen.findByRole('heading', { level: 1, name: HOSTILE.img })).toBeVisible();
    expect(container.querySelector('img, script, [onerror]')).toBeNull();
    unmount();
    const other = openList('/risk/host/db-01');
    expect(await screen.findByLabelText('Note')).toHaveValue(
      'Clientes y ventas <img src=x onerror=alert(1)>',
    );
    expect(other.container.querySelector('img, script, [onerror]')).toBeNull();
  });
});

describe('whoever else is in its alerts', () => {
  const alert = (host: string | null, users: string[], ips: string[]): Alert => ({
    ...mockDb().alerts[0]!,
    host,
    entities: { hosts: [], users, ips },
  });

  it('are those of more alerts first, without itself nor who is nobody', () => {
    const alerts = [
      alert('web-01', ['ana', 'root', 'WEB-01$'], ['203.0.113.9']),
      alert('WEB-01', ['ANA'], []),
      alert('db-01', ['luis'], ['203.0.113.9']),
    ];
    expect(othersIn(alerts, { kind: 'host', name: 'web-01' })).toEqual([
      { kind: 'address', name: '203.0.113.9', alerts: 2 },
      { kind: 'user', name: 'ana', alerts: 2 },
      { kind: 'host', name: 'db-01', alerts: 1 },
      { kind: 'user', name: 'luis', alerts: 1 },
    ]);
  });

  it('are not the names of a list that somebody tried', () => {
    const list = Array.from({ length: 11 }, (_, n) => `user-${n}`);
    expect(othersIn([alert('web-01', list, [])], { kind: 'host', name: 'web-01' })).toEqual([]);
  });
});

describe('the names of an alert', () => {
  it('lead to their pages, with what is known of each one', async () => {
    const alert = mockDb().alerts.find(
      (one) => one.host === 'db-01' && one.status !== 'closed' && one.ruleType !== 'system',
    )!;
    const { user, router } = openList(`/alerts/${alert.id}`);
    const link = await screen.findByRole('link', { name: 'db-01' });
    const line = link.closest('li')!;
    expect(line).toHaveTextContent('Critical importance');
    expect(line).toHaveTextContent(/\d+ points/);
    await user.click(link);
    await screen.findByRole('heading', { level: 1, name: 'db-01' });
    expect(router.state.location.pathname).toBe('/risk/host/db-01');
  });

  it('put together the ones that somebody only tried', async () => {
    const alert = mockDb().alerts.find((one) => one.entities.users.includes(HOSTILE.img))!;
    openList(`/alerts/${alert.id}`);
    const tried = await screen.findByText(/^None of these names has ever signed in/);
    const names = within(tried.parentElement!).getAllByRole('link');
    expect(names.map((link) => link.textContent)).toContain(HOSTILE.img);
    expect(tried.parentElement).not.toHaveTextContent(/points/);
  });

  it('say when its events name more than an alert holds', async () => {
    const alert = mockDb().alerts.find((one) => one.entities.users.includes(HOSTILE.img))!;
    const { unmount } = openList(`/alerts/${alert.id}`);
    await screen.findByText(/^None of these names has ever signed in/);
    expect(screen.queryByText(/^There are more/)).toBeNull();
    unmount();

    alert.entities = { ...alert.entities, more: ['users'] };
    openList(`/alerts/${alert.id}`);
    const note = await screen.findByText(
      'There are more. An alert holds 100 at most, the ones that the inventory knows first; the rest are in the events.',
    );
    // Only next to the users.
    expect(note.closest('dd')).toHaveTextContent(HOSTILE.img);
  });

  it('say it in the list of alerts too', async () => {
    const alert = mockDb().alerts.find(({ entities }) => entities.users.length > 1)!;
    alert.entities = { ...alert.entities, more: ['users'] };
    const others = alert.entities.ips.length + alert.entities.users.length - 1;
    const { container } = openList(`/alerts?range=30d&ruleId=${alert.ruleId}`);
    await screen.findByRole('table', { name: /^Alerts, newest first/ });
    const row = await waitFor(() => {
      const found = container.querySelector<HTMLElement>(`[data-row-id="${alert.id}"]`);
      expect(found).not.toBeNull();
      return within(found!);
    });
    expect(row.getByText(`+${others}…`)).toBeInTheDocument();
    expect(row.getByText(`+${others} more, and there are others`)).toBeInTheDocument();
  });
});

describe('the inventory from a file', () => {
  const FILE = 'kind,name,importance,owner,note\nhost,web-01,high,Ana,Shop\nhost,new-01,low,,\n';

  async function openDrawer(language: 'en' | 'es' = 'en') {
    const bodies = sent<InventoryBody>('POST', /inventory$/);
    const view = openList('/risk', language);
    const open = language === 'en' ? 'Inventory' : 'Inventario';
    await view.user.click(await screen.findByRole('button', { name: open }));
    const dialog = within(await screen.findByRole('dialog'));
    return { ...view, bodies, dialog };
  }

  it('says what it would change before it changes anything', async () => {
    const { user, dialog, bodies } = await openDrawer();
    const look = dialog.getByRole('button', { name: 'See what it would change' });
    expect(look).toBeDisabled();
    await user.click(dialog.getByLabelText('Paste it here'));
    await user.paste(FILE);
    await user.click(look);
    expect(await dialog.findByText('New: 2. With changes: 0. The same: 0.')).toBeVisible();
    expect(mockEntity(mockDb(), 'host', 'web-01').importance).toBe('normal');

    await user.click(dialog.getByRole('button', { name: 'Apply' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(await screen.findByText('Inventory updated: 2 names')).toBeVisible();
    expect(mockEntity(mockDb(), 'host', 'web-01')).toMatchObject({
      importance: 'high',
      owner: 'Ana',
    });
    expect(bodies.map(({ apply }) => apply)).toEqual([false, true]);
  });

  it('asks again when the text changes after it was looked at', async () => {
    const { user, dialog } = await openDrawer();
    const box = dialog.getByLabelText('Paste it here');
    await user.click(box);
    await user.paste(FILE);
    await user.click(dialog.getByRole('button', { name: 'See what it would change' }));
    await dialog.findByRole('button', { name: 'Apply' });
    await user.type(box, 'x');
    expect(dialog.queryByRole('button', { name: 'Apply' })).toBeNull();
    expect(dialog.getByRole('button', { name: 'See what it would change' })).toBeEnabled();
  });

  it('names the rows that are wrong, and changes nothing', async () => {
    const { user, dialog } = await openDrawer();
    await user.click(dialog.getByLabelText('Paste it here'));
    await user.paste(`${FILE}planet,mars,high,,\nhost,web-02,huge,,`);
    await user.click(dialog.getByRole('button', { name: 'See what it would change' }));
    expect(await dialog.findByText('2 rows have to be corrected first')).toBeVisible();
    expect(dialog.getByText('Line 4:').closest('li')).toHaveTextContent(/It says planet$/);
    expect(dialog.getByText('Line 5:').closest('li')).toHaveTextContent(/It says huge$/);
    expect(dialog.queryByRole('button', { name: 'Apply' })).toBeNull();
  });

  it('reads a file of a spreadsheet in Spanish, with its accents', async () => {
    const { user, dialog, bodies } = await openDrawer('es');
    const text = 'tipo;nombre;importancia;responsable;nota\nequipo;web-01;crítica;Lucía;Tienda\n';
    // One byte for each character, as Excel writes them when it is not asked for UTF-8.
    const bytes = Uint8Array.from(text, (character) => character.charCodeAt(0));
    await user.upload(
      dialog.getByLabelText('Elegir un archivo', { selector: 'input' }),
      new File([bytes], 'equipos.csv', { type: 'text/csv' }),
    );
    await waitFor(() => expect(dialog.getByRole('textbox')).toHaveValue(text));
    await user.click(dialog.getByRole('button', { name: 'Ver qué cambiaría' }));
    await dialog.findByRole('button', { name: 'Aplicar' });
    expect(bodies).toEqual([{ text, apply: false }]);
  });

  it('has the current one to take, and no accessibility problems', async () => {
    const { dialog } = await openDrawer();
    expect(dialog.getByRole('link', { name: 'Download the current inventory' })).toHaveAttribute(
      'href',
      '/api/inventory',
    );
    const { violations } = await axe.run(document.body, {
      runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] },
      rules: { 'color-contrast': { enabled: false } },
    });
    expect(violations.map(({ id }) => id)).toEqual([]);
  });
});

describe('a detail that is not whole', () => {
  it('is not shown when the server answers something else', async () => {
    const wrong = { entity: { kind: 'host', name: 'web-01' } } as unknown as EntityDetail;
    server.use(http.get('/api/entities/:kind/:name', () => HttpResponse.json(wrong)));
    openList('/risk/host/web-01');
    expect(await screen.findByRole('alert')).toBeVisible();
  });
});
