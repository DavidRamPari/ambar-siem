/**
 * A host that is not going to send any more (S67): saying so, what is left to do in the machine,
 * where it is since then, and how it comes back.
 */
import {
  AUTHORITY_FILE,
  FLUENT_BIT_FILE,
  FLUENT_BIT_STATE_DIR,
  fluentBitCommands,
  fluentBitRemoval,
  type HostSummary,
} from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import { addMockDevice, mockHosts, mockStillAllowed } from '../src/features/hosts/mocks';
import { HOSTILE } from '../src/mocks/fixtures/build';
import { violations } from './axe';
import { currentSearch, renderApp } from './render';
import { server } from './setup';

type User = ReturnType<typeof userEvent.setup>;

const hostsTable = (name = 'Hosts, by name') => screen.findByRole('table', { name });

async function openHost(user: User, name: string, title = `Change ${name}`) {
  await user.click(within(await hostsTable()).getByText(name));
  return screen.findByRole('dialog', { name: title });
}

/** Says of a host that it is not going to send any more, and returns its panel. */
async function retire(user: User, name: string) {
  const drawer = await openHost(user, name);
  await user.click(within(drawer).getByRole('button', { name: `Retire ${name}` }));
  await user.click(within(drawer).getByRole('button', { name: 'Yes, retire it' }));
  await screen.findByText(`${name} is retired`);
  return screen.getByRole('dialog', { name });
}

const statusOf = (host: string) => mockHosts().find(({ name }) => name === host)?.status;

describe('retiring a host', () => {
  it('asks first, says what it does, and does nothing when the answer is no', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/hosts', language: 'en' });
    const drawer = await openHost(user, 'web-01');
    const section = within(drawer).getByRole('region', {
      name: 'If it is not going to send any more',
    });
    await user.click(within(section).getByRole('button', { name: 'Retire web-01' }));
    expect(within(section).getByRole('alert')).toHaveTextContent(
      'The key of web-01 is not valid any more, it leaves the list, and nobody is told that it does not send. What it sent stays, with its alerts.',
    );
    expect(await violations()).toEqual([]);
    await user.click(within(section).getByRole('button', { name: 'No' }));
    expect(within(section).queryByRole('alert')).not.toBeInTheDocument();
    expect(statusOf('web-01')).toBe('ok');
  });

  it('gives what to take out of the machine, and leaves the list', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/hosts', language: 'en' });
    const drawer = await retire(user, 'web-01');
    // The focus comes to what took the place of the button.
    const said = within(drawer).getByText('web-01 is retired').closest('[role="status"]');
    expect(said).toHaveFocus();
    const left = within(drawer).getByRole('region', { name: 'What to take out of web-01' });
    expect(left.querySelector('pre')?.textContent).toBe(fluentBitRemoval('linux'));
    expect(left).toHaveTextContent('If the machine does not exist any more, there is nothing to');
    expect(await violations()).toEqual([]);
    await user.click(within(drawer).getByRole('button', { name: 'Done' }));

    expect(within(await hostsTable()).queryByText('web-01')).not.toBeInTheDocument();
    const counts = screen.getByRole('list', { name: 'Hosts by state' });
    expect(within(counts).getAllByRole('listitem').at(0)).toHaveTextContent('3 Sending');
    await user.click(within(counts).getByRole('button', { name: '1 Retired' }));
    const table = await hostsTable();
    expect(currentSearch(router).get('state')).toBe('retired');
    expect(within(table).getAllByRole('row')).toHaveLength(2);
    expect(within(table).getByText('Retired')).toHaveAttribute('data-status', 'retired');
    expect(await violations()).toEqual([]);

    // What there is to do in it is there for another day.
    await user.click(
      within(table).getByRole('button', { name: 'See the steps: what to take out of web-01' }),
    );
    const again = await screen.findByRole('dialog', { name: 'web-01' });
    expect(within(again).getByText('Retired', { selector: 'dt' }).parentElement).toHaveTextContent(
      /by admin$/,
    );
    expect(within(again).getByRole('region', { name: 'What to take out of web-01' })).toBeVisible();
    expect(within(again).queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
    expect(within(again).queryByRole('button', { name: 'Retire web-01' })).not.toBeInTheDocument();
  });

  // Whoever tried Ámbar had one host, and was left without the steps (S92).
  it('goes on saying what to take out of it when no other host is left', async () => {
    const user = userEvent.setup();
    server.use(
      http.get('/api/hosts', () =>
        HttpResponse.json({ items: mockHosts().filter(({ name }) => name === 'web-01') }),
      ),
    );
    renderApp({ path: '/hosts', language: 'en' });
    const drawer = await retire(user, 'web-01');
    expect(await screen.findByText('No hosts yet')).toBeInTheDocument();
    expect(
      within(drawer).getByRole('region', { name: 'What to take out of web-01' }),
    ).toBeInTheDocument();
    await user.click(within(drawer).getByRole('button', { name: 'Done' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.getByText('No hosts yet')).toBeInTheDocument();
  });

  it('leaves the keyboard in the page, and not at its top, when its row is gone (review)', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/hosts', language: 'en' });
    await retire(user, 'web-01');
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(within(await hostsTable()).queryByText('web-01')).not.toBeInTheDocument();
    // The row that opened the panel left the list with its host: nothing had the focus, and the
    // next Tab began at the first link of the page. What looks after it is `lib/keep-focus.ts`
    // (S71), which came to `main` while this was being found.
    expect(screen.getByRole('main')).toHaveFocus();
  });

  it('gives a Windows its own commands', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/hosts', language: 'en' });
    const drawer = await retire(user, 'WS-0187');
    const left = within(drawer).getByRole('region', { name: 'What to take out of WS-0187' });
    expect(left.querySelector('pre')?.textContent).toBe(fluentBitRemoval('windows'));
    expect(left).toHaveTextContent('In PowerShell, as an administrator.');
  });

  it('says what else could still send in its name', async () => {
    const user = userEvent.setup();
    mockStillAllowed([
      { by: 'token', label: `all of them ${HOSTILE.img}` },
      { by: 'environment', label: null },
      { by: 'connector', label: null },
    ]);
    renderApp({ path: '/hosts', language: 'en' });
    const drawer = await retire(user, 'bastion-01');
    const items = within(drawer)
      .getAllByRole('listitem')
      .map((item) => item.textContent);
    expect(items).toEqual([
      expect.stringContaining(`The key “all of them ${HOSTILE.img}” is still valid`),
      expect.stringContaining('INGEST_TOKEN, is still valid'),
      expect.stringContaining('Remove it in Connectors'),
    ]);
    expect(drawer.querySelector('img')).toBeNull();
  });

  it('is added again as what it was, and waits for something new', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/hosts', language: 'en' });
    await user.click(within(await retire(user, 'WS-0187')).getByRole('button', { name: 'Done' }));
    await user.click(await screen.findByRole('button', { name: '1 Retired' }));
    const drawer = await openHost(user, 'WS-0187', 'WS-0187');
    await user.click(within(drawer).getByRole('button', { name: 'Add it again' }));
    const form = await screen.findByRole('dialog', { name: 'Install WS-0187' });
    expect(within(form).getByRole('button', { name: 'Windows' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    expect(within(form).getByLabelText('Host name')).toHaveValue('WS-0187');
    await user.click(
      within(form).getByRole('button', { name: 'Create the token and the configuration' }),
    );
    await screen.findByText('Now install it on WS-0187');
    // It has events of today, of before: they do not say that it arrived.
    expect(mockHosts().find(({ name }) => name === 'WS-0187')?.eventsLast24h).toBe(412);
    expect(screen.queryByText(/first events are here/)).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Done' }));
    // The page showed the retired ones and there is none, so it shows the others.
    const row = within(await hostsTable())
      .getByText('WS-0187')
      .closest('tr');
    expect(row).toHaveTextContent('Waiting for its first event');
    expect(within(await hostsTable()).getByText('web-01')).toBeInTheDocument();
  });

  it('of a device, adds it again as a device', async () => {
    const user = userEvent.setup();
    addMockDevice(
      { name: 'fw-lima', address: '10.20.0.1', kind: 'fortigate', timezone: 'America/Lima' },
      1200,
    );
    const firewall = mockHosts().find(({ name }) => name === 'fw-lima');
    Object.assign(firewall ?? {}, {
      status: 'retired',
      retiredAt: '2026-12-20T15:00:00.000Z',
      retiredBy: 'ana',
    } satisfies Partial<HostSummary>);
    server.use(
      http.get('/api/devices', () =>
        HttpResponse.json({
          items: [],
          collector: {
            on: true,
            working: true,
            lastSeenAt: null,
            port: 514,
            refused: [],
            unheard: [],
          },
        }),
      ),
    );
    renderApp({ path: '/hosts?state=retired', language: 'en' });
    const drawer = await openHost(user, 'fw-lima', 'fw-lima');
    expect(within(drawer).getByRole('region', { name: /take out/ })).toHaveTextContent(
      'set status disable',
    );
    await user.click(within(drawer).getByRole('button', { name: 'Add it again' }));
    const form = await screen.findByRole('dialog', { name: 'Connect fw-lima' });
    expect(within(form).getByLabelText('Name')).toHaveValue('fw-lima');
    expect(within(form).getByLabelText('Address that it sends from')).toHaveValue('');
  });
});

describe('a host that was retired', () => {
  /** The hosts as they are, with something else of one of them. */
  const serveWith = (name: string, change: Partial<HostSummary>) =>
    server.use(
      http.get('/api/hosts', () =>
        HttpResponse.json({
          items: mockHosts().map((host) => (host.name === name ? { ...host, ...change } : host)),
        }),
      ),
    );
  const RETIRED = { retiredAt: '2026-12-20T15:00:00.000Z', retiredBy: 'ana' };

  it('and has sent since then is in the list, and says so', async () => {
    const user = userEvent.setup();
    serveWith('web-01', RETIRED);
    renderApp({ path: '/hosts', language: 'en' });
    const drawer = await openHost(user, 'web-01');
    expect(drawer).toHaveTextContent('Somebody retired it, and it has sent again since.');
    expect(within(drawer).getByRole('button', { name: 'Retire web-01' })).toBeInTheDocument();
  });

  it('and is waited for again is not taken out as if it had never sent', async () => {
    const user = userEvent.setup();
    serveWith('web-01', { status: 'waiting' });
    renderApp({ path: '/hosts', language: 'en' });
    const drawer = await openHost(user, 'web-01');
    expect(drawer).toHaveTextContent('It is back in the list, and has not sent anything new yet.');
    expect(within(drawer).getByRole('button', { name: 'See the steps' })).toBeInTheDocument();
    expect(within(drawer).queryByRole('button', { name: 'Take it out' })).not.toBeInTheDocument();
    expect(within(drawer).getByRole('button', { name: 'Retire web-01' })).toBeInTheDocument();
  });

  it('opens from the address too, which shows the retired ones', async () => {
    serveWith('web-01', { ...RETIRED, status: 'retired' });
    renderApp({ path: '/hosts?host=web-01', language: 'en' });
    expect(await screen.findByRole('dialog', { name: 'web-01' })).toBeInTheDocument();
    expect(within(await hostsTable()).getAllByRole('row')).toHaveLength(2);
  });

  it('leaves the page as with none when there is no other', async () => {
    server.use(
      http.get('/api/hosts', () =>
        HttpResponse.json({
          items: mockHosts()
            .slice(0, 1)
            .map((host) => ({ ...host, ...RETIRED, status: 'retired' })),
        }),
      ),
    );
    renderApp({ path: '/hosts', language: 'es' });
    expect(await screen.findByText('Aún no hay hosts')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '1 De baja' })).toBeInTheDocument();
  });

  it('is not one of the sources of the Overview', async () => {
    serveWith('web-01', { ...RETIRED, status: 'retired' });
    renderApp({ path: '/', language: 'en' });
    expect(await screen.findByRole('link', { name: 'See the 5 hosts' })).toBeInTheDocument();
    expect(screen.queryByText('web-01', { selector: 'span.block' })).not.toBeInTheDocument();
  });

  it('is only for looking at, for whoever is not an administrator', async () => {
    const user = userEvent.setup();
    serveWith('web-01', { ...RETIRED, status: 'retired' });
    renderApp({ path: '/hosts?state=retired', language: 'es', role: 'analyst' });
    await user.click(within(await hostsTable('Hosts, por nombre')).getByText('web-01'));
    const drawer = await screen.findByRole('dialog', { name: 'web-01' });
    expect(within(drawer).getByText('Dado de baja', { selector: 'dt' })).toBeInTheDocument();
    expect(within(drawer).queryByRole('button', { name: 'Agregarlo otra vez' })).toBeNull();
    expect(within(drawer).queryByText(/systemctl/)).toBeNull();
    // Nor can one that sends be retired.
    await user.click(within(drawer).getByRole('button', { name: 'Cerrar' }));
    await user.click(screen.getByRole('button', { name: '1 De baja' }));
    await user.click(within(await hostsTable('Hosts, por nombre')).getByText('bastion-01'));
    const other = await screen.findByRole('dialog', { name: 'bastion-01' });
    expect(within(other).queryByRole('button', { name: /baja/ })).toBeNull();
  });
});

describe('what is taken out of a machine', () => {
  it('is what the steps to install left in it', () => {
    const { place, authority, service } = fluentBitCommands('linux');
    const removal = fluentBitRemoval('linux');
    const left = [place, authority, service]
      .join('\n')
      .match(/\/(?:etc|var)\/[\w./-]*(?:\.yaml|\.conf|\.service|ambar)(?![\w./-])/g);
    expect(new Set(left)).toEqual(
      new Set([
        FLUENT_BIT_STATE_DIR.linux,
        FLUENT_BIT_FILE.linux,
        '/etc/systemd/system/ambar-fluent-bit.service',
        // Of an Ámbar of before.
        '/etc/systemd/system/fluent-bit.service.d/ambar.conf',
        '/etc/fluent-bit/fluent-bit.yaml',
      ]),
    );
    for (const path of left ?? []) expect(removal).toContain(path);
    expect(authority).toContain(`${AUTHORITY_FILE} ${FLUENT_BIT_STATE_DIR.linux}/`);
    expect(removal).toContain('systemctl disable --now ambar-fluent-bit');

    // The folder with the name of the program can have things of others.
    const folder = 'C:\\Program Files\\fluent-bit\\ambar';
    expect(FLUENT_BIT_STATE_DIR.windows).toBe(folder);
    expect(FLUENT_BIT_FILE.windows.startsWith(`${folder}\\`)).toBe(true);
    expect(fluentBitRemoval('windows').split('\n').slice(1)).toEqual([
      'if (Get-Service ambar-fluent-bit -ErrorAction Ignore) { Stop-Service ambar-fluent-bit; sc.exe delete ambar-fluent-bit }',
      `Remove-Item -Recurse -Force "${folder}"`,
    ]);
  });
});
