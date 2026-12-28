/**
 * What sends syslog, on the hosts page (S65): adding a firewall or another device, what to write
 * in it, whether somebody takes what it sends, and changing it or taking no more from it.
 */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import {
  fortigateCommands,
  mikrotikCommands,
  ownServer,
  rsyslogConfiguration,
} from '../src/features/hosts/device-commands';
import { addMockDevice, mockCollector, mockDevices, mockHosts } from '../src/features/hosts/mocks';
import { ownTimeZone } from '../src/lib/time-zone';
import { HOSTILE } from '../src/mocks/fixtures/build';
import { violations } from './axe';
import { renderApp } from './render';
import { server } from './setup';

type User = ReturnType<typeof userEvent.setup>;

/** Bodies of the requests that add or change a device. */
function captureBodies() {
  const bodies: Array<{ method: string; path: string; body: unknown }> = [];
  server.events.on('request:start', ({ request }) => {
    const path = new URL(request.url).pathname;
    if (!path.startsWith('/api/devices') || !['POST', 'PATCH'].includes(request.method)) return;
    void request
      .clone()
      .json()
      .then((body: unknown) => bodies.push({ method: request.method, path, body }));
  });
  return bodies;
}

async function openForm(user: User) {
  await user.click(await screen.findByRole('button', { name: 'Add a host' }));
  const dialog = await screen.findByRole('dialog', { name: 'Add a host' });
  await user.click(within(dialog).getByRole('button', { name: 'Firewall or other' }));
  return dialog;
}

async function addDevice(
  user: User,
  { kind, name, address }: { kind?: string; name: string; address: string },
) {
  const dialog = await openForm(user);
  if (kind !== undefined) await user.click(within(dialog).getByRole('button', { name: kind }));
  await user.type(within(dialog).getByLabelText('Name'), name);
  await user.type(within(dialog).getByLabelText('Address that it sends from'), address);
  await user.click(within(dialog).getByRole('button', { name: 'Add' }));
  return dialog;
}

/** The firewall that is there already in some of these. */
const FIREWALL = {
  name: 'fw-lima',
  address: '10.20.0.1',
  kind: 'fortigate',
  timezone: 'America/Lima',
} as const;

const hostsTable = () => screen.findByRole('table', { name: 'Hosts, by name' });
async function openHost(user: User, name: string, title = `Change ${name}`) {
  await user.click(within(await hostsTable()).getByText(name));
  return screen.findByRole('dialog', { name: title });
}

describe('adding a device that sends syslog', () => {
  it('asks what a firewall is called and where it sends from, and says what to write in it', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies();
    renderApp({ path: '/hosts', language: 'en' });
    const dialog = await openForm(user);
    expect(within(dialog).getByText('What it is, name and address')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'FortiGate' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    expect(within(dialog).getByText(/who tries passwords in the VPN/)).toHaveAttribute(
      'role',
      'status',
    );
    // A FortiGate says in each message at what time it was.
    expect(within(dialog).queryByLabelText('Time zone of its clock')).not.toBeInTheDocument();
    await user.type(within(dialog).getByLabelText('Name'), 'fw-lima');
    await user.type(within(dialog).getByLabelText('Address that it sends from'), ' 10.20.0.1 ');
    await user.click(within(dialog).getByRole('button', { name: 'Add' }));

    const ready = (await screen.findByText('Now fw-lima has to send')).closest('[role="status"]');
    expect(ready).toHaveFocus();
    expect(ready).toHaveTextContent('FortiGate, from 10.20.0.1.');
    expect(bodies).toEqual([
      {
        method: 'POST',
        path: '/api/devices',
        body: {
          name: 'fw-lima',
          address: '10.20.0.1',
          kind: 'fortigate',
          timezone: ownTimeZone(),
        },
      },
    ]);
    expect(within(dialog).getByText('Step 2 of 2')).toBeInTheDocument();
    expect(await within(dialog).findByText('Syslog is on')).toBeInTheDocument();
    expect(within(dialog).getByText('At the port 514, over TCP and over UDP.')).toBeInTheDocument();
    const commands = within(dialog).getByText(/^config log syslogd setting/);
    expect(commands.textContent).toBe(
      fortigateCommands({ server: 'localhost', port: 514 }, '10.20.0.1'),
    );
    expect(within(dialog).getByText(/write syslogd2 instead of syslogd/)).toBeInTheDocument();
    // The tests, as whoever tries it in their own machine, open the dashboard at localhost.
    expect(within(dialog).getByText(/^localhost is this same machine/)).toBeInTheDocument();
    expect(within(dialog).getByText(/It is not encrypted/)).toBeInTheDocument();
    expect(within(dialog).getByText(/^Waiting for its first messages/)).toBeInTheDocument();
    expect(mockDevices().map(({ name }) => name)).toEqual(['fw-lima']);
    await user.click(within(dialog).getByRole('button', { name: 'Done' }));
    expect(within(await hostsTable()).getByText('fw-lima')).toBeInTheDocument();
  });

  it.each([
    ['a name with a space', 'fw 01', '10.20.0.1', 'Use letters, digits'],
    ['a name with markup', HOSTILE.img, '10.20.0.1', 'Use letters, digits'],
    ['a network', 'fw-01', '10.20.0.0/24', 'Write one IP address'],
    ['a name for an address', 'fw-01', 'fw.lan', 'Write one IP address'],
    ['the address of nobody', 'fw-01', '0.0.0.0', 'Write one IP address'],
  ])('refuses %s before sending anything', async (_case, name, address, says) => {
    const user = userEvent.setup();
    const bodies = captureBodies();
    renderApp({ path: '/hosts', language: 'en' });
    await addDevice(user, { name, address });
    expect((await screen.findByRole('alert')).textContent).toContain(says);
    expect(bodies).toEqual([]);
  });

  it('says which device has that name or that address already', async () => {
    const user = userEvent.setup();
    addMockDevice(FIREWALL);
    renderApp({ path: '/hosts', language: 'en' });
    const dialog = await addDevice(user, { name: 'FW-Lima', address: '10.20.0.2' });
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(
      'There is a device with that name already.',
    );
    const name = within(dialog).getByLabelText('Name');
    await user.clear(name);
    await user.type(name, 'fw-two');
    const address = within(dialog).getByLabelText('Address that it sends from');
    await user.clear(address);
    await user.type(address, '10.20.0.1');
    await user.click(within(dialog).getByRole('button', { name: 'Add' }));
    await waitFor(() =>
      expect(within(dialog).getByRole('alert')).toHaveTextContent(
        'fw-lima sends from that address already.',
      ),
    );
    expect(mockDevices()).toHaveLength(1);
  });

  it('gives a MikroTik the commands of its terminal (S66)', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies();
    renderApp({ path: '/hosts', language: 'en' });
    const dialog = await openForm(user);
    await user.click(within(dialog).getByRole('button', { name: 'MikroTik' }));
    expect(
      within(dialog).getByText(/who gets in to manage it and what they leave open/),
    ).toBeVisible();
    // Its messages say no time, so the one of its clock does not matter.
    expect(within(dialog).queryByLabelText('Time zone of its clock')).not.toBeInTheDocument();
    await user.type(within(dialog).getByLabelText('Name'), 'rb-lima');
    await user.type(within(dialog).getByLabelText('Address that it sends from'), '10.20.0.1');
    await user.click(within(dialog).getByRole('button', { name: 'Add' }));
    expect(await screen.findByText('MikroTik, from 10.20.0.1.')).toBeInTheDocument();
    expect(bodies[0]?.body).toMatchObject({ name: 'rb-lima', kind: 'mikrotik' });
    expect(within(dialog).getByText(/^In its terminal, which in WinBox is/)).toBeInTheDocument();
    expect((await within(dialog).findByText(/^\/system logging action add/)).textContent).toBe(
      mikrotikCommands({ server: 'localhost', port: 514 }, '10.20.0.1'),
    );
    expect(within(dialog).queryByText(/syslogd2/)).not.toBeInTheDocument();
  });

  it('gives a switch the address and the port, and a Linux the file for rsyslog too', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies();
    mockCollector({ port: 1514 });
    renderApp({ path: '/hosts', language: 'en' });
    let dialog = await openForm(user);
    await user.click(within(dialog).getByRole('button', { name: 'Other' }));
    expect(
      within(dialog).getByText(/none of the rules that Ámbar brings looks at it/),
    ).toBeVisible();
    await user.type(within(dialog).getByLabelText('Name'), 'sw-floor-2');
    await user.type(within(dialog).getByLabelText('Address that it sends from'), '10.20.0.3');
    await user.selectOptions(
      within(dialog).getByLabelText('Time zone of its clock'),
      'America/Bogota',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Add' }));
    await within(dialog).findByText('Now sw-floor-2 has to send');
    expect(bodies[0]?.body).toMatchObject({ kind: 'other', timezone: 'America/Bogota' });
    const told = (term: string) =>
      within(dialog).getByText(term, { selector: 'dt' }).parentElement?.textContent;
    await waitFor(() => expect(told('Port')).toBe('Port1514'));
    expect(told('Server')).toBe('Serverlocalhost');
    expect(told('Protocol')).toContain('TCP');
    expect(within(dialog).queryByText(/omfwd/)).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Done' }));

    dialog = await addDevice(user, {
      kind: 'NAS or other Linux',
      name: 'nas-01',
      address: '10.20.0.4',
    });
    const file = await within(dialog).findByText(/omfwd/);
    expect(file.textContent).toBe(rsyslogConfiguration({ server: 'localhost', port: 1514 }));
    expect(within(dialog).getByText(/90-ambar\.conf/)).toBeInTheDocument();
  });

  it('says how to turn syslog on, and sees by itself when it is', async () => {
    const user = userEvent.setup();
    mockCollector({ on: false, working: false });
    renderApp({ path: '/hosts', language: 'en' });
    const dialog = await addDevice(user, { name: 'fw-lima', address: '10.20.0.1' });
    expect(await within(dialog).findByText('Turn syslog on')).toBeInTheDocument();
    expect(within(dialog).getByText('sudo ./deploy/ambar syslog on')).toBeInTheDocument();
    mockCollector({ on: true });
    expect(
      await within(dialog).findByText('The syslog collector gives no sign', undefined, {
        timeout: 20_000,
      }),
    ).toBeInTheDocument();
    expect(within(dialog).getByText(/compose logs syslog/)).toBeInTheDocument();
    mockCollector({ working: true });
    expect(
      await within(dialog).findByText('Syslog is on', undefined, { timeout: 20_000 }),
    ).toBeInTheDocument();
  });

  it('shows who else sends, and takes that address when it is this one', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies();
    mockCollector({
      refused: [
        { address: '10.20.0.99', lastSeenAt: new Date(Date.now() - 120_000).toISOString() },
        { address: '2001:db8::9', lastSeenAt: new Date(Date.now() - 900_000).toISOString() },
      ],
    });
    renderApp({ path: '/hosts', language: 'en' });
    const dialog = await addDevice(user, { name: 'fw-lima', address: '10.20.0.1' });
    const others = await within(dialog).findByRole('region', { name: /an address that is of no/ });
    expect(within(others).getAllByRole('listitem')).toHaveLength(2);
    await user.click(within(others).getByRole('button', { name: 'Use this address, 10.20.0.99' }));
    expect(await screen.findByText('fw-lima sends from 10.20.0.99')).toBeInTheDocument();
    expect(bodies.at(-1)).toEqual({
      method: 'PATCH',
      path: '/api/devices/fw-lima',
      body: { address: '10.20.0.99' },
    });
    await waitFor(() =>
      expect(within(dialog).getByText(/^config log syslogd setting/)).toHaveTextContent(
        'set source-ip "10.20.0.99"',
      ),
    );
    expect(within(others).getAllByRole('listitem')).toHaveLength(1);
  });

  // Whoever took Docker for the firewall had all that arrives over IPv6 as the firewall's (S78).
  it('does not offer the address of Docker, and says what it is', async () => {
    const user = userEvent.setup();
    const lastSeenAt = new Date().toISOString();
    mockCollector({ refused: [{ address: '172.18.0.1', lastSeenAt, docker: true }] });
    renderApp({ path: '/hosts', language: 'en' });
    const dialog = await addDevice(user, { name: 'fw-lima', address: '10.20.0.1' });
    expect(
      await within(dialog).findByText(/^Something arrives from 172\.18\.0\.1/),
    ).toHaveTextContent('Tell fw-lima to send to the IPv4 address of this server.');
    expect(within(dialog).queryByRole('button', { name: /^Use this address/ })).toBeNull();
    // Another one beside it is still offered.
    mockCollector({
      refused: [
        { address: '172.18.0.1', lastSeenAt, docker: true },
        { address: '10.20.0.99', lastSeenAt },
      ],
    });
    const offered = await within(dialog).findAllByRole(
      'button',
      { name: /^Use this address/ },
      { timeout: 20_000 },
    );
    expect(offered.map((one) => one.getAttribute('aria-label'))).toEqual([
      'Use this address, 10.20.0.99',
    ]);
    expect(within(dialog).getByText(/^Something arrives from 172\.18\.0\.1/)).toBeInTheDocument();
    expect(await violations()).toEqual([]);
  });

  it('says that nothing is going to arrive from one that the collector cannot hear', async () => {
    const user = userEvent.setup();
    mockCollector({ unheard: ['fw-lima'] });
    renderApp({ path: '/hosts', language: 'en' });
    const dialog = await addDevice(user, { name: 'fw-lima', address: '2001:db8::7' });
    expect(await within(dialog).findByText(/its address is of IPv6/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Done' }));
    // And in its panel, in the place of "It does not send anything yet".
    const row = within(await hostsTable())
      .getByText('fw-lima')
      .closest('tr');
    if (!row) throw new Error('it is not among the hosts');
    await user.click(within(row).getByRole('button'));
    const panel = await screen.findByRole('dialog');
    expect(await within(panel).findByText(/its address is of IPv6/)).toBeInTheDocument();
    expect(within(panel).queryByText(/^It does not send anything yet/)).toBeNull();
  });

  it('says by itself when its messages arrive, or that nobody can read them', async () => {
    const user = userEvent.setup();
    mockCollector({
      refused: [{ address: '10.20.0.99', lastSeenAt: new Date().toISOString() }],
    });
    renderApp({ path: '/hosts', language: 'en' });
    const dialog = await addDevice(user, { name: 'fw-lima', address: '10.20.0.1' });
    await within(dialog).findByText(/^Waiting for its first messages/);
    const host = mockHosts().find(({ name }) => name === 'fw-lima');
    if (!host) throw new Error('it is not among the hosts');
    Object.assign(host, { status: 'ok', linesRejected: 3 });
    expect(
      await within(dialog).findByText(/Ámbar cannot read them/, undefined, { timeout: 20_000 }),
    ).toBeInTheDocument();
    host.eventsLast24h = 12;
    expect(
      await within(dialog).findByText('The events of fw-lima are arriving.', undefined, {
        timeout: 20_000,
      }),
    ).toBeInTheDocument();
    // Who else sends is of no interest any more.
    expect(within(dialog).queryByRole('region')).not.toBeInTheDocument();
  });

  it('has no accessibility violations, in the form nor in the steps', async () => {
    const user = userEvent.setup();
    mockCollector({
      refused: [{ address: '10.20.0.99', lastSeenAt: new Date().toISOString() }],
    });
    renderApp({ path: '/hosts', language: 'en' });
    const dialog = await openForm(user);
    await user.click(within(dialog).getByRole('button', { name: 'NAS or other Linux' }));
    expect(await violations()).toEqual([]);
    await user.type(within(dialog).getByLabelText('Name'), 'nas-01');
    await user.type(within(dialog).getByLabelText('Address that it sends from'), '10.20.0.4');
    await user.click(within(dialog).getByRole('button', { name: 'Add' }));
    await within(dialog).findByRole('region', { name: /an address that is of no/ });
    expect(await violations()).toEqual([]);
  });

  it('is in Spanish too', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/hosts', language: 'es' });
    await user.click(await screen.findByRole('button', { name: 'Agregar un host' }));
    const dialog = await screen.findByRole('dialog', { name: 'Agregar un host' });
    await user.click(within(dialog).getByRole('button', { name: 'Firewall u otro' }));
    await user.type(within(dialog).getByLabelText('Nombre'), 'fw-lima');
    await user.type(within(dialog).getByLabelText('Dirección desde la que envía'), '10.20.0.1');
    await user.click(within(dialog).getByRole('button', { name: 'Agregar' }));
    expect(await within(dialog).findByText('Falta que fw-lima envíe')).toBeInTheDocument();
    expect(within(dialog).getByText('Dile a fw-lima que envíe')).toBeInTheDocument();
  });
});

describe('a device that sends syslog, among the hosts', () => {
  it('opens its own steps while it has not sent anything, and not those of Fluent Bit', async () => {
    const user = userEvent.setup();
    addMockDevice(FIREWALL);
    renderApp({ path: '/hosts', language: 'en' });
    const row = within(await hostsTable())
      .getByText('fw-lima')
      .closest('tr');
    if (!row) throw new Error('no row');
    await user.click(within(row).getByRole('button', { name: 'See the steps to install fw-lima' }));
    const steps = await screen.findByRole('dialog', { name: 'Connect fw-lima' });
    expect(await within(steps).findByText('Now fw-lima has to send')).toBeInTheDocument();
    expect(within(steps).queryByLabelText('Host name')).not.toBeInTheDocument();
  });

  it('says how it sends, and lets an administrator change it', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies();
    thereAre();
    renderApp({ path: '/hosts', language: 'en' });
    const drawer = await openHost(user, 'fw-lima');
    const how = await within(drawer).findByRole('region', { name: 'How it sends' });
    expect(how).toHaveTextContent('FortiGate, by syslog from 10.20.0.1');
    expect(how).not.toHaveTextContent('It does not send anything yet');
    await user.click(within(how).getByRole('button', { name: 'Change how fw-lima sends' }));
    const address = within(how).getByLabelText('Address that it sends from');
    expect(address).toHaveValue('10.20.0.1');
    expect(await violations()).toEqual([]);
    await user.clear(address);
    await user.type(address, '10.20.0.3');
    await user.click(within(how).getByRole('button', { name: 'Save how it sends' }));
    expect(await within(how).findByRole('alert')).toHaveTextContent(
      'sw-floor-2 sends from that address already.',
    );
    await user.clear(address);
    await user.type(address, 'fw');
    await user.click(within(how).getByRole('button', { name: 'Save how it sends' }));
    expect(within(how).getByRole('alert')).toHaveTextContent('Write one IP address');
    await user.clear(address);
    await user.type(address, '10.20.0.7');
    await user.click(within(how).getByRole('button', { name: 'Save how it sends' }));
    await waitFor(() => expect(how).toHaveTextContent('by syslog from 10.20.0.7'));
    expect(bodies.at(-1)?.body).toEqual({
      address: '10.20.0.7',
      kind: 'fortigate',
      timezone: 'America/Lima',
    });
  });

  it('is taken no more from, and stays with what it sent', async () => {
    const user = userEvent.setup();
    thereAre();
    renderApp({ path: '/hosts', language: 'en' });
    const drawer = await openHost(user, 'fw-lima');
    await user.click(await within(drawer).findByRole('button', { name: 'Take no more from it' }));
    expect(within(drawer).getByRole('alert')).toHaveTextContent('What it sent stays.');
    await user.click(within(drawer).getByRole('button', { name: 'No' }));
    expect(mockDevices()).toHaveLength(2);
    await user.click(within(drawer).getByRole('button', { name: 'Take no more from it' }));
    await user.click(within(drawer).getByRole('button', { name: 'Yes, take no more from it' }));
    // Nothing of Ámbar's is in it, so somebody has to tell it to stop.
    const left = await screen.findByRole('region', { name: 'What to take out of fw-lima' });
    expect(screen.getByText('fw-lima is retired').closest('[role="status"]')).toHaveFocus();
    expect(left).toHaveTextContent('config log syslogd setting');
    expect(left).toHaveTextContent('set status disable');
    expect(mockDevices().map(({ name }) => name)).toEqual(['sw-floor-2']);
    expect(mockHosts().find(({ name }) => name === 'fw-lima')?.status).toBe('retired');
  });

  it('goes on being a host when it has Fluent Bit too (S67)', async () => {
    const user = userEvent.setup();
    thereAre();
    mockHosts()
      .find(({ name }) => name === 'fw-lima')
      ?.sources.push('journald');
    renderApp({ path: '/hosts', language: 'en' });
    const drawer = await openHost(user, 'fw-lima');
    await user.click(await within(drawer).findByRole('button', { name: 'Take no more from it' }));
    expect(within(drawer).getByRole('alert')).toHaveTextContent(
      'what it sends with Fluent Bit goes on arriving',
    );
    await user.click(within(drawer).getByRole('button', { name: 'Yes, take no more from it' }));
    expect(await screen.findByText('Nothing more is taken from fw-lima')).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(mockHosts().find(({ name }) => name === 'fw-lima')?.status).toBe('ok');
  });

  it('leaves the list when it never sent anything', async () => {
    const user = userEvent.setup();
    thereAre();
    renderApp({ path: '/hosts', language: 'en' });
    const drawer = await openHost(user, 'sw-floor-2');
    const how = await within(drawer).findByRole('region', { name: 'How it sends' });
    expect(how).toHaveTextContent('It does not send anything yet.');
    await user.click(within(how).getByRole('button', { name: 'Take no more from it' }));
    expect(within(how).getByRole('alert')).toHaveTextContent('it leaves the list');
    await user.click(within(how).getByRole('button', { name: 'Yes, take no more from it' }));
    await waitFor(async () =>
      expect(within(await hostsTable()).queryByText('sw-floor-2')).not.toBeInTheDocument(),
    );
  });

  it('is for whoever only looks too, without what they cannot change', async () => {
    const user = userEvent.setup();
    thereAre();
    renderApp({ path: '/hosts', language: 'en', role: 'viewer' });
    const drawer = await openHost(user, 'fw-lima', 'fw-lima');
    const how = await within(drawer).findByRole('region', { name: 'How it sends' });
    expect(how).toHaveTextContent('FortiGate, by syslog from 10.20.0.1');
    expect(within(how).queryByRole('button')).not.toBeInTheDocument();
  });

  /** A firewall that sends and a switch that nobody has told to. */
  function thereAre() {
    addMockDevice(FIREWALL, 1200);
    addMockDevice({ ...FIREWALL, name: 'sw-floor-2', address: '10.20.0.3', kind: 'other' });
  }
});

describe('what is written in a device', () => {
  it('has the address with which the dashboard is opened', () => {
    expect(ownServer()).toBe('localhost');
    expect(fortigateCommands({ server: 'siem.lan', port: 1514 }, '10.20.0.1').split('\n')).toEqual([
      'config log syslogd setting',
      '    set status enable',
      '    set server "siem.lan"',
      '    set mode reliable',
      '    set port 1514',
      '    set source-ip "10.20.0.1"',
      '    set format default',
      'end',
    ]);
  });

  it('and a MikroTik, which only takes an address, looks for that name', () => {
    expect(mikrotikCommands({ server: 'siem.lan', port: 1514 }, '10.20.0.1').split('\n')).toEqual([
      '/system logging action add name=ambar target=remote remote=[:resolve "siem.lan"] remote-port=1514 src-address=10.20.0.1',
      '/system logging add action=ambar topics=critical',
      '/system logging add action=ambar topics=error',
      '/system logging add action=ambar topics=warning',
      '/system logging add action=ambar topics=info',
    ]);
    for (const server of ['10.20.0.9', 'fd00::9']) {
      expect(mikrotikCommands({ server, port: 514 }, '10.20.0.1')).toContain(` remote=${server} `);
    }
  });
});
