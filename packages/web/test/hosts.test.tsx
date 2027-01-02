/**
 * The hosts page (S14): the list with each host's status, changing a limit or a note,
 * adding a host with its one-time configuration, and system alerts shown with their
 * monitor. Notes render as text; the add-host flow works from the keyboard.
 */
import { FLUENT_BIT_INSTALL_URL, fluentBitCommands } from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import { HOSTILE } from '../src/mocks/fixtures/build';
import { hostNameCommand, withSource } from '../src/features/hosts/form';
import { mockHosts, mockOwnAuthority } from '../src/features/hosts/mocks';
import { addMockToken, mockTokensOf, useNewestMockToken } from '../src/features/auth/mocks';
import { mockDb } from '../src/mocks/handlers';
import { renderApp } from './render';
import { server } from './setup';
import { phoneWindow } from './viewport';

/** Bodies of the requests sent to `path` with `method`. */
function captureBodies(method: string, path: string) {
  const bodies: unknown[] = [];
  server.events.on('request:start', ({ request }) => {
    if (request.method === method && new URL(request.url).pathname === path) {
      void request
        .clone()
        .json()
        .then((body: unknown) => bodies.push(body));
    }
  });
  return bodies;
}

async function hostsTable() {
  return screen.findByRole('table', { name: 'Hosts, by name' });
}

/** Opens the add-host assistant from the page's main action, and returns it. */
async function openAddHost(user: ReturnType<typeof userEvent.setup>, name = 'Add a host') {
  await user.click(await screen.findByRole('button', { name }));
  return screen.findByRole('dialog', { name });
}

function rowOf(table: HTMLElement, name: string): HTMLElement {
  const cell = within(table).getByText(name);
  const row = cell.closest('tr');
  if (!row) throw new Error(`no row for ${name}`);
  return row;
}

describe('hosts page', () => {
  it('counts the hosts in each state above the table (S50)', async () => {
    renderApp({ path: '/hosts', language: 'en' });
    const counts = await screen.findByRole('list', { name: 'Hosts by state' });
    const items = within(counts).getAllByRole('listitem');
    expect(items.map((item) => item.textContent)).toEqual([
      '4 Sending',
      '1 Silent for longer than allowed',
      '1 Waiting for their first event',
    ]);
    // A silent host is a dot and the word, never the colour alone.
    const table = await hostsTable();
    expect(within(rowOf(table, 'db-02')).getByText('Silent')).toHaveAttribute(
      'data-status',
      'silent',
    );
  });

  it('shows the hosts as cards on a phone, each opening its drawer (S50)', async () => {
    const restore = phoneWindow();
    try {
      const user = userEvent.setup();
      renderApp({ path: '/hosts', language: 'en' });
      const list = await screen.findByRole('list', { name: 'Hosts, by name' });
      expect(screen.queryByRole('table')).not.toBeInTheDocument();
      const card = within(list).getByRole('button', { name: /^db-02/ });
      expect(card).toHaveTextContent(/^db-02Silent, .+Linux auth\.log0 in 24 h$/);
      expect(within(list).getByRole('button', { name: /^new-host-01/ })).toHaveTextContent(
        'Waiting for its first eventNothing yet0 in 24 h',
      );
      await user.click(card);
      expect(await screen.findByRole('dialog', { name: 'Change db-02' })).toBeInTheDocument();
    } finally {
      restore();
    }
  });

  it('lists each host with its status, what it sends, its last signal and its limit', async () => {
    const { container } = renderApp({ path: '/hosts', language: 'en' });
    expect(await screen.findByRole('heading', { level: 1, name: 'Hosts' })).toBeInTheDocument();
    const table = await hostsTable();
    expect(within(rowOf(table, 'db-02')).getByText('Silent')).toBeInTheDocument();
    expect(within(rowOf(table, 'web-01')).getByText('Sending')).toBeInTheDocument();
    expect(
      within(rowOf(table, 'web-01')).getByText('Linux auth.log, nginx access log'),
    ).toBeInTheDocument();
    expect(within(rowOf(table, 'web-01')).getByText('1 hour')).toBeInTheDocument();
    expect(within(rowOf(table, 'laptop-07')).getByText('No limit')).toBeInTheDocument();
    const waiting = rowOf(table, 'new-host-01');
    expect(within(waiting).getByText('Waiting for its first event')).toBeInTheDocument();
    expect(within(waiting).getByText('Never')).toBeInTheDocument();
    // An analyst's note is text, never markup.
    expect(
      within(rowOf(table, 'db-02')).getByText(`Standby database ${HOSTILE.script}`),
    ).toBeInTheDocument();
    expect(container.querySelector('script')).toBeNull();
  });

  it('is in Spanish too', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/hosts', language: 'es' });
    expect(await screen.findByRole('heading', { level: 1, name: 'Hosts' })).toBeInTheDocument();
    const table = await screen.findByRole('table', { name: 'Hosts, por nombre' });
    expect(within(rowOf(table, 'db-02')).getByText('Sin señal')).toBeInTheDocument();
    expect(within(rowOf(table, 'laptop-07')).getByText('Sin límite')).toBeInTheDocument();
    const dialog = await openAddHost(user, 'Agregar un host');
    expect(within(dialog).getByText('Paso 1 de 2')).toBeInTheDocument();
    expect(
      screen.getByText(/Exactamente como la máquina se nombra en sus logs/),
    ).toBeInTheDocument();
  });

  it('changes a limit and a note from the drawer', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies('PATCH', '/api/hosts/web-01');
    renderApp({ path: '/hosts', language: 'en' });
    const table = await hostsTable();
    await user.click(within(rowOf(table, 'web-01')).getByRole('button', { name: 'Change web-01' }));
    const dialog = await screen.findByRole('dialog', { name: 'Change web-01' });
    // The drawer shows every value of the row: a narrow table hides some of its columns.
    for (const [term, value] of [
      ['Status', 'Sending'],
      ['Sends', 'Linux auth.log, nginx access log'],
      ['Lag', '12s'],
      ['Events, 24 h', '8,450'],
      ['Refused', '0'],
    ] as const) {
      const row = within(dialog).getByText(term, { selector: 'dt' }).parentElement;
      if (!row) throw new Error(`no ${term} in the drawer`);
      expect(within(row).getByText(value)).toBeInTheDocument();
    }
    await user.selectOptions(
      within(dialog).getByLabelText('Alert when it sends nothing for'),
      'Never: it comes and goes',
    );
    await user.type(within(dialog).getByLabelText('Note'), '  Load balancer pool  ');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(bodies).toEqual([{ silentAfterSeconds: null, note: 'Load balancer pool' }]);
    expect(mockHosts().find((h) => h.name === 'web-01')).toMatchObject({
      silentAfterSeconds: null,
      note: 'Load balancer pool',
    });
    expect(
      await within(rowOf(await hostsTable(), 'web-01')).findByText('No limit'),
    ).toBeInTheDocument();
  });

  it('adds a Linux host and shows its configuration once, with the official install page', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies('POST', '/api/hosts');
    renderApp({ path: '/hosts', language: 'en' });
    await openAddHost(user);
    await user.type(await screen.findByLabelText('Host name'), 'web-03');
    // The token sends for this exact name, so the form says how to read it (S14-R08).
    expect(screen.getByLabelText('Host name')).toHaveAccessibleDescription(
      /Exactly as the machine names itself in its logs/,
    );
    expect(screen.getByText('hostname')).toBeInTheDocument();
    await user.click(screen.getByRole('checkbox', { name: 'nginx access log' }));
    await user.click(
      screen.getByRole('button', { name: 'Create the token and the configuration' }),
    );

    // Nothing is said to be ready: what is left is to install it (S54).
    expect(await screen.findByText('Now install it on web-03')).toBeInTheDocument();
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({
      name: 'web-03',
      system: 'linux',
      sources: ['journald', 'nginx_access'],
      serverUrl: window.location.origin,
    });
    const config = screen.getByLabelText('Fluent Bit configuration for web-03');
    expect(config.textContent).toMatch(/Authorization Bearer cnt_mock[0-9a-f]+/);
    expect(config.textContent).toContain('source=nginx_access&host=web-03&ack=stored');
    const install = screen.getByRole('link', { name: /Fluent Bit installation page/ });
    expect(install).toHaveAttribute('href', FLUENT_BIT_INSTALL_URL.linux);
    expect(install).toHaveAttribute('target', '_blank');
    expect(screen.getByText(/compare the fingerprint of its key: the right one is in that page/)).toBeInTheDocument();
    const commands = fluentBitCommands('linux');
    const shown = [...document.querySelectorAll('pre')].map(({ textContent }) => textContent);
    expect(shown.slice(1)).toEqual([commands.place, commands.check, commands.service]);
    expect(screen.getAllByRole('button', { name: 'Copy the commands' })).toHaveLength(3);
    expect(screen.getByRole('button', { name: 'Download ambar.yaml' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy the configuration' })).toBeInTheDocument();
    expect(screen.getByText(/Waiting for its first events/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Done' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(screen.queryByText('Now install it on web-03')).not.toBeInTheDocument();
    // Focus returns to the button that opened the assistant; a new one starts empty.
    expect(screen.getByRole('button', { name: 'Add a host' })).toHaveFocus();
    expect(within(await hostsTable()).getByText('web-03')).toBeInTheDocument();
    await openAddHost(user);
    expect(screen.getByLabelText('Host name')).toHaveValue('');
  });

  it('gives the certificate of a server that nobody else signed, as one more step (S43)', async () => {
    const user = userEvent.setup();
    mockOwnAuthority({ filename: 'ambar-ca.crt', text: 'PEM', fingerprint: 'AA:BB' });
    renderApp({ path: '/hosts', language: 'es' });
    await openAddHost(user, 'Agregar un host');
    await user.type(await screen.findByLabelText('Nombre del host'), 'web-03');
    await user.click(screen.getByRole('button', { name: 'Crear el token y la configuración' }));
    const step = (
      await screen.findByRole('heading', { name: /certificado de este servidor/ })
    ).closest('li');
    if (step === null) throw new Error('the certificate is not in a step');
    expect(step).toHaveTextContent(/^d/);
    expect(within(step).getByRole('button', { name: 'Descargar ambar-ca.crt' })).toBeVisible();
    expect(step).toHaveTextContent('sudo install -m 644 ambar-ca.crt /var/lib/fluent-bit/ambar/');
    // The two that come after it are still the last ones.
    const letters = screen.getAllByRole('listitem').map((item) => item.textContent.charAt(0));
    expect(letters.join('')).toContain('abcdef');
  });

  it('adds a Linux host that sends its journal: the journal or auth.log, never both', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies('POST', '/api/hosts');
    renderApp({ path: '/hosts', language: 'en' });
    await openAddHost(user);
    await user.type(await screen.findByLabelText('Host name'), 'app-01');
    const authLog = screen.getByRole('checkbox', { name: 'Linux auth.log' });
    const journal = screen.getByRole('checkbox', {
      name: 'journald (systemd journal), recommended',
    });
    expect(journal).toBeChecked();
    expect(authLog).not.toBeChecked();
    expect(
      screen.getByText(/With both, every sign-in would be stored and counted twice/),
    ).toBeInTheDocument();

    // Ticking one clears the other, and the other sources stay as they were.
    await user.click(screen.getByRole('checkbox', { name: 'Apache access log' }));
    await user.click(authLog);
    expect(journal).not.toBeChecked();
    await user.click(journal);
    expect(journal).toBeChecked();
    expect(authLog).not.toBeChecked();
    expect(screen.getByRole('checkbox', { name: 'Apache access log' })).toBeChecked();
    // The journal names the machine as the machine names itself.
    expect(screen.getByText('hostname')).toBeInTheDocument();
    expect(screen.queryByText('hostname -s')).not.toBeInTheDocument();
    await user.click(authLog);
    expect(authLog).toBeChecked();
    expect(journal).not.toBeChecked();
    expect(screen.getByText('hostname -s')).toBeInTheDocument();
    await user.click(journal);

    await user.click(
      screen.getByRole('button', { name: 'Create the token and the configuration' }),
    );
    expect(await screen.findByText('Now install it on app-01')).toBeInTheDocument();
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({
      name: 'app-01',
      system: 'linux',
      sources: ['apache_access', 'journald'],
      serverUrl: window.location.origin,
    });
    const config = screen.getByLabelText('Fluent Bit configuration for app-01');
    expect(config.textContent).toContain('source=journald&host=app-01&ack=stored');
    expect(screen.queryByText(/marked for deletion/)).not.toBeInTheDocument();
  });

  it('says in Spanish why the journal and auth.log are one or the other', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/hosts', language: 'es' });
    await openAddHost(user, 'Agregar un host');
    expect(
      await screen.findByRole('checkbox', { name: 'journald (diario de systemd), recomendado' }),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/cada inicio de sesión quedaría guardado y contado dos veces/),
    ).toBeInTheDocument();
    // Read with the group, not only printed under it (S14b-R02).
    expect(screen.getByRole('group', { name: 'Qué recolectar' })).toHaveAccessibleDescription(
      /Elige uno de los dos/,
    );
  });

  it('changes the journal for auth.log from the keyboard alone, told beforehand that one clears the other (S14b-R02)', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies('POST', '/api/hosts');
    renderApp({ path: '/hosts', language: 'en' });
    await openAddHost(user);
    await user.type(await screen.findByLabelText('Host name'), 'app-02');
    // Ticking one box clears another, which nothing announces: the sentence that says so
    // is the group's description, so a screen reader reads it on entering the group.
    const group = screen.getByRole('group', { name: 'What to collect' });
    expect(group).toHaveAccessibleDescription(/Choose one of the two/);
    const authLog = within(group).getByRole('checkbox', { name: 'Linux auth.log' });
    const journal = within(group).getByRole('checkbox', { name: /^journald/ });
    journal.focus();
    await user.tab();
    expect(authLog).toHaveFocus();
    await user.keyboard(' ');
    expect(authLog).toBeChecked();
    expect(journal).not.toBeChecked();
    // Back to the journal, and auth.log is cleared in turn; focus stays where it was.
    await user.tab({ shift: true });
    expect(journal).toHaveFocus();
    await user.keyboard(' ');
    expect(journal).toBeChecked();
    expect(authLog).not.toBeChecked();
    expect(journal).toHaveFocus();
    screen.getByLabelText(/Ámbar's address/).focus();
    await user.keyboard('{Enter}');

    expect(await screen.findByText('Now install it on app-02')).toBeInTheDocument();
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({
      name: 'app-02',
      system: 'linux',
      sources: ['journald'],
      serverUrl: window.location.origin,
    });
  });

  it('asks what to collect before the name, whose command depends on it (S14b-R03)', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies('POST', '/api/hosts');
    renderApp({ path: '/hosts', language: 'en' });
    await openAddHost(user);
    const name = await screen.findByLabelText('Host name');
    const group = screen.getByRole('group', { name: 'What to collect' });
    // On the page the boxes come before the name, and so they do from the keyboard.
    expect(group.compareDocumentPosition(name) & Node.DOCUMENT_POSITION_FOLLOWING).not.toBe(0);
    screen.getByRole('button', { name: 'Firewall or other' }).focus();
    await user.tab();
    // The journal goes first, and is chosen: nearly any Linux of today has it (S54).
    const journal = within(group).getByRole('checkbox', { name: /^journald/ });
    expect(journal).toHaveFocus();
    expect(journal).toBeChecked();
    await user.tab();
    expect(within(group).getByRole('checkbox', { name: 'Linux auth.log' })).toHaveFocus();
    await user.tab();
    await user.tab();
    expect(within(group).getByRole('checkbox', { name: 'Apache access log' })).toHaveFocus();
    await user.tab();
    await user.tab();
    expect(within(group).getByRole('checkbox', { name: 'Traefik access log' })).toHaveFocus();
    await user.tab();
    expect(name).toHaveFocus();
    // So the command read when the name is typed is already the journal's: where the
    // machine has a full name, `hostname -s` would print one every journal entry is
    // refused under.
    expect(screen.getByText('hostname')).toBeInTheDocument();
    expect(screen.queryByText('hostname -s')).not.toBeInTheDocument();
    await user.keyboard('app-01.corp.example');
    await user.keyboard('{Enter}');

    expect(await screen.findByText('Now install it on app-01.corp.example')).toBeInTheDocument();
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({
      name: 'app-01.corp.example',
      system: 'linux',
      sources: ['journald'],
      serverUrl: window.location.origin,
    });
  });

  it('adds a Windows host with the channels chosen, from the keyboard alone', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies('POST', '/api/hosts');
    renderApp({ path: '/hosts', language: 'en' });
    await openAddHost(user);
    await screen.findByLabelText('Host name');
    // Choose Windows first: how a machine names itself depends on its system.
    screen.getByRole('button', { name: 'Linux' }).focus();
    await user.tab();
    expect(screen.getByRole('button', { name: 'Windows' })).toHaveFocus();
    await user.keyboard('{Enter}');
    expect(screen.getByRole('button', { name: 'Windows' })).toHaveAttribute('aria-pressed', 'true');
    await user.tab();
    expect(screen.getByRole('button', { name: 'Firewall or other' })).toHaveFocus();
    // What to collect comes next (S14b-R03): the logs every Windows has are ticked, and
    // Sysmon, installed separately, is not (S14c-02). Untick OpenSSH, then tick Sysmon.
    expect(screen.getByRole('group', { name: 'Windows logs' })).toHaveAccessibleDescription(
      /^Tick Sysmon only where it is installed\./,
    );
    for (const label of [
      'Security log',
      'System log',
      'PowerShell',
      'Microsoft Defender',
      'OpenSSH (who comes in by SSH)',
    ]) {
      await user.tab();
      const box = screen.getByRole('checkbox', { name: label });
      expect(box).toHaveFocus();
      expect(box).toBeChecked();
    }
    await user.keyboard(' ');
    await user.tab();
    const sysmon = screen.getByRole('checkbox', { name: 'Sysmon (installed separately)' });
    expect(sysmon).toHaveFocus();
    expect(sysmon).not.toBeChecked();
    await user.keyboard(' ');
    // Then the name: the full one its events carry, and the form shows how to read it.
    await user.tab();
    const name = screen.getByLabelText('Host name');
    expect(name).toHaveFocus();
    expect(name).toHaveAccessibleDescription(/in a domain, the full name, such as pc-07/);
    expect(
      screen.getByText('(Get-WinEvent -LogName System -MaxEvents 1).MachineName'),
    ).toBeInTheDocument();
    expect(screen.queryByText('hostname -s')).not.toBeInTheDocument();
    await user.keyboard('ws-0190.corp.example');
    screen.getByLabelText(/Ámbar's address/).focus();
    await user.keyboard('{Enter}');

    expect(await screen.findByText('Now install it on ws-0190.corp.example')).toBeInTheDocument();
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toMatchObject({
      name: 'ws-0190.corp.example',
      system: 'windows',
      sources: ['windows_event'],
      channels: ['security', 'system', 'powershell', 'defender', 'sysmon'],
    });
    expect(screen.getByText(/compare what Get-FileHash prints/)).toBeInTheDocument();
    // One that this Windows does not have is named before Fluent Bit is left on (S78).
    expect(screen.getByText(/^\$logs = wevtutil el/)).toHaveTextContent(
      '"Security", "System", "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-Sysmon/Operational" | Where-Object',
    );
    // What to ask Windows for goes by the logs that were chosen (S63).
    expect(screen.getByText(/go in PowerShell, opened as an administrator/)).toBeInTheDocument();
    expect(screen.getByText(/marked for deletion, close the Services window/)).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: 'Tell Windows what to write down' }),
    ).toBeInTheDocument();
    expect(screen.getByText(/on a domain controller.*Of PowerShell it asks/i)).toBeInTheDocument();
    expect(screen.queryByText(/You did not choose Sysmon/)).not.toBeInTheDocument();
    const commands = screen.getByText(/auditpol/);
    expect(commands).toHaveTextContent('Kerberos Authentication Service');
    expect(commands).not.toHaveTextContent('Process Creation');
  });

  it('asks a Windows without Sysmon for its programs, and a Linux for nothing (S63)', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/hosts', language: 'es' });
    await openAddHost(user, 'Agregar un host');
    await user.click(screen.getByRole('button', { name: 'Windows' }));
    await user.type(screen.getByLabelText('Nombre del host'), 'dc-01.corp.example');
    const create = () =>
      user.click(screen.getByRole('button', { name: 'Crear el token y la configuración' }));
    await create();
    expect(await screen.findByText('Falta instalarlo en dc-01.corp.example')).toBeInTheDocument();
    expect(screen.getByText(/Como no elegiste Sysmon/)).toBeInTheDocument();
    expect(screen.getByText(/auditpol/)).toHaveTextContent('Process Creation');
    await user.click(screen.getByRole('button', { name: 'Listo' }));

    await openAddHost(user, 'Agregar un host');
    await user.type(await screen.findByLabelText('Nombre del host'), 'web-04');
    await create();
    expect(await screen.findByText('Falta instalarlo en web-04')).toBeInTheDocument();
    expect(screen.queryByText('Dile a Windows qué anotar')).not.toBeInTheDocument();
    expect(screen.queryByText(/abierto como administrador/)).not.toBeInTheDocument();
  });

  it('says that the address of this machine is of no use to another one (S54)', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/hosts', language: 'es' });
    await openAddHost(user, 'Agregar un host');
    const address = screen.getByLabelText(/Dirección de Ámbar/);
    // The tests, as whoever tries it in their own machine, open the dashboard at localhost.
    expect(address).toHaveValue(window.location.origin);
    expect(address).toHaveAccessibleDescription(/solo sirve si el host es esta misma máquina/);
    await user.type(screen.getByLabelText('Nombre del host'), 'archivos-01');
    expect(address).toHaveAccessibleDescription(/solo sirve si archivos-01 es esta misma/);
    await user.clear(address);
    await user.type(address, 'https://siem.empresa.lan');
    expect(address).toHaveAccessibleDescription(/Usa https/);
  });

  it('says by itself when the first events arrive, or that they are refused (S54)', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/hosts', language: 'en' });
    await openAddHost(user);
    await user.type(await screen.findByLabelText('Host name'), 'web-03');
    await user.click(
      screen.getByRole('button', { name: 'Create the token and the configuration' }),
    );
    await screen.findByText('Now install it on web-03');
    expect(screen.getByText(/Waiting for its first events/)).toHaveAttribute('role', 'status');
    const host = mockHosts().find(({ name }) => name === 'web-03');
    if (!host) throw new Error('it is not among the hosts');
    Object.assign(host, { status: 'ok', linesRejected: 12 });
    expect(
      await screen.findByText(/Ámbar refuses them: the machine uses another name/, undefined, {
        timeout: 20_000,
      }),
    ).toBeInTheDocument();
    host.eventsLast24h = 40;
    useNewestMockToken('web-03');
    expect(
      await screen.findByText('The events of web-03 are arriving.', undefined, { timeout: 20_000 }),
    ).toBeInTheDocument();
    // What is above says the same.
    expect(screen.getByText('web-03 sends already')).toBeInTheDocument();
    expect(screen.queryByText('Now install it on web-03')).not.toBeInTheDocument();
  });

  // Whoever read that its events were arriving, and revoked the key of before, lost the rest.
  it('does not take what comes with the key of before for the new one (S92)', async () => {
    const user = userEvent.setup();
    addMockToken({ label: 'host web-01', sources: [], hosts: ['web-01'] });
    useNewestMockToken('web-01');
    renderApp({ path: '/hosts', language: 'en' });
    await openAddHost(user);
    await user.type(await screen.findByLabelText('Host name'), 'web-01');
    await user.click(
      screen.getByRole('button', { name: 'Create the token and the configuration' }),
    );
    expect(await screen.findByText(/but with the key that it had before/)).toHaveAttribute(
      'role',
      'status',
    );
    expect(screen.getByText('Now install it on web-01')).toBeInTheDocument();
    expect(screen.queryByText(/had before still/)).not.toBeInTheDocument();

    useNewestMockToken('web-01');
    expect(
      await screen.findByText('The events of web-01 are arriving.', undefined, { timeout: 20_000 }),
    ).toBeInTheDocument();
    expect(screen.getByText(/web-01 had before still works?\./)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /^Take the keys? of before away$/ }));
    await waitFor(() => expect(screen.queryByText(/had before still/)).not.toBeInTheDocument());
    const [newest, ...before] = mockTokensOf('web-01');
    expect(newest?.revokedAt).toBeNull();
    expect(before.length).toBeGreaterThan(0);
    expect(before.every(({ revokedAt }) => revokedAt !== null)).toBe(true);
  });

  it('shows the steps again of one that has not sent anything, or takes it out (S54)', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies('POST', '/api/hosts');
    renderApp({ path: '/hosts', language: 'en' });
    const row = rowOf(await hostsTable(), 'new-host-01');
    await user.click(
      within(row).getByRole('button', { name: 'See the steps to install new-host-01' }),
    );
    const dialog = await screen.findByRole('dialog', { name: 'Install new-host-01' });
    expect(within(dialog).getByLabelText('Host name')).toHaveValue('new-host-01');
    expect(dialog).toHaveTextContent('that it never used are not valid any more');
    await user.click(
      within(dialog).getByRole('button', { name: 'Create the token and the configuration' }),
    );
    await screen.findByText('Now install it on new-host-01');
    expect(bodies).toMatchObject([{ name: 'new-host-01', again: true }]);
    await user.click(screen.getByRole('button', { name: 'Done' }));

    // Its row opens what there is to do with it.
    await user.click(rowOf(await hostsTable(), 'new-host-01'));
    const drawer = await screen.findByRole('dialog', { name: 'Change new-host-01' });
    const todo = within(drawer).getByRole('region', { name: 'It does not send anything yet' });
    await user.click(within(todo).getByRole('button', { name: 'Take it out' }));
    expect(await screen.findByText('new-host-01 is not in the list any more')).toBeInTheDocument();
    await waitFor(async () =>
      expect(within(await hostsTable()).queryByText('new-host-01')).toBeNull(),
    );
    expect(mockHosts().some(({ name }) => name === 'new-host-01')).toBe(false);
    // One that sends has none of it.
    await user.click(rowOf(await hostsTable(), 'web-01'));
    const other = await screen.findByRole('dialog', { name: 'Change web-01' });
    expect(within(other).queryByRole('button', { name: 'Take it out' })).toBeNull();
  });

  it.each([
    ['a host name with a space', 'web 03', undefined, 'Use letters, digits'],
    ['a host name with markup', HOSTILE.img, undefined, 'Use letters, digits'],
    ['a server over plain http', 'web-03', 'http://siem.example.org', 'Use an https address'],
    ['a server with a password', 'web-03', 'https://a:b@siem.example.org', 'Use an https address'],
  ])('refuses %s before sending anything', async (_case, hostName, serverUrl, message) => {
    const user = userEvent.setup();
    const bodies = captureBodies('POST', '/api/hosts');
    renderApp({ path: '/hosts', language: 'en' });
    await openAddHost(user);
    await user.type(await screen.findByLabelText('Host name'), hostName);
    if (serverUrl !== undefined) {
      const address = screen.getByLabelText(/Ámbar's address/);
      await user.clear(address);
      await user.type(address, serverUrl);
    }
    await user.click(
      screen.getByRole('button', { name: 'Create the token and the configuration' }),
    );
    expect((await screen.findByRole('alert')).textContent).toContain(message);
    expect(bodies).toEqual([]);
  });
});

describe('what a host sent that nobody could read (S59)', () => {
  /** Opens a host by its row, and returns what its drawer says of the refused lines. */
  async function refusedLines(name: string, dialogName: string, title = 'Refused lines') {
    const user = userEvent.setup();
    await user.click(await screen.findByText(name, { selector: 'td *' }));
    const dialog = await screen.findByRole('dialog', { name: dialogName });
    return { user, dialog, section: within(dialog).getByRole('region', { name: title }) };
  }

  it('is with the host: why, how many, and the first ones and the last ones as they came', async () => {
    const { container } = renderApp({ path: '/hosts', language: 'en' });
    const { dialog, section } = await refusedLines('bastion-01', 'Change bastion-01');
    const list = await within(section).findByRole('list', { name: 'It is not a line of syslog' });
    expect(section).toHaveTextContent('Linux auth.log: 41 lines, the last one 35 minutes ago');
    const items = within(list).getAllByRole('listitem');
    expect(items).toHaveLength(7);
    // The spaces of a line are of the line.
    expect(items[1]?.querySelector('pre')?.textContent).toBe(
      '  File "/usr/local/bin/keys-sync", line 88, in <module>',
    );
    expect(items[3]).toHaveTextContent(/^35 more in between$/);
    expect(items[5]).toHaveTextContent('An empty line');
    // What whoever sends writes in a line is text.
    expect(items[6]).toHaveTextContent(HOSTILE.script);
    expect(container.ownerDocument.querySelector('script')).toBeNull();
    const refused = within(dialog).getByText('Refused', { selector: 'dt' }).parentElement;
    expect(refused).toHaveTextContent('41, the last one 35 minutes ago');
  });

  it('says what was wrong in Spanish, and that a line went on', async () => {
    renderApp({ path: '/hosts', language: 'es' });
    const { section } = await refusedLines('WS-0187', 'Cambiar WS-0187', 'Líneas rechazadas');
    const list = await within(section).findByRole('list', {
      name: 'No es un evento de Windows (EventID missing or invalid)',
    });
    expect(section).toHaveTextContent('Registro de eventos de Windows: 3 líneas, la última hace 5');
    const items = within(list).getAllByRole('listitem');
    expect(items).toHaveLength(3);
    expect(items.map((item) => /Sigue\./.test(item.textContent))).toEqual([false, false, true]);
  });

  it('stands out in the table only when there are some of today', async () => {
    renderApp({ path: '/hosts', language: 'en' });
    const table = await hostsTable();
    expect(within(rowOf(table, 'bastion-01')).getByText('41')).toHaveClass('text-warn');
    expect(within(rowOf(table, 'WS-0187')).getByText('3')).not.toHaveClass('text-warn');
  });

  it('is not there for a host with none, and says so when none is kept', async () => {
    server.use(http.get('/api/hosts/:name/unread', () => HttpResponse.json({ items: [] })));
    const { unmount } = renderApp({ path: '/hosts?host=web-01', language: 'en' });
    const none = await screen.findByRole('dialog', { name: 'Change web-01' });
    expect(within(none).queryByRole('region', { name: 'Refused lines' })).not.toBeInTheDocument();
    unmount();
    renderApp({ path: '/hosts?host=bastion-01', language: 'en' });
    expect(await screen.findByText(/^None of them is kept\./)).toBeInTheDocument();
  });

  it('opens from the address, which a page that says what is wrong gives, and leaves it', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/hosts?host=bastion-01', language: 'en' });
    const dialog = await screen.findByRole('dialog', { name: 'Change bastion-01' });
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    await waitFor(() => expect(router.state.location.search).toBe(''));
  });

  it('is for whoever only looks too, without what they cannot change', async () => {
    renderApp({ path: '/hosts', language: 'en', role: 'viewer' });
    const { dialog, section } = await refusedLines('bastion-01', 'bastion-01');
    expect(
      await within(section).findByRole('list', { name: 'It is not a line of syslog' }),
    ).toBeInTheDocument();
    expect(within(dialog).queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
    expect(within(dialog).queryByRole('combobox')).not.toBeInTheDocument();
    const limit = within(dialog).getByText('Alert after', { selector: 'dt' }).parentElement;
    expect(limit).toHaveTextContent('1 day');
  });
});

describe('the add-host form: what to collect', () => {
  it('keeps the auth log and the journal apart, whichever is ticked last', () => {
    expect(withSource(['linux_auth', 'nginx_access'], 'journald', true)).toEqual([
      'nginx_access',
      'journald',
    ]);
    expect(withSource(['journald', 'apache_access'], 'linux_auth', true)).toEqual([
      'apache_access',
      'linux_auth',
    ]);
    // Other sources are ticked and cleared on their own.
    expect(withSource(['journald'], 'nginx_access', true)).toEqual(['journald', 'nginx_access']);
    expect(withSource(['journald', 'nginx_access'], 'nginx_access', false)).toEqual(['journald']);
    expect(withSource(['journald'], 'journald', false)).toEqual([]);
    // Ticking what is ticked changes nothing but its place.
    expect(withSource(['linux_auth', 'nginx_access'], 'linux_auth', true)).toEqual([
      'nginx_access',
      'linux_auth',
    ]);
  });

  it('shows the command that prints the name the chosen sources carry', () => {
    expect(hostNameCommand('linux', ['linux_auth'])).toBe('hostname -s');
    expect(hostNameCommand('linux', ['nginx_access', 'journald'])).toBe('hostname');
    expect(hostNameCommand('windows', ['windows_event'])).toBe(
      '(Get-WinEvent -LogName System -MaxEvents 1).MachineName',
    );
  });
});

describe('system alerts', () => {
  function silentAlert() {
    const alert = mockDb().alerts.find((a) => a.ruleType === 'system');
    if (!alert) throw new Error('fixture missing');
    return alert;
  }

  it('shows the monitor in the page language, and the hosts page as the next step', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: `/alerts/${silentAlert().id}`, language: 'es' });
    expect(await screen.findByText(/Ámbar no ha recibido nada de este host/)).toBeInTheDocument();
    expect(screen.getAllByText('Monitor de Ámbar').length).toBeGreaterThan(0);
    // As the title of the alert and as the name of the monitor.
    expect(screen.getAllByText('Un host dejó de enviar eventos')).toHaveLength(2);
    // A monitor is part of the code, so its license is the code's (S49).
    expect(
      screen.getByRole('link', { name: /GNU Affero General Public License 3.0/ }),
    ).toHaveAttribute('href', 'https://www.gnu.org/licenses/agpl-3.0.html');
    expect(screen.getByText(/no hay eventos que mostrar/)).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Playbook' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('link', { name: 'Ver db-02 en la página de hosts' }));
    // With that host open, where its limit is.
    expect(router.state.location.pathname).toBe('/hosts');
    expect(await screen.findByRole('dialog', { name: 'Cambiar db-02' })).toBeInTheDocument();
  });
});
