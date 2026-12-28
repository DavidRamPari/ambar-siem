/**
 * The logs of web servers when a host is added (S68): where each one is, what makes a server write
 * it, and a log that was chosen and of which nothing has ever come.
 */
import { FLUENT_BIT_FILE, WEB_LOG_PATHS, type HostSummary } from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { pathsOf } from '../src/features/hosts/form';
import { mockHosts } from '../src/features/hosts/mocks';
import { violations } from './axe';
import { renderApp } from './render';
import { server } from './setup';

type User = ReturnType<typeof userEvent.setup>;

function capturePosts() {
  const bodies: Array<Record<string, unknown>> = [];
  server.events.on('request:start', ({ request }) => {
    if (request.method === 'POST' && new URL(request.url).pathname === '/api/hosts') {
      void request
        .clone()
        .json()
        .then((body: Record<string, unknown>) => bodies.push(body));
    }
  });
  return bodies;
}

async function addHost(user: User, ...logs: string[]) {
  renderApp({ path: '/hosts', language: 'en' });
  await user.click(await screen.findByRole('button', { name: 'Add a host' }));
  const dialog = await screen.findByRole('dialog', { name: 'Add a host' });
  for (const log of logs) await user.click(within(dialog).getByRole('checkbox', { name: log }));
  await user.type(within(dialog).getByLabelText('Host name'), 'edge-01');
  return dialog;
}
const create = (user: User) =>
  user.click(screen.getByRole('button', { name: 'Create the token and the configuration' }));
const NGINX = 'nginx access log';

function change(name: string, what: Partial<HostSummary>) {
  const host = mockHosts().find((one) => one.name === name);
  if (!host) throw new Error(`no ${name} among the hosts`);
  Object.assign(host, what);
}

describe('where a web log is', () => {
  it('is asked for the ones that are chosen, and not sent when it is where it usually is', async () => {
    const user = userEvent.setup();
    const bodies = capturePosts();
    const dialog = await addHost(user);
    expect(
      within(dialog).queryByRole('group', { name: 'Where each web log is' }),
    ).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('checkbox', { name: NGINX }));
    const places = within(dialog).getByRole('group', { name: 'Where each web log is' });
    expect(places).toHaveAccessibleDescription(/the path is the one of the machine/);
    const nginx = within(places).getByRole('textbox', { name: NGINX });
    expect(nginx).toHaveValue('/var/log/nginx/*access*.log');
    expect(nginx).toHaveAccessibleDescription(/Nginx Proxy Manager is nginx too/);
    expect(within(places).getAllByRole('textbox')).toHaveLength(1);
    expect(await violations()).toEqual([]);
    await create(user);
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({
      name: 'edge-01',
      system: 'linux',
      sources: ['journald', 'nginx_access'],
      serverUrl: window.location.origin,
    });
  });

  it('is what somebody writes, one path in each line', async () => {
    const user = userEvent.setup();
    const bodies = capturePosts();
    await addHost(user, NGINX, 'Apache access log');
    const nginx = screen.getByRole('textbox', { name: NGINX });
    await user.clear(nginx);
    await user.type(nginx, '/opt/npm/data/logs/*_access.log{enter} /srv/tienda/acceso.log{enter}');
    await create(user);
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]?.paths).toEqual({
      nginx_access: ['/opt/npm/data/logs/*_access.log', '/srv/tienda/acceso.log'],
    });
  });

  it('says which one is no path, and sends nothing', async () => {
    const user = userEvent.setup();
    const bodies = capturePosts();
    await addHost(user, NGINX, 'Apache access log');
    const apache = screen.getByRole('textbox', { name: 'Apache access log' });
    for (const wrong of ['access.log', '/var/log/../../etc/shadow', '/var/log/$x']) {
      await user.clear(apache);
      await user.type(apache, wrong);
      await create(user);
      expect(await screen.findByRole('alert')).toHaveTextContent(
        'Check the paths: each one begins with /',
      );
      expect(apache).toBeInvalid();
      expect(screen.getByRole('textbox', { name: NGINX })).toBeValid();
    }
    // Nothing is not a place either.
    await user.clear(apache);
    await create(user);
    expect(apache).toBeInvalid();
    expect(bodies).toEqual([]);
  });

  it('comes with what makes a server write it, when it does not until it is told', async () => {
    const user = userEvent.setup();
    const dialog = await addHost(user, 'Caddy access log', 'Traefik access log');
    const places = within(dialog).getByRole('group', { name: 'Where each web log is' });
    const [caddy, traefik] = [...places.querySelectorAll('pre')].map((pre) => pre.textContent);
    expect(caddy).toBe('log {\n\toutput file /var/log/caddy/access.log\n}');
    expect(traefik).toContain('filePath: /var/log/traefik/access.log');
    expect(traefik).toContain('format: json');
    // It is written where the configuration looks for it.
    const asPattern = (path: string) =>
      new RegExp(`^${path.replaceAll('.', '\\.').replaceAll('*', '[^/]*')}$`);
    expect('/var/log/caddy/access.log').toMatch(asPattern(WEB_LOG_PATHS.caddy_access[0] ?? ''));
    expect('/var/log/traefik/access.log').toMatch(asPattern(WEB_LOG_PATHS.traefik_access[0] ?? ''));
    expect(within(places).getAllByText(/needs Fluent Bit 4\.2 or newer/)).toHaveLength(2);
    expect(await violations()).toEqual([]);
  });

  it('is only told of the logs that are chosen', () => {
    const places = { nginx_access: '/a/b.log, /c/d.log', apache_access: '/e.log' };
    expect(pathsOf(['journald', 'nginx_access'], places)).toEqual({
      nginx_access: ['/a/b.log', '/c/d.log'],
    });
    expect(pathsOf(['journald'], places)).toBeUndefined();
    expect(
      pathsOf(['apache_access'], { apache_access: WEB_LOG_PATHS.apache_access.join('\n') }),
    ).toBeUndefined();
  });
});

describe('a log that was chosen and never came', () => {
  it('is told while its first events are waited for, though others come', async () => {
    const user = userEvent.setup();
    await addHost(user, NGINX);
    await create(user);
    await screen.findByText('Now install it on edge-01');
    change('edge-01', {
      status: 'ok',
      eventsLast24h: 12,
      sources: ['journald'],
      awaited: ['nginx_access'],
    });
    expect(
      await screen.findByText(
        /^Events of edge-01 are arriving, and none yet of: nginx access log\./,
        undefined,
        { timeout: 20_000 },
      ),
    ).toHaveAttribute('role', 'status');
    change('edge-01', { sources: ['journald', 'nginx_access'], awaited: [] });
    expect(
      await screen.findByText('The events of edge-01 are arriving.', undefined, {
        timeout: 20_000,
      }),
    ).toBeInTheDocument();
  });

  it('is in the list and in the panel of the host, with what to do', async () => {
    change('web-01', { awaited: ['caddy_access'] });
    change('new-host-01', { awaited: ['journald', 'nginx_access'] });
    const user = userEvent.setup();
    renderApp({ path: '/hosts', language: 'en' });
    const table = await screen.findByRole('table', { name: 'Hosts, by name' });
    expect(within(table).getByText('Missing: Caddy access log')).toBeInTheDocument();
    // One that has not sent anything misses all of them, which its state already says.
    expect(within(table).getAllByText(/^Missing/)).toHaveLength(1);
    await user.click(within(table).getByText('web-01'));
    const drawer = await screen.findByRole('dialog', { name: 'Change web-01' });
    const section = within(drawer).getByRole('region', {
      name: 'Nothing has come yet of: Caddy access log',
    });
    expect(section).toHaveTextContent(`The path is in path, in ${FLUENT_BIT_FILE.linux}.`);
    expect(section.querySelector('pre')?.textContent).toBe(
      `sudoedit ${FLUENT_BIT_FILE.linux}\nsudo systemctl restart ambar-fluent-bit`,
    );
    expect(await violations()).toEqual([]);
  });
});
