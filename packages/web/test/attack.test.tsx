import type { AttackResponse } from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import { HEAT_CLASSES, heatLevel } from '../src/features/attack/heat';
import { MOCK_COVERAGE } from '../src/features/attack/mocks';
import { currentSearch, renderApp } from './render';
import { server } from './setup';
import { phoneWindow } from './viewport';

function cell(id: string): HTMLElement {
  const element = document.querySelector<HTMLElement>(`[data-technique="${id}"]`);
  if (!element) throw new Error(`no cell ${id}`);
  return element;
}

describe('ATT&CK matrix', () => {
  it('shows tactic columns with alert counts as text', async () => {
    renderApp({ path: '/attack', language: 'en' });
    const column = (await screen.findByRole('heading', { name: 'Credential Access' })).closest(
      'section',
    ) as HTMLElement;
    const bruteForce = within(column).getByText(
      (_, element) => element?.getAttribute('data-technique') === 'T1110.001',
    );
    expect(bruteForce).toHaveTextContent('Password Guessing');
    expect(bruteForce).toHaveTextContent(/[1-9]\d* alerts?/);
  });

  it('shows only techniques with alerts by default and says which tactics it hides', async () => {
    renderApp({ path: '/attack', language: 'en' });
    await screen.findByRole('heading', { name: 'Credential Access' });
    const cells = document.querySelectorAll<HTMLElement>('[data-technique]');
    expect(cells.length).toBeGreaterThan(0);
    for (const element of cells) expect(within(element).queryByText('0 alerts')).toBeNull();
    expect(screen.getByText(/without activity (is|are) hidden/)).toBeInTheDocument();
  });

  it('links a cell to the alerts list filtered by technique and time range', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/attack?range=7d', language: 'en' });
    await screen.findByRole('heading', { name: 'Credential Access' });
    const link = cell('T1110.003');
    expect(link).toHaveAttribute('href', '/alerts?range=7d&technique=T1110.003');

    await user.click(link);
    expect(router.state.location.pathname).toBe('/alerts');
    expect(currentSearch(router).get('technique')).toBe('T1110.003');
    const table = await screen.findByRole('table', { name: /Alerts, newest first/ });
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(2));
    expect(
      within(table).getByText('SSH password spraying from a single source'),
    ).toBeInTheDocument();
  });

  it('switches to rule coverage and can show every technique', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/attack', language: 'en' });
    await screen.findByRole('heading', { name: 'Credential Access' });

    await user.click(screen.getByRole('button', { name: 'Rule coverage' }));
    expect(currentSearch(router).get('view')).toBe('coverage');
    expect(cell('T1190')).toHaveTextContent(/[1-9]\d* rules?/);
    expect(cell('T1190')).toHaveAttribute('href', '/rules?technique=T1190');
    const active = document.querySelectorAll('[data-technique]');
    for (const element of active)
      expect(within(element as HTMLElement).queryByText('0 rules')).toBeNull();

    await user.click(screen.getByRole('checkbox', { name: 'Show all techniques' }));
    expect(currentSearch(router).get('all')).toBe('1');
    expect(document.querySelectorAll('[data-technique]').length).toBeGreaterThan(active.length);
    // Cells without rules still say so in text, for screen readers.
    expect(
      [...document.querySelectorAll<HTMLElement>('[data-technique]')].some(
        (element) => within(element).queryByText('0 rules') !== null,
      ),
    ).toBe(true);
    // A long name may break after its slash instead of running over the next column.
    expect(cell('T1053')).toHaveTextContent('Scheduled Task/Job');
    expect(cell('T1053').querySelector('wbr')?.previousSibling).toHaveTextContent(/\/$/);
  });
});

describe('what the rules have to look at (S29)', () => {
  const connect = async (name = 'What to connect') =>
    (await screen.findByRole('heading', { name })).closest('section') as HTMLElement;
  const feeds = (panel: HTMLElement) =>
    [...panel.querySelectorAll<HTMLElement>('[data-feed]')].map(({ dataset }) => dataset.feed);
  const feed = (panel: HTMLElement, name: string) => {
    const element = panel.querySelector<HTMLElement>(`[data-feed="${name}"]`);
    if (!element) throw new Error(`no feed ${name}`);
    return element;
  };

  it('counts in a cell the rules that have logs, and draws apart the ones that have none', async () => {
    renderApp({ path: '/attack?view=coverage', language: 'en' });
    await screen.findByRole('heading', { name: 'Resource Development' });
    // Its only rule is about ClamAV, and no log of it arrives.
    const blind = cell('T1588.001');
    expect(within(blind).getByText('0 of 1')).toHaveAttribute('aria-hidden', 'true');
    expect(within(blind).getByText('0 of 1 rule')).toHaveClass('sr-only');
    expect(blind).toHaveClass('border-dashed');
    expect(cell('T1190')).not.toHaveClass('border-dashed');
    const column = blind.closest('section') as HTMLElement;
    expect(within(column).getByText(/^0 of \d+ techniques covered today$/)).toBeInTheDocument();
  });

  it('shows alone what would not be seen today, and says how it is drawn (S54)', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/attack?view=coverage&all=1', language: 'es' });
    await screen.findByRole('heading', { name: 'Resource Development' });
    expect(
      screen.getByText(/Con borde punteado, las que tienen reglas y hoy ningún log/),
    ).toBeVisible();
    const cells = () => [...document.querySelectorAll<HTMLElement>('[data-technique]')];
    const all = cells().length;

    await user.click(screen.getByRole('checkbox', { name: 'Solo lo que hoy no verías' }));
    expect(currentSearch(router).get('blind')).toBe('1');
    // One or the other: what has no rules is not among these.
    expect(screen.getByRole('checkbox', { name: 'Mostrar todas las técnicas' })).not.toBeChecked();
    expect(cells().length).toBeGreaterThan(0);
    expect(cells().length).toBeLessThan(all);
    for (const one of cells()) expect(one).toHaveClass('border-dashed');
    expect(cell('T1588.001')).toBeVisible();
    expect(screen.queryByText(/sin actividad/)).toBeNull();

    await user.click(screen.getByRole('checkbox', { name: 'Mostrar todas las técnicas' }));
    expect(currentSearch(router).get('blind')).toBeNull();
    expect(cells()).toHaveLength(all);

    // It is about the rules: the alerts have nothing like it.
    await user.click(screen.getByRole('checkbox', { name: 'Solo lo que hoy no verías' }));
    await user.click(screen.getByRole('button', { name: 'Alertas' }));
    expect(screen.queryByRole('checkbox', { name: 'Solo lo que hoy no verías' })).toBeNull();
    expect(await screen.findByRole('heading', { name: 'Credential Access' })).toBeVisible();
  });

  it('says when there is nothing that would not be seen (S54)', async () => {
    const whole = await fetch('/api/attack').then((res) => res.json() as Promise<AttackResponse>);
    server.use(
      http.get('/api/attack', () =>
        HttpResponse.json({
          ...whole,
          tactics: whole.tactics.map((tactic) => ({
            ...tactic,
            techniques: tactic.techniques.map((one) => ({ ...one, waiting: 0 })),
          })),
        }),
      ),
    );
    renderApp({ path: '/attack?view=coverage&blind=1', language: 'en' });
    expect(
      await screen.findByText('Every technique that has rules has logs to look at'),
    ).toBeVisible();
    expect(screen.queryByText(/dashed border/)).toBeNull();
  });

  it('is said at the start, with where to see what to connect (S54)', async () => {
    renderApp({ path: '/', language: 'es' });
    const line = await screen.findByText(/Hay 2,540 reglas sin logs que mirar\./);
    expect(within(line).getByRole('link', { name: 'Ver qué conectar' })).toHaveAttribute(
      'href',
      '/attack?view=coverage',
    );
  });

  it('says what to connect, first in the hosts that already send', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/attack?view=coverage', language: 'en' });
    const panel = await connect();
    expect(panel).toHaveTextContent('548 of 3,088 rules have logs to look at');
    const first = ['windows_sysmon', 'windows_security', 'windows_powershell', 'linux_sysmon'];
    expect(feeds(panel)).toEqual(first);

    const sysmon = feed(panel, 'windows_sysmon');
    expect(sysmon).toHaveTextContent(
      '2,196 more rules would work and 151 new techniques would be seen.',
    );
    expect(sysmon).toHaveTextContent('Missing from 2 hosts. See the hosts');
    expect(within(sysmon).getByRole('link')).toHaveAttribute('href', '/hosts');
    expect(feed(panel, 'windows_security')).toHaveTextContent(
      '2 hosts send it. Not arrived: process_creation.',
    );
    expect(feed(panel, 'windows_powershell')).toHaveTextContent('1 new technique would be seen.');

    // The matrix is under it, so the others wait to be asked for.
    const more = screen.getByRole('button', { name: 'Show 2 more' });
    expect(more).toHaveAttribute('aria-expanded', 'false');
    await user.click(more);
    expect(feeds(panel)).toEqual([...first, 'fortigate', 'm365']);
    expect(feed(panel, 'fortigate')).toHaveTextContent('Nobody sends it. Add a host');
    const office = feed(panel, 'm365');
    expect(office).toHaveTextContent('9 more rules would work.Nobody sends it.');
    expect(within(office).getByRole('link', { name: 'See the connectors' })).toHaveAttribute(
      'href',
      '/connectors',
    );
    await user.click(screen.getByRole('button', { name: 'Show fewer' }));
    expect(feeds(panel)).toEqual(first);
  });

  it('only names what arrives with nearly everything, and what it lacks', async () => {
    renderApp({ path: '/attack?view=coverage', language: 'en' });
    const panel = await connect();
    expect(
      within(panel).getByText(
        'Already arriving: Other Windows logs (without applocker, dns-server, ldap, and 1 more), ' +
          'Linux logs (without clamav, guacamole, and vsftpd), and Web access log.',
      ),
    ).toBeInTheDocument();
  });

  it('is in Spanish too', async () => {
    renderApp({ path: '/attack?view=coverage', language: 'es' });
    const panel = await connect('Qué conectar');
    expect(feed(panel, 'windows_sysmon')).toHaveTextContent(
      'Funcionarían 2,196 reglas más y se verían 151 técnicas nuevas.Falta en 2 hosts. Ver hosts',
    );
    expect(feed(panel, 'windows_powershell')).toHaveTextContent('se vería 1 técnica nueva.');
    expect(within(panel).getByText(/^Ya llega: /)).toHaveTextContent(
      'Logs de Linux (sin clamav, guacamole y vsftpd) y Log de acceso web.',
    );
    expect(within(cell('T1588.001')).getByText('0 de 1 regla')).toBeInTheDocument();
  });

  it('tells a file uploaded by hand, a host that it does not know yet, and the end of it', async () => {
    const [sysmon, ...others] = MOCK_COVERAGE.feeds;
    if (!sysmon) throw new Error('no feeds');
    const uploaded = {
      ...sysmon,
      ...{ arrives: true, waiting: 527 },
      machines: { sending: 0, without: 0 },
      missing: [{ logsource: { product: 'windows', category: 'dns_query' }, rules: 29 }],
    };
    server.use(
      http.get('/api/coverage', () =>
        HttpResponse.json({ ...MOCK_COVERAGE, feeds: [uploaded], unknown: 1 }),
      ),
    );
    const { unmount } = renderApp({ path: '/attack?view=coverage', language: 'en' });
    expect(feed(await connect(), 'windows_sysmon')).toHaveTextContent(
      'It has only come in files uploaded by hand. Not arrived: dns_query.',
    );
    expect(screen.queryByRole('button', { name: /^Show \d/ })).toBeNull();
    expect(screen.getByText(/^What 1 host sends is not known yet/)).toBeInTheDocument();
    unmount();

    server.use(
      http.get('/api/coverage', () =>
        HttpResponse.json({
          ...MOCK_COVERAGE,
          rules: { enabled: 3088, waiting: 0 },
          feeds: others.map((one) => ({ ...one, arrives: true, waiting: 0, missing: [] })),
        }),
      ),
    );
    renderApp({ path: '/attack?view=coverage', language: 'en' });
    const panel = await connect();
    expect(panel).toHaveTextContent('Every enabled rule has logs to look at.');
    expect(feeds(panel)).toEqual([]);
  });

  it('says that it could not be read, and leaves the matrix', async () => {
    const down = () => new HttpResponse(null, { status: 503 });
    server.use(http.get('/api/coverage', down));
    const { unmount } = renderApp({ path: '/attack?view=coverage', language: 'en' });
    expect(await screen.findByRole('heading', { name: 'Credential Access' })).toBeInTheDocument();
    expect(await screen.findByRole('alert')).toHaveTextContent('The server ran into a problem');
    unmount();

    // Once, when neither could.
    server.use(http.get('/api/attack', down));
    renderApp({ path: '/attack?view=coverage', language: 'en' });
    await waitFor(() => expect(screen.getAllByRole('alert')).toHaveLength(1));
    await waitFor(() => expect(screen.queryByText('Loading what to connect…')).toBeNull());
    expect(screen.getAllByRole('alert')).toHaveLength(1);
  });

  it('is not on the view of alerts', async () => {
    renderApp({ path: '/attack', language: 'en' });
    await screen.findByRole('heading', { name: 'Credential Access' });
    expect(screen.queryByRole('heading', { name: 'What to connect' })).toBeNull();
  });
});

describe('ATT&CK on a phone', () => {
  it('lists the techniques under each tactic, with the same counts and links', async () => {
    const restore = phoneWindow();
    try {
      const user = userEvent.setup();
      const { router } = renderApp({ path: '/attack?range=7d', language: 'en' });
      const heading = await screen.findByRole('heading', { name: 'Credential Access' });
      expect(screen.getByTestId('attack-list')).toBeInTheDocument();
      // No scrolling matrix: a list of sections, one per tactic.
      expect(screen.queryByRole('region', { name: /ATT&CK matrix/ })).toBeNull();
      expect(document.querySelector('[aria-label="ATT&CK matrix, scrollable"]')).toBeNull();
      const section = heading.closest('section') as HTMLElement;
      expect(within(section).getByText(/of \d+ techniques with alerts/)).toBeInTheDocument();
      const rows = within(section).getAllByRole('listitem');
      expect(rows.length).toBeGreaterThan(0);
      const row = cell('T1110.003');
      expect(section).toContainElement(row);
      expect(row).toHaveTextContent('Password Spraying');
      expect(row).toHaveTextContent(/[1-9]\d* alerts?/);
      expect(row).toHaveAttribute('href', '/alerts?range=7d&technique=T1110.003');

      await user.click(screen.getByRole('button', { name: 'Rule coverage' }));
      expect(currentSearch(router).get('view')).toBe('coverage');
      expect(cell('T1190')).toHaveTextContent(/[1-9]\d* rules?/);
      expect(cell('T1190')).toHaveAttribute('href', '/rules?technique=T1190');
      expect(cell('T1588.001')).toHaveTextContent('0 of 1 rule');
      // Fewer of what to connect than on a desk, for the same reason (S29).
      expect(await screen.findByRole('button', { name: 'Show 4 more' })).toBeInTheDocument();
    } finally {
      restore();
    }
  });
});

describe('heat levels', () => {
  it('maps counts to five steps, zero only for no activity', () => {
    expect(heatLevel(0, 10)).toBe(0);
    expect(heatLevel(1, 10)).toBe(1);
    expect(heatLevel(3, 10)).toBe(2);
    expect(heatLevel(6, 10)).toBe(3);
    expect(heatLevel(10, 10)).toBe(4);
    expect(heatLevel(50, 10)).toBe(4);
    expect(heatLevel(1, 0)).toBe(0);
    expect(HEAT_CLASSES.alerts).toHaveLength(5);
    expect(HEAT_CLASSES.coverage).toHaveLength(5);
  });
});
