import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import { LANGUAGE_STORAGE_KEY } from '../src/i18n';
import { THEME_STORAGE_KEY, initialTheme } from '../src/lib/theme';
import { renderApp } from './render';
import { server } from './setup';

const pages: Array<{ link: string | RegExp; heading: string; path: string }> = [
  { link: 'Overview', heading: 'Overview', path: '/' },
  // Alerts carries the count of new alerts: "Alerts 5 new".
  { link: /^Alerts(, \d+ new)?$/, heading: 'Alerts', path: '/alerts' },
  { link: 'Cases', heading: 'Cases', path: '/cases' },
  { link: 'Reports', heading: 'Reports', path: '/reports' },
  { link: 'Events', heading: 'Events', path: '/events' },
  { link: 'ATT&CK', heading: 'ATT&CK', path: '/attack' },
  { link: 'Rules', heading: 'Rules', path: '/rules' },
  { link: 'Exceptions', heading: 'Exceptions', path: '/exceptions' },
  { link: 'Ingest', heading: 'Ingest', path: '/ingest' },
  { link: 'Hosts', heading: 'Hosts', path: '/hosts' },
  { link: 'Connectors', heading: 'Connectors', path: '/connectors' },
];

describe('app shell', () => {
  it('navigates between every page from the sidebar', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ language: 'en' });
    const nav = screen.getByRole('navigation', { name: 'Main navigation' });
    for (const page of [...pages].reverse()) {
      await user.click(within(nav).getByRole('link', { name: page.link }));
      expect(
        await screen.findByRole('heading', { level: 1, name: page.heading }),
      ).toBeInTheDocument();
      expect(router.state.location.pathname).toBe(page.path);
      expect(within(nav).getByRole('link', { name: page.link })).toHaveAttribute(
        'aria-current',
        'page',
      );
    }
  });

  it('groups the menu by task and counts the new alerts of the last 24 hours (S50-01)', async () => {
    renderApp({ language: 'en' });
    const nav = screen.getByRole('navigation', { name: 'Main navigation' });
    const groups = within(nav).getAllByRole('list');
    expect(
      groups.map(
        (list) =>
          list.getAttribute('aria-labelledby') &&
          within(list)
            .getAllByRole('link')
            .map((l) => l.textContent?.replace(/\d+.*$/, '')),
      ),
    ).toEqual([
      ['Overview', 'Alerts', 'Cases', 'Risk', 'Reports'],
      ['Events', 'ATT&CK', 'Rules', 'Exceptions'],
      [
        'Hosts',
        'Connectors',
        'Threat lists',
        'Ingest',
        'Notifications',
        'Actions',
        'Accounts',
        'Security',
      ],
    ]);
    for (const name of ['Watch', 'Investigate', 'Configure']) {
      expect(within(nav).getByRole('heading', { name })).toBeInTheDocument();
    }
    const alerts = await within(nav).findByRole('link', { name: /^Alerts, \d+ new$/ });
    expect(alerts).toBeInTheDocument();
  });

  it('offers Overview, Alerts, Events and More in the bottom bar, and the rest on More', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ language: 'en' });
    const bar = screen.getByRole('navigation', { name: 'Bottom navigation' });
    const names = within(bar)
      .getAllByRole('link')
      .map((link) => link.textContent?.replace(/\d*, \d+ new/, '').replace(/^\d+/, ''));
    expect(names).toEqual(['Overview', 'Alerts', 'Events', 'More']);
    await user.click(within(bar).getByRole('link', { name: 'More' }));
    expect(await screen.findByRole('heading', { level: 1, name: 'More' })).toBeInTheDocument();
    expect(router.state.location.pathname).toBe('/more');
    const main = screen.getByRole('main');
    for (const name of [
      'ATT&CK',
      'Rules',
      'Exceptions',
      'Hosts',
      'Connectors',
      'Threat lists',
      'Ingest',
      'Notifications',
      'Actions',
      'Accounts',
      'Security',
    ]) {
      expect(within(main).getByRole('link', { name })).toBeInTheDocument();
    }
    expect(within(main).getByRole('button', { name: 'Sign out' })).toBeInTheDocument();
    expect(within(main).getByRole('group', { name: 'Theme' })).toBeInTheDocument();
  });

  it('switches to Spanish, persists the choice and keeps navigation working', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/alerts', language: 'en' });
    expect(await screen.findByRole('heading', { level: 1, name: 'Alerts' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Español/ }));

    expect(screen.getByRole('heading', { level: 1, name: 'Alertas' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Español/ })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByRole('button', { name: /Español/ })).toHaveAttribute('lang', 'es');
    expect(window.localStorage.getItem(LANGUAGE_STORAGE_KEY)).toBe('es');
    expect(document.documentElement.lang).toBe('es');

    const nav = screen.getByRole('navigation', { name: 'Navegación principal' });
    await user.click(within(nav).getByRole('link', { name: 'Reglas' }));
    expect(await screen.findByRole('heading', { level: 1, name: 'Reglas' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /English/ }));
    expect(screen.getByRole('heading', { level: 1, name: 'Rules' })).toBeInTheDocument();
    expect(window.localStorage.getItem(LANGUAGE_STORAGE_KEY)).toBe('en');
  });

  it('starts in the stored language', async () => {
    window.localStorage.setItem(LANGUAGE_STORAGE_KEY, 'es');
    renderApp();
    expect(await screen.findByRole('heading', { level: 1, name: 'Resumen' })).toBeInTheDocument();
  });

  it('formats numbers and dates in the selected language', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/alerts', language: 'en' });
    expect((await screen.findAllByText(/^[A-Z][a-z]{2} \d{1,2}, /)).length).toBeGreaterThan(0);
    await user.click(screen.getByRole('button', { name: /Español/ }));
    expect((await screen.findAllByText(/^\d{1,2} [a-z]{3}/)).length).toBeGreaterThan(0);
    expect(screen.getByRole('columnheader', { name: 'Última vez' })).toBeInTheDocument();
  });

  it('switches between the dark and light themes and remembers the choice', async () => {
    const user = userEvent.setup();
    renderApp({ language: 'en' });
    expect(document.documentElement).toHaveClass('dark');
    const theme = screen.getByRole('group', { name: 'Theme' });
    expect(within(theme).getByRole('button', { name: 'Dark' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    await user.click(within(theme).getByRole('button', { name: 'Light' }));
    expect(document.documentElement).not.toHaveClass('dark');
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('light');
    await user.click(within(theme).getByRole('button', { name: 'Dark' }));
    expect(document.documentElement).toHaveClass('dark');
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('dark');
    expect(initialTheme()).toBe('dark');
  });

  it('follows the system theme until someone chooses one (S50-03)', () => {
    const prefer = (light: boolean) => {
      Object.defineProperty(window, 'matchMedia', {
        configurable: true,
        value: (query: string) => ({
          matches: light && query === '(prefers-color-scheme: light)',
          media: query,
        }),
      });
    };
    try {
      prefer(true);
      expect(initialTheme()).toBe('light');
      prefer(false);
      expect(initialTheme()).toBe('dark');
      prefer(true);
      window.localStorage.setItem(THEME_STORAGE_KEY, 'dark');
      expect(initialTheme()).toBe('dark');
    } finally {
      // jsdom has no matchMedia of its own.
      Reflect.deleteProperty(window, 'matchMedia');
    }
  });

  it('shows a not-found page for unknown paths', () => {
    renderApp({ path: '/nope', language: 'en' });
    expect(screen.getByRole('heading', { level: 1, name: 'Page not found' })).toBeInTheDocument();
  });

  it('shows API health from GET /api/health', async () => {
    renderApp({ language: 'en' });
    expect(await screen.findByText('API online')).toBeInTheDocument();
  });

  it('shows a degraded database as text, not only color', async () => {
    server.use(
      http.get('/api/health', () =>
        HttpResponse.json({ status: 'degraded', db: 'down', version: '0.1.0' }, { status: 503 }),
      ),
    );
    renderApp({ language: 'en' });
    expect(await screen.findByText('Database unreachable')).toBeInTheDocument();
  });
});
