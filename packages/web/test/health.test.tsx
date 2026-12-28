/**
 * The page of Health (S46) and where the rest of the dashboard says that something is wrong with
 * Ámbar itself: the foot of the menu, the Overview and the bottom bar of a phone.
 */
import type { Status, StatusProblem } from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import {
  busySays,
  databaseSays,
  diskSays,
  inShort,
  losesSomething,
} from '../src/features/health/says';
import { mockDisk, mockNoCopies, mockProblems, mockStatus } from '../src/features/health/mocks';
import { mockDestinations } from '../src/features/notifications/mocks';
import { createI18n, type Language } from '../src/i18n';
import { createFormatters } from '../src/lib/format';
import { HOSTILE, withMarkup } from '../src/mocks/fixtures/build';
import { mockDb } from '../src/mocks/handlers';
import { violations } from './axe';
import { renderApp } from './render';
import { server } from './setup';
import { phoneWindow } from './viewport';

const GB = 1e9;
const disk = { free: 2 * GB, total: 40 * GB, daysLeft: 3 };

const ALL: StatusProblem[] = [
  { code: 'records_changed', entries: 3 },
  {
    code: 'set_aside',
    times: 2,
    at: new Date(Date.now() - 600_000).toISOString(),
    logs: [{ host: withMarkup('web-03', HOSTILE.script), source: 'caddy_access' }],
    more: 0,
  },
  { code: 'alerts_held', alerts: 1 },
  {
    code: 'work_stopped',
    works: (['samples', 'monitors', 'notices', 'actions'] as const).map((work, i) => ({
      work,
      since: new Date(Date.now() - (i + 6) * 3600_000).toISOString(),
    })),
  },
  { code: 'disk_full', disk },
  { code: 'disk_low', disk },
  { code: 'token_spent', names: [withMarkup('web-02', HOSTILE.script), 'INGEST_TOKEN'] },
  { code: 'ingest_busy', refused: 48 },
  { code: 'collector_away', since: new Date(Date.now() - 5 * 3600_000).toISOString() },
  {
    code: 'lines_unread',
    hosts: [
      {
        host: withMarkup('web-02', HOSTILE.script),
        source: 'nginx_access',
        unread: 1290,
        lines: 1300,
        reason: 'not an access log line',
      },
      { host: 'odd', source: 'of another version', unread: 30, lines: 30, reason: null },
    ],
    more: 2,
  },
  { code: 'certificate_ending', endsAt: new Date(Date.now() + 5 * 86_400_000).toISOString() },
  { code: 'hosts_silent', hosts: 2 },
  {
    code: 'hosts_late',
    hosts: [
      { host: 'db-01', source: 'linux_auth', lagSeconds: 18_000 },
      { host: 'pc-07', source: 'windows_event', lagSeconds: -1260 },
    ],
    more: 0,
  },
  { code: 'connectors_failing', names: ['m365', 'branch'] },
  { code: 'notices_stuck', names: ['Tickets'] },
  { code: 'archive_stuck', since: new Date(Date.now() - 3 * 3600_000).toISOString() },
  {
    code: 'copies_failing',
    why: 'trial',
    goodAt: new Date(Date.now() - 48 * 3600_000).toISOString(),
  },
  { code: 'secret_before', names: ['SESSION_SECRET_PREVIOUS', 'CONNECTOR_SECRET_KEY_PREVIOUS'] },
];

const answer = () =>
  screen.findByRole('region', { name: /things? to look at|Everything works|^It works, and/ });

describe('the page of Health', () => {
  it('says that everything works, and with which numbers', async () => {
    mockProblems([]);
    renderApp({ path: '/health', language: 'en' });
    const frame = await answer();
    expect(within(frame).getByRole('heading', { level: 2 })).toHaveTextContent('Everything works');
    expect(frame).toHaveTextContent('Version 0.4.3. On for 12d 5h, with 312 MB of memory.');
    const figures = screen.getByLabelText('What it takes in and what it needs');
    expect(
      within(figures)
        .getAllByRole('term')
        .map((term) => term.textContent),
    ).toEqual([
      'Events a minute',
      'Until the rules check them',
      'Database',
      'Free disk space',
      'Last copy',
    ]);
    expect(figures).toHaveTextContent('14s');
    expect(figures).toHaveTextContent('It works 3% of the time, and the rest it waits');
    expect(figures).toHaveTextContent('It grows 94 MB a day.');
    expect(figures).toHaveTextContent('It keeps 90 days.');
    expect(figures).toHaveTextContent('Of 250 GB. It will not fill at this pace.');
    expect(figures).toHaveTextContent('5 hours agoIt was brought back to see that it is good.');
    expect(figures).toHaveTextContent('All of them take 310 MB.');
    // What the charts draw is also in tables.
    expect(screen.getByRole('table', { name: 'Events every 10 minutes' })).toBeInTheDocument();
    const sizes = screen.getByRole('table', { name: 'Size of the database' });
    expect(within(sizes).getAllByRole('row')).toHaveLength(30);
    expect(within(sizes).getAllByRole('cell').at(-1)).toHaveTextContent('4.9 GB');
  });

  it('says each thing that is wrong, what it means and where to go', async () => {
    mockProblems(ALL);
    mockDisk(disk);
    renderApp({ path: '/health', language: 'en' });
    const frame = await answer();
    expect(within(frame).getByRole('heading', { level: 2 })).toHaveTextContent(
      '18 things to look at',
    );
    const items = within(frame).getAllByRole('heading', { level: 3 });
    expect(items.map((item) => item.textContent)).toEqual([
      'Somebody changed the audit log',
      'Something left Ámbar stuck',
      '1 alert waits to be saved',
      'A part of Ámbar stopped working',
      'Ámbar takes no more events, because the disk is full',
      'There is little room left in the disk',
      '2 tokens brought all that they can in a day',
      'More arrives than it can take',
      'Nobody takes what the firewalls send',
      'There are lines that it cannot read',
      'The certificate of Ámbar is about to end',
      '2 hosts stopped sending',
      'There are events that say another hour',
      '2 connectors cannot read their source',
      'There are notifications that do not go out',
      'The archive of events does not work',
      'The last copy of the database is not good',
      '2 secrets of before are still in the configuration',
    ]);
    for (const text of [
      'SESSION_SECRET_PREVIOUS and CONNECTOR_SECRET_KEY_PREVIOUS have done their work',
      '3 things in the log, or in the history of the cases, are not as Ámbar wrote them.',
      'It happened 2 times in the last day, the last one 10 minutes ago',
      'With three in an hour, nothing of that log is read until the hour ends.',
      'Caddy access log',
      'For 6h it has not written down how it is: the numbers of this page are of then.',
      'For 7h it has not looked for hosts that stopped sending.',
      'For 8h it has sent no notification: an alert can come and nobody is told.',
      'For 9h it has not done the actions that somebody approved.',
      'It ends in 5 days. From then on the hosts stop sending',
      'There are 2 GB left of 40 GB, and as this week went it fills in 3 days.',
      'Those who send keep what they have and try again',
      'and INGEST_TOKEN until the day ends',
      'it told those who send to wait 48 times',
      'For 5h the syslog collector has not asked the server anything.',
      '1,290 of 1,300 lines in the last hour',
      'It is not a line of an access log',
      'of another version',
      'and 2 more',
      'db-01Linux auth.log5h late',
      'pc-07Windows event log21m in the future',
      'Nothing arrives from m365 and branch.',
      'Nobody can be told in Tickets.',
      'For 3h it has not been able to write the days',
      'It was taken, and it could not be brought back.',
      'The last good one is from 2 days ago.',
    ]) {
      expect(frame).toHaveTextContent(text);
    }
    const links = within(frame)
      .getAllByRole('link')
      .map((link) => link.getAttribute('href'));
    expect(links).toEqual([
      '/security',
      `/hosts?host=${encodeURIComponent(withMarkup('web-03', HOSTILE.script))}`,
      'https://github.com/DavidRamPari/ambar-siem/security/advisories/new',
      ...Array.from({ length: 4 }, () => '/hosts'),
      // Each host by its name, whose page has its lines (S59).
      `/hosts?host=${encodeURIComponent(withMarkup('web-02', HOSTILE.script))}`,
      '/hosts?host=odd',
      '/hosts',
      'https://github.com/DavidRamPari/ambar-siem/blob/main/docs/INSTALL.md#its-certificate',
      '/hosts',
      '/hosts?host=db-01',
      '/hosts?host=pc-07',
      '/hosts',
      '/connectors',
      '/notifications',
      '/events',
      'https://github.com/DavidRamPari/ambar-siem/blob/main/docs/INSTALL.md#copies',
      'https://github.com/DavidRamPari/ambar-siem/blob/main/docs/SECURITY.md#changing-a-secret',
    ]);
    // The name of a host is written by others.
    expect(document.querySelector('main script')).toBeNull();
    expect(screen.getByLabelText('What it takes in and what it needs')).toHaveTextContent(
      'Of 40 GB. As this week went, it lasts 3 days.',
    );
    expect(await violations()).toEqual([]);
  });

  it('is in Spanish too', async () => {
    mockProblems(ALL);
    renderApp({ path: '/health', language: 'es' });
    const frame = await screen.findByRole('region', { name: '18 cosas por revisar' });
    expect(frame).toHaveTextContent('1 alerta espera para guardarse');
    expect(frame).toHaveTextContent('Desde hace 8 h no manda notificaciones');
    expect(frame).toHaveTextContent(
      'Vence dentro de 5 días. Desde entonces los hosts dejan de enviar',
    );
    expect(frame).toHaveTextContent('Encendido hace 12 d 5 h');
    expect(frame).toHaveTextContent('No llega nada de m365 y branch.');
    expect(frame).toHaveTextContent('db-01auth.log de Linux5 h tarde');
    expect(frame).toHaveTextContent('Se tomó, y no se pudo traer de vuelta.');
    expect(frame).toHaveTextContent('La última buena es de anteayer.');
    expect(frame).toHaveTextContent('Quedan 2 secretos de antes en la configuración');
    expect(within(frame).getByRole('link', { name: /Cómo funcionan las copias/ })).toHaveAttribute(
      'href',
      'https://github.com/DavidRamPari/ambar-siem/blob/main/docs/INSTALL.es.md#copias',
    );
  });

  it('says of a certificate that ended that nothing arrives any more', async () => {
    mockProblems([
      { code: 'certificate_ending', endsAt: new Date(Date.now() - 2 * 3600_000).toISOString() },
    ]);
    renderApp({ path: '/health', language: 'es' });
    const frame = await screen.findByRole('region', { name: '1 cosa por revisar' });
    expect(frame).toHaveTextContent('El certificado de Ámbar venció');
    expect(frame).toHaveTextContent('Venció hace 2 horas. Los hosts ya no envían');
    expect(within(frame).getByRole('link', { name: /certificado/ })).toHaveAttribute(
      'href',
      'https://github.com/DavidRamPari/ambar-siem/blob/main/docs/INSTALL.es.md#su-certificado',
    );
  });

  it('says that there are no copies, or none any more, and what goes with the machine', async () => {
    mockNoCopies();
    mockProblems([{ code: 'copies_failing', why: null, goodAt: null }]);
    renderApp({ path: '/health', language: 'en' });
    const frame = await answer();
    expect(frame).toHaveTextContent('There is no copy of the last day');
    expect(frame).toHaveTextContent('What takes them may be stopped.');
    expect(frame).toHaveTextContent('There is no good one.');
    const figures = screen.getByLabelText('What it takes in and what it needs');
    expect(figures).toHaveTextContent('Ámbar knows of none.');
    expect(within(figures).getByRole('link', { name: /How to take them/ })).toBeVisible();
    expect(await violations()).toEqual([]);
  });

  it('has something to say before there is anything to draw', async () => {
    const young: Partial<Status> = {
      problems: [],
      disk: null,
      hours: [],
      days: [{ day: '2026-12-25', bytes: 9e6 }],
      database: { bytes: 9e6, perDay: null, keepDays: null, keepBytes: null },
      detection: { rules: 1296, delayMs: null, windowMs: 10_000, busy: null, waiting: 0 },
      ingest: { perMinute: 0, events: 0, rejected: 0, lastAt: null },
    };
    server.use(
      http.get('/api/status', () => HttpResponse.json({ ...mockStatus(mockDb()), ...young })),
    );
    renderApp({ path: '/health', language: 'en' });
    // That nothing is wrong is not that something is being watched (S43).
    expect(await answer()).toHaveTextContent('It works, and nothing has arrived yet');
    expect(screen.queryByText('Everything works')).toBeNull();
    expect(screen.getByRole('link', { name: 'Nothing has arrived yet' })).toBeInTheDocument();
    const figures = screen.getByLabelText('What it takes in and what it needs');
    expect(figures).toHaveTextContent('Nothing came in the last five minutes.');
    expect(figures).toHaveTextContent('In a day it will be known how much it grows.');
    expect(figures).toHaveTextContent('It keeps everything.');
    expect(figures).toHaveTextContent('Unknown');
    expect(
      screen.getByText('It is drawn from tomorrow on: it needs two days.'),
    ).toBeInTheDocument();
  });

  it('says when it cannot be known, and asks again', async () => {
    let fails = true;
    server.use(
      http.get('/api/status', () =>
        fails
          ? HttpResponse.json({ type: 'about:blank', title: 'x', status: 500 }, { status: 500 })
          : HttpResponse.json(mockStatus(mockDb())),
      ),
    );
    renderApp({ path: '/health', language: 'en' });
    const failed = await screen.findByRole('alert');
    expect(await screen.findByText('The server does not say how it is')).toBeInTheDocument();
    fails = false;
    await userEvent.click(within(failed).getByRole('button', { name: 'Try again' }));
    expect(await answer()).toBeInTheDocument();
  });
});

describe('the rest of the dashboard', () => {
  const foot = () => screen.getByRole('region', { name: 'System' });

  it('says at the foot of the menu that it works, with a link', async () => {
    mockProblems([]);
    renderApp({ language: 'en' });
    const link = await within(foot()).findByRole('link', { name: 'Everything works' });
    expect(link).toHaveAttribute('href', '/health');
    expect(screen.queryByRole('link', { name: 'See what it is' })).toBeNull();
  });

  it('says the first thing that is wrong, and how many more there are', async () => {
    renderApp({ language: 'en' });
    // What the other pages of the mock show: a silent host and a connector.
    expect(
      await within(foot()).findByRole('link', { name: '1 host without data and 1 more' }),
    ).toHaveAttribute('href', '/health');
    // None of it loses anything, so it does not come before the alerts.
    await screen.findByRole('region', { name: 'Needs your attention' });
    expect(screen.queryByRole('link', { name: 'See what it is' })).toBeNull();
  });

  it('says above the alerts that nobody is told of them (S54)', async () => {
    // A password that is not taken does not pass by itself, as a service that is busy does.
    const failing = mockDestinations().find(({ failingSince }) => failingSince !== null);
    if (!failing?.error) throw new Error('the mock has no such destination');
    failing.error = { ...failing.error, code: 'not_allowed', status: 535 };
    renderApp({ language: 'en' });
    await screen.findByRole('region', { name: 'Needs your attention' });
    const link = await screen.findByRole('link', { name: 'See what it is' });
    expect(link.closest('[role=alert]')).toHaveTextContent(/^Notifications do not go outSee/);
  });

  it('says nothing above the alerts of what loses nothing', async () => {
    mockProblems(ALL.filter((problem) => !losesSomething(problem)));
    renderApp({ language: 'en' });
    await screen.findByRole('region', { name: 'Needs your attention' });
    await within(foot()).findByRole('link', { name: /more$/ });
    expect(screen.queryByRole('link', { name: 'See what it is' })).toBeNull();
  });

  it('says it above the alerts too while something is lost', async () => {
    mockProblems(ALL);
    renderApp({ language: 'en' });
    const link = await screen.findByRole('link', { name: 'See what it is' });
    expect(link.closest('[role=alert]')).toHaveTextContent('Audit log changed and 10 more');
    await userEvent.click(link);
    expect(await screen.findByRole('heading', { level: 1, name: 'Health' })).toBeInTheDocument();
  });

  it('has a mark on a phone, where the foot of the menu is behind More', async () => {
    const restore = phoneWindow();
    try {
      renderApp({ language: 'en' });
      const bar = screen.getByRole('navigation', { name: 'Bottom navigation' });
      await waitFor(() =>
        expect(within(bar).getByRole('link', { name: /More/ })).toHaveAccessibleName(
          'More, 1 host without data and 1 more',
        ),
      );
    } finally {
      restore();
    }
  });
});

describe('the alert of a monitor', () => {
  it.each([
    ['centinela-host-silent', 'See db-02 in the hosts page', '/hosts?host=db-02'],
    ['centinela-lines-unread', 'See db-02 in the hosts page', '/hosts?host=db-02'],
    ['centinela-notices-stuck', 'Open the notifications page', '/notifications'],
    ['centinela-disk-low', 'Open the Health page', '/health'],
    ['centinela-disk-full', 'Open the Health page', '/health'],
    ['centinela-token-spent', 'Open the Health page', '/health'],
    ['centinela-host-late', 'Open the Health page', '/health'],
    ['centinela-copies-failing', 'Open the Health page', '/health'],
  ])('%s says where something can be done', async (ruleId, name, to) => {
    const silent = mockDb().alerts.find(({ ruleType }) => ruleType === 'system');
    if (!silent) throw new Error('fixture missing');
    const id = '019b4d5e-0000-7000-8000-000000000046';
    mockDb().alerts.push({ ...silent, id, ruleId, dedupKey: ruleId });
    renderApp({ path: `/alerts/${id}`, language: 'en' });
    expect(await screen.findByRole('link', { name })).toHaveAttribute('href', to);
  });
});

describe('in words', () => {
  const words = (language: Language) => {
    const { t } = createI18n(language);
    return { t, format: createFormatters(language === 'es' ? 'es-419' : 'en-US') };
  };
  const database = { bytes: GB, perDay: 2e8, keepDays: null, keepBytes: null };

  it('says how long the disk lasts', () => {
    const { t, format } = words('en');
    const says = (daysLeft: number | null, perDay: number | null = 2e8) =>
      diskSays({ free: GB, total: 40 * GB, daysLeft }, { ...database, perDay }, t, format);
    expect(says(0)).toBe('Of 40 GB. As this week went, it lasts less than a day.');
    expect(says(1)).toBe('Of 40 GB. As this week went, it lasts 1 day.');
    expect(says(365)).toBe('Of 40 GB. As this week went, it lasts 365 days.');
    expect(says(366)).toBe('Of 40 GB. As this week went, it lasts more than a year.');
    expect(says(null)).toBe('Of 40 GB. It will not fill at this pace.');
    expect(says(null, null)).toBe('Of 40 GB.');
  });

  it('says how much of the time it works', () => {
    const { t, format } = words('en');
    expect(busySays(0, t, format)).toMatch(/^It works less than 1% of the time/);
    expect(busySays(0.79, t, format)).toMatch(/^It works 79% of the time, and the rest it waits/);
    expect(busySays(0.8, t, format)).toBe(
      'It works 80% of the time: that is close to what it can take.',
    );
  });

  it('says how the database grows and what is kept', () => {
    const { t, format } = words('es');
    const says = (more: Partial<Status['database']>) =>
      databaseSays({ ...database, ...more }, t, format);
    expect(says({})).toEqual(['Crece 200 MB al día.', 'Guarda todo.']);
    expect(says({ perDay: 0, keepDays: 1 })).toEqual(['No crece.', 'Guarda 1 día.']);
    expect(says({ perDay: -5, keepBytes: 50 * GB })).toEqual(['No crece.', 'Guarda hasta 50 GB.']);
    expect(says({ perDay: null, keepDays: 30, keepBytes: 2000 * GB })).toEqual([
      'En un día se sabrá cuánto crece.',
      'Guarda 30 días, o hasta 2 TB.',
    ]);
  });

  it('has a short name for each problem in both languages', () => {
    for (const language of ['en', 'es'] as const) {
      const { t } = words(language);
      const short = ALL.map((problem) => inShort([problem], t));
      expect(new Set(short).size).toBe(ALL.length);
      for (const name of short) {
        expect(name).not.toMatch(/health\.|\{\{/);
        // They have to be on one line of the menu.
        expect(name.length).toBeLessThanOrEqual(28);
      }
      expect(inShort([], t)).toBe(language === 'en' ? 'Everything works' : 'Todo funciona');
    }
    expect(ALL.filter(losesSomething).map(({ code }) => code)).toEqual([
      'records_changed',
      'set_aside',
      'alerts_held',
      'work_stopped',
      'disk_full',
      'disk_low',
      'token_spent',
      'ingest_busy',
      'collector_away',
      'lines_unread',
      'notices_stuck',
    ]);
  });
});
