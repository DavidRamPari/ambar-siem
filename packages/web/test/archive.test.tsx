/** The days of events that left the database (S22): saying so, bringing them back, letting go. */
import type { ArchivedDay, ArchiveProblem } from '@centinela/shared';
import { MAX_RESTORE_DAYS } from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import { byState, daysOf, refreshMs, spanOf } from '../src/features/archive/hooks';
import { ARCHIVED, dayAgo, mockArchive } from '../src/features/archive/mocks';
import { mockDb } from '../src/mocks/handlers';
import { renderApp } from './render';
import { server } from './setup';

const DAY_MS = 24 * 60 * 60 * 1000;

const archived = (day: string, changes: Partial<ArchivedDay> = {}): ArchivedDay => ({
  day,
  events: 1000,
  bytes: 60_000,
  storedBytes: 1_000_000,
  state: 'archived',
  until: null,
  problem: null,
  ...changes,
});

/** Events of the days from `from` to `to` ago. */
const open = (from: number, to: number, language: 'en' | 'es' = 'en') => {
  const period = { from: `${dayAgo(from)}T00:00:00Z`, to: `${dayAgo(to)}T23:59:59Z` };
  return renderApp({ path: `/events?${new URLSearchParams(period).toString()}`, language });
};
const notice = async (language: 'en' | 'es' = 'en') =>
  within(
    await screen.findByRole('region', {
      name: language === 'en' ? 'Archived days' : 'Días archivados',
    }),
  );
/** Leaves these days in the mock, which stay as they are. */
function leave(days: ArchivedDay[], problem: ArchiveProblem | null = null, enabled = true): void {
  server.use(http.get('/api/archive', () => HttpResponse.json({ enabled, problem, days })));
}

describe('the days that left the database', () => {
  it('are said when the period has some, brought back and let go', async () => {
    const user = userEvent.setup();
    const asked: string[] = [];
    server.events.on('request:start', ({ request }) => {
      if (request.url.includes('/api/events?')) asked.push(request.url);
    });
    open(ARCHIVED.from, ARCHIVED.from - 1);
    const days = await notice();
    expect(days.getByText('2 days of this period are archived')).toBeVisible();
    expect(
      days.getByText(/^\w+ \d+, \d{4} to \w+ \d+, \d{4}\. They left the database to make room/),
    ).toHaveTextContent(/They will take about \d+\.\d MB while they are back\.$/);

    await user.selectOptions(days.getByLabelText('How long they stay'), 'For 30 days');
    const before = asked.length;
    await user.click(days.getByRole('button', { name: 'Bring them back' }));
    const bar = await days.findByRole('progressbar', { name: 'Bringing back 2 archived days' });
    expect(bar).toHaveAttribute('aria-valuetext', expect.stringMatching(/^\d of 2 ready\./));

    // The mock brings one back each time that it is asked.
    expect(
      await days.findByText('2 days of this period are back from the archive', undefined, {
        timeout: 8000,
      }),
    ).toBeVisible();
    expect(days.queryByRole('progressbar')).toBeNull();
    // The events that came with them are looked for.
    await waitFor(() => expect(asked.length).toBeGreaterThan(before));
    const until = mockArchive().days.find(({ day }) => day === dayAgo(ARCHIVED.from))?.until;
    expect((Date.parse(until ?? '') - Date.now()) / DAY_MS).toBeCloseTo(30, 1);
    expect(days.getByText(/^They stay until \w+ \d+, \d{4}\.$/)).toBeVisible();

    await user.click(days.getByRole('button', { name: 'Let them go now' }));
    expect(await days.findByText('2 days go back to the archive within minutes')).toBeVisible();
  }, 20_000);

  it('can stop coming', async () => {
    const user = userEvent.setup();
    open(ARCHIVED.from, ARCHIVED.to, 'es');
    const days = await notice('es');
    await user.click(days.getByRole('button', { name: 'Traerlos de vuelta' }));
    expect(await days.findByText(/^\d+ de 30 listos\. Los eventos aparecen aquí/)).toBeVisible();
    await user.click(days.getByRole('button', { name: 'Detener' }));
    expect(await days.findByText(/^\d+ días de este periodo están archivados$/)).toBeVisible();
    expect(days.queryByRole('progressbar')).toBeNull();
  });

  it('are not mentioned when the period has none', async () => {
    renderApp({ path: '/events' });
    await screen.findByRole('table');
    expect(screen.queryByRole('region', { name: 'Archived days' })).toBeNull();
  });

  it('say why they could not come, and are asked for again', async () => {
    const user = userEvent.setup();
    const [first, second] = [dayAgo(60), dayAgo(59)];
    leave([
      archived(first, { state: 'failed', problem: 'missing' }),
      archived(second, { state: 'failed', problem: 'no_space' }),
    ]);
    let body: unknown;
    server.use(
      http.post('/api/archive/restore', async ({ request }) => {
        body = await request.json();
        return HttpResponse.json({ enabled: true, problem: null, days: [] }, { status: 202 });
      }),
    );
    open(60, 59);
    const days = await notice();
    expect(days.getByText('2 archived days could not be brought back')).toBeVisible();
    expect(
      days.getByText(/A file is missing .+ The disk of the database is full\.$/),
    ).toBeVisible();
    await user.click(days.getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(body).toEqual({ from: first, to: second, keepDays: 7 }));
  });

  it('say that they cannot be asked for when the server refuses, or has no folder', async () => {
    const user = userEvent.setup();
    leave([archived(dayAgo(60))]);
    server.use(
      http.post('/api/archive/restore', () =>
        HttpResponse.json(
          { type: 'about:blank', title: 'Conflict', status: 409 },
          { status: 409, headers: { 'content-type': 'application/problem+json' } },
        ),
      ),
    );
    const { unmount } = open(60, 60);
    const days = await notice();
    expect(days.getByText('One day of this period is archived')).toBeVisible();
    await user.click(days.getByRole('button', { name: 'Bring it back' }));
    expect(await screen.findByText('The archived days could not be asked for.')).toBeVisible();
    unmount();

    leave([archived(dayAgo(60))], null, false);
    open(60, 60, 'es');
    const spanish = await notice('es');
    expect(
      spanish.getByText(/El servidor no tiene ahora una carpeta para el archivo/),
    ).toBeVisible();
    expect(spanish.queryByRole('button')).toBeNull();
  });

  it.each([
    ['missing', 'check that its disk is mounted.'],
    ['no_space', 'Its disk is full.'],
    ['denied', 'check its permissions.'],
    ['changed', 'The log of the server says why.'],
    ['error', 'The log of the server says why.'],
  ] as const)('warn that the archive is not working (%s)', async (problem, text) => {
    leave([], problem);
    renderApp({ path: '/events' });
    const days = await notice();
    expect(days.getByText('The archive is not working')).toBeVisible();
    const said = days.getByText(new RegExp(text.replaceAll('.', String.raw`\.`)));
    expect(said).toHaveTextContent('old events stay in the database.');
  });

  it('warn of one that cannot be archived, which does not hold the others', async () => {
    leave([], 'unreadable');
    renderApp({ path: '/events' });
    const days = await notice();
    expect(days.getByText('One day cannot be archived')).toBeVisible();
    expect(days.getByText(/The log of the server says which one\./)).toBeVisible();
  });

  it('are what an alert is about when they cannot leave for an hour', async () => {
    const user = userEvent.setup();
    const silent = mockDb().alerts.find(({ ruleType }) => ruleType === 'system');
    if (!silent) throw new Error('fixture missing');
    const id = '019b4d5e-0000-7000-8000-000000000022';
    mockDb().alerts.push({
      ...silent,
      id,
      ruleId: 'centinela-archive-stuck',
      ruleTitle: 'The archive of events is not working',
      host: null,
      groupKey: null,
      dedupKey: 'centinela-archive-stuck',
      techniques: [],
      tactics: [],
      entities: { ips: [], users: [], hosts: [] },
    });
    const { router } = renderApp({ path: `/alerts/${id}`, language: 'es' });
    expect(await screen.findByText(/Ámbar no puede escribir los días de eventos/)).toBeVisible();
    await user.click(screen.getByRole('link', { name: 'Abrir la página de eventos' }));
    expect(router.state.location.pathname).toBe('/events');
  });

  it('are said beside what a rule would have found, since it does not look at them', async () => {
    const user = userEvent.setup();
    const rule = mockDb().rules.find(({ supported }) => supported);
    if (!rule) throw new Error('fixture missing');
    const { router } = renderApp({ path: `/rules/${rule.id}` });
    const history = within(await screen.findByRole('region', { name: 'In the stored events' }));
    expect(history.queryByText(/archived/)).toBeNull();
    await user.selectOptions(history.getByLabelText('Time range'), 'Last 90 days');
    expect(
      await history.findByText(/^30 days of this period are archived and are not looked at\./),
    ).toBeVisible();
    await user.click(history.getByRole('link', { name: 'Bring them back from Events' }));
    expect(router.state.location.pathname).toBe('/events');
    const days = await notice();
    expect(days.getByText('30 days of this period are archived')).toBeVisible();
  });

  it('have nothing axe complains of, whatever state they are in', async () => {
    const later = new Date(Date.now() + 3 * DAY_MS).toISOString();
    const last = new Date(Date.now() + 9 * DAY_MS).toISOString();
    const all = [
      archived(dayAgo(60)),
      archived(dayAgo(59), { state: 'waiting' }),
      archived(dayAgo(58), { state: 'restoring' }),
      archived(dayAgo(57), { state: 'restored', until: later }),
      archived(dayAgo(56), { state: 'restored', until: last }),
      archived(dayAgo(55), { state: 'restored', until: new Date().toISOString() }),
      archived(dayAgo(54), { state: 'failed', problem: 'changed' }),
    ];
    for (const language of ['en', 'es'] as const) {
      leave(all, 'error');
      const { container, unmount } = open(60, 54, language);
      const days = await notice(language);
      // Two that are back leave on different days.
      expect(
        days.getByText(language === 'en' ? /^They start to leave on / : /^Empiezan a salir el /),
      ).toBeVisible();
      const { violations } = await axe.run(container, {
        rules: { 'color-contrast': { enabled: false } },
      });
      expect(violations.map(({ id, help }) => `${id}: ${help}`)).toEqual([]);
      unmount();
    }
  });
});

describe('the days of a period', () => {
  it('are the ones in UTC that have its events', () => {
    const now = Date.parse('2026-12-22T03:00:00Z');
    // From ten at night in Lima, which is the next day in UTC.
    expect(daysOf('2026-12-10T03:00:00.000Z', '2026-12-12T04:59:59.000Z')).toEqual({
      from: '2026-12-10',
      to: '2026-12-12',
    });
    expect(daysOf('2026-12-20T03:00:00.000Z', undefined, now)).toEqual({
      from: '2026-12-20',
      to: '2026-12-22',
    });
  });

  it('are asked for from the first to the last, and no more than the server takes', () => {
    expect(spanOf([archived('2026-09-01'), archived('2026-09-30')])).toEqual({
      from: '2026-09-01',
      to: '2026-09-30',
    });
    const span = spanOf([archived('2019-03-01'), archived('2026-09-30')]);
    expect(span.to).toBe('2026-09-30');
    expect((Date.parse(span.to) - Date.parse(span.from)) / DAY_MS + 1).toBe(MAX_RESTORE_DAYS);
  });

  it('are looked at again only while something can change', () => {
    const now = Date.now();
    const later = new Date(now + DAY_MS).toISOString();
    const over = new Date(now - 1000).toISOString();
    const [away, back] = [archived('2026-09-01'), archived('2026-09-02', { state: 'restored' })];
    expect(refreshMs([away, { ...back, until: later }])).toBe(false);
    expect(refreshMs([away, { ...back, until: over }])).toBe(30_000);
    expect(
      refreshMs([
        { ...back, until: over },
        { ...away, state: 'waiting' },
      ]),
    ).toBe(2000);
    expect(byState([{ ...back, until: over }], now).leaving).toHaveLength(1);
  });
});
