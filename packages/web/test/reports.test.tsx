/** Reports (S35): the one of a case and the summary of a week, on the screen and on paper. */
import {
  caseReportSchema,
  weekReportSchema,
  type CaseReport,
  type LevelCounts,
  type WeekReport,
} from '@centinela/shared';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { mockCaseOf } from '../src/features/cases/mocks';
import { saysOf } from '../src/features/reports/says';
import { reportSteps } from '../src/features/reports/steps';
import { lastWeek, thisWeek, weekRange } from '../src/features/reports/weeks';
import { createI18n, type Language } from '../src/i18n';
import { createFormatters, localeFor } from '../src/lib/format';
import { mockDb } from '../src/mocks/handlers';
import { violations } from './axe';
import { currentSearch, renderApp } from './render';
import { server } from './setup';

afterEach(() => vi.restoreAllMocks());

function caseIn(state: 'open' | 'closed') {
  const db = mockDb();
  for (const { id } of db.alerts) {
    const found = mockCaseOf(db, id);
    if (found?.state === state) return found;
  }
  throw new Error(`there is no ${state} case`);
}
const pathOf = (state: 'open' | 'closed') => `/cases/${caseIn(state).id}/report`;

async function readCase(state: 'open' | 'closed', lang = 'en'): Promise<CaseReport> {
  const res = await fetch(`/api/cases/${caseIn(state).id}/report?lang=${lang}`);
  return caseReportSchema.parse(await res.json());
}
const answerCase = (report: CaseReport) =>
  server.use(http.get('/api/cases/:id/report', () => HttpResponse.json(report)));

async function readWeek(week: string): Promise<WeekReport> {
  const res = await fetch(`/api/reports/week?week=${week}&timeZone=UTC&lang=en`);
  return weekReportSchema.parse(await res.json());
}
const answerWeek = (report: WeekReport) =>
  server.use(http.get('/api/reports/week', () => HttpResponse.json(report)));

const section = (name: string) => screen.findByRole('region', { name });

describe('the report of a case', () => {
  it('says what happened, who it was about, what was found and what the evidence is', async () => {
    const { title, number } = caseIn('closed');
    const report = await readCase('closed');
    renderApp({ path: pathOf('closed'), language: 'en' });
    expect(await screen.findByRole('heading', { level: 1, name: title })).toBeInTheDocument();
    const paper = screen.getByRole('article');
    expect(paper).toHaveTextContent('Incident report');
    expect(paper).toHaveTextContent(`Case ${number}`);
    expect(paper).toHaveTextContent('Closed: false alarm');

    const summary = await section('Summary');
    expect(summary).toHaveTextContent('It is our own scanner');
    expect(summary).toHaveTextContent(/Opened.*, by admin, 34m \d+s after the first alert/);
    const timeline = await section('Timeline');
    expect(within(timeline).getAllByRole('listitem').at(-1)).toHaveTextContent(
      'admin closed it: false alarm',
    );
    const [detection] = report.detections;
    const found = await section('What was found');
    expect(
      within(found).getByRole('heading', { level: 3, name: detection?.title }),
    ).toBeInTheDocument();
    // DRL 1.1: who wrote each rule, and under which terms. It goes at the end, all together.
    const last = within(paper).getAllByRole('region').at(-1);
    if (last === undefined) throw new Error('the report is empty');
    expect(last).toHaveAccessibleName('Who wrote the rules');
    expect(last).toHaveTextContent(`${detection?.title}, by ${detection?.author}. License: `);

    const evidence = await section('Evidence');
    expect(evidence).toHaveTextContent(`case-${number}-evidence.ndjson`);
    expect(evidence).toHaveTextContent(report.evidence.sha256);
    // The command of each system, to check the file.
    expect(evidence).toHaveTextContent(`sha256sum case-${number}-evidence.ndjson`);
    expect(evidence).toHaveTextContent(`shasum -a 256 case-${number}-evidence.ndjson`);
    expect(evidence).toHaveTextContent(`Get-FileHash case-${number}-evidence.ndjson`);
    expect(paper).toHaveTextContent(/Made with Ámbar on .*, by admin\. Times are those of /);
  });

  it('says of one that is open that it goes on', async () => {
    renderApp({ path: pathOf('open'), language: 'es' });
    const summary = await section('Resumen');
    expect(summary).toHaveTextContent(
      'El caso sigue abierto. Este informe dice lo que se sabe hasta ahora.',
    );
    // What is known, for whoever was not told anything else (S54).
    const { alerts, detections } = await readCase('open', 'es');
    expect(summary).toHaveTextContent(
      new RegExp(`${alerts.length} alertas sobre bastion-01 y web-01, desde el .* hasta el `),
    );
    expect(detections[0]).toMatchObject({ level: 'high' });
    expect(summary).toHaveTextContent(`Lo más grave, de nivel alto: ${detections[0]?.title}.`);
    expect(screen.getByRole('article')).toHaveTextContent('Todavía abierto');
    // What somebody wrote, with its lines.
    expect(await section('Cronología')).toHaveTextContent('I called whoever uses deploy');
  });

  it('has the first events of a rule and the last one, and says how many more there are', async () => {
    const report = await readCase('open');
    const [detection] = report.detections;
    const [event] = detection?.events ?? [];
    if (detection === undefined || event === undefined) throw new Error('nothing was found');
    const hostile = '<img src=x onerror=alert(1)> \u202e said the log';
    answerCase({
      ...report,
      detections: [
        {
          ...detection,
          kept: 43,
          matches: 1_200,
          explained: { text: 'Somebody guessed a password.', byAi: true },
          events: [
            { ...event, id: '00000000-0000-4000-8000-000000000001', message: 'the first one' },
            { ...event, id: '00000000-0000-4000-8000-000000000002', message: 'the second one' },
            { ...event, id: '00000000-0000-4000-8000-000000000003', message: hostile },
          ],
        },
      ],
      moreRules: 2,
    });
    const { container } = renderApp({ path: pathOf('open'), language: 'en' });
    const found = await section('What was found');
    expect(found).toHaveTextContent('Somebody guessed a password.');
    expect(found).toHaveTextContent('matched 1,200 times');
    expect(found).toHaveTextContent(
      /the first one.*the second one.*and 40 more events, in the evidence file.*said the log/,
    );
    expect(found).toHaveTextContent('There are 2 more rules, of the same level or lower.');
    expect(container.querySelector('img')).toBeNull();
    expect(screen.getByRole('article')).toHaveTextContent('is written with AI, from the rule');
  });

  it('names no AI when nothing of it was written so', async () => {
    const report = await readCase('open');
    answerCase({
      ...report,
      detections: report.detections.map((detection) => ({ ...detection, explained: null })),
    });
    renderApp({ path: pathOf('open'), language: 'en' });
    expect(await screen.findByRole('article')).not.toHaveTextContent('AI');
  });

  it('tells who is involved, and what the lists of threats know of them', async () => {
    const report = await readCase('open');
    const address = report.involved.items.find(({ kind }) => kind === 'address');
    const [threat] = report.involved.threats;
    if (address === undefined || threat === undefined) throw new Error('nobody is involved');
    answerCase({
      ...report,
      involved: {
        ...report.involved,
        items: [
          {
            ...address,
            kind: 'host',
            name: 'db-01',
            address: null,
            importance: 'critical',
            owner: 'Lucía Rojas',
            alerts: 3,
          },
          { ...address, alerts: 1 },
        ],
        more: { host: 4, user: 0, address: 0 },
        threats: [
          { ...threat, kind: 'address', seen: address.name },
          { ...threat, kind: 'domain', seen: 'bad.example' },
        ],
      },
    });
    renderApp({ path: pathOf('open'), language: 'en' });
    const involved = await section('Machines, users and addresses');
    expect(involved).toHaveTextContent('db-01critical importance, of Lucía Rojas, 3 alerts');
    expect(involved).toHaveTextContent('and 4 more');
    expect(involved).toHaveTextContent(`in the list “${threat.list.name}”, 1 alert`);
    expect(involved).toHaveTextContent('In threat lists');
    expect(involved).toHaveTextContent('bad.example');
  });

  it('is printed, and its evidence is for whoever can take events out', async () => {
    const print = vi.spyOn(window, 'print').mockImplementation(() => undefined);
    const user = userEvent.setup();
    const { unmount } = renderApp({ path: pathOf('closed'), language: 'en', role: 'analyst' });
    await user.click(await screen.findByRole('button', { name: 'Print or save as PDF' }));
    expect(print).toHaveBeenCalledOnce();
    const { id, number } = caseIn('closed');
    const link = screen.getByRole('link', { name: 'Download the evidence' });
    expect(link).toHaveAttribute('href', `/api/cases/${id}/evidence`);
    expect(link).toHaveAttribute('download', `case-${number}-evidence.ndjson`);
    unmount();

    renderApp({ path: pathOf('closed'), language: 'en', role: 'viewer' });
    expect(await screen.findByRole('article')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Download the evidence' })).toBeNull();
  });

  it('is one click away from its case', async () => {
    const { id } = caseIn('open');
    const user = userEvent.setup();
    const { router } = renderApp({ path: `/cases/${id}`, language: 'en' });
    await user.click(await screen.findByRole('link', { name: 'Report' }));
    expect(router.state.location.pathname).toBe(`/cases/${id}/report`);
    expect(await screen.findByRole('article')).toBeInTheDocument();
  });

  it('does not change under whoever reads it', async () => {
    let asked = 0;
    const report = await readCase('open');
    server.use(
      http.get('/api/cases/:id/report', () => {
        asked += 1;
        return HttpResponse.json(report);
      }),
    );
    const { queryClient } = renderApp({ path: pathOf('open'), language: 'en' });
    expect(await screen.findByRole('article')).toBeInTheDocument();
    // Somebody did something in the case, and the window has the focus again.
    await act(() => queryClient.invalidateQueries({ queryKey: ['cases'] }));
    act(() => {
      window.dispatchEvent(new Event('focus'));
      document.dispatchEvent(new Event('visibilitychange'));
    });
    expect(asked).toBe(1);
  });

  it.each(['/cases/not-an-id/report', '/cases/00000000-0000-4000-8000-00000000abcd/report'])(
    'says so when there is no such case (%s)',
    async (path) => {
      renderApp({ path, language: 'en' });
      expect(await screen.findByText('There is no such case')).toBeInTheDocument();
      expect(screen.queryByRole('article')).toBeNull();
    },
  );

  it('offers to try again when it cannot be made', async () => {
    server.use(http.get('/api/cases/:id/report', () => new Response('boom', { status: 500 })));
    const user = userEvent.setup();
    renderApp({ path: pathOf('open'), language: 'en' });
    const error = await screen.findByRole('alert');
    server.resetHandlers();
    await user.click(within(error).getByRole('button', { name: 'Try again' }));
    expect(await screen.findByRole('article')).toBeInTheDocument();
  });

  it.each<Language>(['en', 'es'])('has no violations of accessibility (%s)', async (language) => {
    const { container } = renderApp({ path: pathOf('open'), language });
    await screen.findByRole('article');
    await waitFor(() => expect(container.querySelector('[aria-busy]')).toBeNull());
    expect(await violations()).toEqual([]);
  });
});

describe('what happened in a case, on paper', () => {
  const at = (minute: number) => new Date(Date.UTC(2026, 11, 14, 10, minute)).toISOString();

  it('has the alerts of a rule as one line while nobody did anything', async () => {
    const { alerts, entries } = await readCase('open');
    const [alert] = alerts;
    const [entry] = entries;
    if (alert === undefined || entry === undefined) throw new Error('the case is empty');
    const make = (minute: number, ruleId: string, host: string | null, level = alert.level) => ({
      ...alert,
      id: `00000000-0000-4000-8000-0000000000${String(minute).padStart(2, '0')}`,
      ruleId,
      ruleTitle: ruleId,
      host,
      level,
      firstSeen: at(minute),
    });
    const steps = reportSteps(
      [
        make(1, 'a', 'web-01', 'low'),
        make(2, 'b', null),
        make(3, 'a', 'web-02', 'critical'),
        make(4, 'a', 'web-01', 'medium'),
        make(20, 'a', 'web-01'),
      ],
      [{ ...entry, at: at(10) }],
      ({ ruleTitle }) => ruleTitle,
    );
    expect(steps).toMatchObject([
      {
        kind: 'alerts',
        at: at(1),
        title: 'a',
        count: 3,
        level: 'critical',
        hosts: ['web-01', 'web-02'],
      },
      { kind: 'alerts', at: at(2), title: 'b', count: 1, hosts: [] },
      { kind: 'entry', at: at(10) },
      { kind: 'alerts', at: at(20), title: 'a', count: 1 },
    ]);
  });
});

describe('the summary of a week', () => {
  it('is of the last one that is over, and goes to the others', async () => {
    const user = userEvent.setup();
    const [last, now] = [lastWeek(new Date()), thisWeek(new Date())];
    const { router } = renderApp({ path: '/reports', language: 'en' });
    const title = (week: string) =>
      screen.findByRole('heading', { level: 2, name: weekRange(week, 'en-US') });
    expect(await title(last)).toBeInTheDocument();

    await user.click(screen.getByRole('link', { name: 'Next week' }));
    expect(currentSearch(router).get('week')).toBe(now);
    expect(await title(now)).toBeInTheDocument();
    expect(await section('In short')).toHaveTextContent('The week is not over');
    // There is nothing to say of a week that did not begin.
    expect(screen.queryByRole('link', { name: 'Next week' })).toBeNull();
    await user.click(screen.getByRole('link', { name: 'Previous week' }));
    expect(await title(last)).toBeInTheDocument();
  });

  it('is of the last one too when the address asks for something that is not a week', async () => {
    renderApp({ path: '/reports?week=2026-12-15', language: 'en' });
    expect(
      await screen.findByRole('heading', {
        level: 2,
        name: weekRange(lastWeek(new Date()), 'en-US'),
      }),
    ).toBeInTheDocument();
  });

  it('has the numbers, the cases, the rules and what is left', async () => {
    const report = await readWeek('2026-12-14');
    const [rule] = report.rules;
    if (rule === undefined) throw new Error('nothing was found');
    const counts = (some: Partial<LevelCounts>): LevelCounts => ({
      informational: 0,
      low: 0,
      medium: 0,
      high: 0,
      critical: 0,
      ...some,
    });
    answerWeek({
      ...report,
      at: '2026-12-21T12:00:00.000Z',
      from: '2026-12-14T00:00:00.000Z',
      to: '2026-12-21T00:00:00.000Z',
      alerts: {
        byLevel: counts({ critical: 1, high: 2, medium: 1_000 }),
        before: counts({ medium: 3 }),
        byDay: [0, 1, 2, 3, 4, 5, 6].map((i) => ({
          day: `2026-12-${14 + i}`,
          byLevel: i === 2 ? counts({ critical: 1, high: 2, medium: 1_000 }) : counts({}),
        })),
        outcome: { open: 2, openSevere: 1, truePositive: 1, falsePositive: 990, benign: 10 },
      },
      rules: [
        {
          ...rule,
          title: 'SSH brute force',
          author: 'Somebody Else',
          license: 'DRL-1.1',
          alerts: 12,
          hosts: 3,
          falsePositives: 1,
          explained: { text: 'Somebody is guessing passwords.', byAi: true },
        },
      ],
      moreRules: 1,
      watched: { hosts: 5, events: 123_456 },
      exceptions: {
        items: [
          {
            id: '00000000-0000-4000-8000-0000000000e1',
            rule: null,
            reason: 'Our own <b>scanner</b>',
            createdBy: 'ana.torres',
            until: '2027-01-30T12:00:00.000Z',
          },
        ],
        added: 3,
        inForce: 2,
      },
      pending: {
        unseen: counts({ critical: 1, low: 4 }),
        openCases: 2,
        casesWithoutOwner: 1,
        silentHosts: {
          items: [{ name: 'web-02', lastSeenAt: '2026-12-19T10:00:00.000Z' }],
          total: 3,
        },
      },
    });
    renderApp({ path: '/reports?week=2026-12-14', language: 'en' });

    const alerts = await section('Alerts');
    const row = (name: RegExp) => within(alerts).getByRole('row', { name });
    expect(row(/^Critical/)).toHaveTextContent('Critical10');
    expect(row(/^Medium/)).toHaveTextContent('Medium1,0003');
    expect(row(/^Total/)).toHaveTextContent('Total1,0033');
    const days = within(within(alerts).getByRole('list', { name: 'Alerts of each day' }));
    expect(days.getAllByRole('listitem')).toHaveLength(7);
    expect(days.getByText(/16 Wednesday: 1,003 alerts, 3 of level high or critical/)).toBeVisible();
    expect(alerts).toHaveTextContent('Nobody has said yet2');
    expect(alerts).toHaveTextContent('false alarm990');

    const found = await section('What was found');
    expect(found).toHaveTextContent('Somebody is guessing passwords.');
    expect(found).toHaveTextContent('12 alerts on 3 machines');
    expect(found).toHaveTextContent('1 was a false alarm');
    expect(found).toHaveTextContent('1 more rule raised alerts');
    expect(await section('Who wrote the rules')).toHaveTextContent(
      'SSH brute force, by Somebody Else. License: Detection Rule License',
    );
    // Which week each column is of, and not "this week" of one that is over (S54).
    expect(
      within(alerts)
        .getAllByRole('columnheader')
        .map(({ textContent }) => textContent.replace(/\s/gu, ' ')),
    ).toEqual(['Level', 'Dec 14 – 20', 'Dec 7 – 13']);

    const pending = await section('What is left to do');
    expect(pending).toHaveTextContent('5 alerts that nobody has looked at1 critical, 4 low');
    expect(pending).toHaveTextContent('2 open cases1 has nobody in charge');
    expect(pending).toHaveTextContent(
      /3 machines stopped sending logsweb-02 \(since Dec 19, 2026\) and 2 more/,
    );
    const watched = await section('What was watched');
    expect(watched).toHaveTextContent(
      '5 machines sent logs. There are 123,456 events of the week.',
    );
    expect(watched).toHaveTextContent('2 exceptions are in force today');
    expect(await section('New exceptions')).toHaveTextContent(
      'Every ruleOur own <b>scanner</b>Added by ana.torres, until Jan 30, 2027.There are 2 more.',
    );
  });

  it('says that there is no number of events when some have left the server', async () => {
    const report = await readWeek('2026-12-14');
    answerWeek({ ...report, watched: { hosts: 0, events: null }, pending: null, rules: [] });
    renderApp({ path: '/reports?week=2026-12-14', language: 'es' });
    const watched = await section('Qué se vigiló');
    expect(watched).toHaveTextContent('Ningún equipo envió registros por su cuenta.');
    expect(watched).toHaveTextContent('ya no está en el servidor, así que no se dice cuántos');
    // Nobody asks today what there was to do then.
    expect(screen.queryByRole('region', { name: 'Qué queda por hacer' })).toBeNull();
    expect(screen.queryByRole('region', { name: 'Qué se detectó' })).toBeNull();
  });

  it('begins with the last one that is over, or with this one when nothing happened in it (S54)', async () => {
    const [last, current] = [lastWeek(new Date()), thisWeek(new Date())];
    const [quiet, busy] = [await readWeek(last), await readWeek(current)];
    const none = { informational: 0, low: 0, medium: 0, high: 0, critical: 0 };
    const answer = (weeks: Record<string, WeekReport>) =>
      server.use(
        http.get('/api/reports/week', ({ request }) => {
          const week = new URL(request.url).searchParams.get('week') ?? '';
          return HttpResponse.json(weeks[week]);
        }),
      );
    const withAlerts = (report: WeekReport, critical: number): WeekReport => ({
      ...report,
      alerts: { ...report.alerts, byLevel: { ...none, critical } },
    });
    const title = async (week: string) => {
      const name = weekRange(week, 'en-US');
      expect(await screen.findByRole('heading', { level: 2, name })).toBeInTheDocument();
    };

    answer({ [last]: withAlerts(quiet, 0), [current]: withAlerts(busy, 2) });
    const first = renderApp({ path: '/reports', language: 'en' });
    await title(current);
    expect(screen.queryByRole('link', { name: 'See this week' })).toBeNull();
    first.unmount();

    answer({ [last]: withAlerts(quiet, 3), [current]: withAlerts(busy, 2) });
    const second = renderApp({ path: '/reports', language: 'en' });
    await title(last);
    await userEvent.setup().click(screen.getByRole('link', { name: 'See this week' }));
    await title(current);
    second.unmount();

    // With nothing in either, the one that is over is the one that says something.
    answer({ [last]: withAlerts(quiet, 0), [current]: withAlerts(busy, 0) });
    renderApp({ path: '/reports', language: 'en' });
    await title(last);
  });

  it('prints some lines of whoever hands it over, and stores them nowhere (S54)', async () => {
    const user = userEvent.setup();
    const sent: string[] = [];
    server.events.on('request:start', ({ request }) => {
      if (request.method !== 'GET') sent.push(request.url);
    });
    const { router } = renderApp({ path: '/reports?week=2026-12-14', language: 'es' });
    const field = await screen.findByLabelText('Algo tuyo para quien lo lea (opcional)');
    await user.type(field, 'Todo en orden, salvo web-02.');
    const [printed] = screen
      .getAllByText('Todo en orden, salvo web-02.')
      .filter((node) => node.tagName === 'P');
    expect(printed).toHaveClass('print:block');
    await act(() => router.navigate('/reports?week=2026-12-07'));
    await waitFor(() =>
      expect(screen.getByLabelText('Algo tuyo para quien lo lea (opcional)')).toHaveValue(''),
    );
    expect(sent).toEqual([]);
  });

  it('offers to try again when it cannot be made', async () => {
    server.use(http.get('/api/reports/week', () => new Response('boom', { status: 500 })));
    const user = userEvent.setup();
    renderApp({ path: '/reports', language: 'en' });
    const error = await screen.findByRole('alert');
    server.resetHandlers();
    await user.click(within(error).getByRole('button', { name: 'Try again' }));
    expect(await screen.findByRole('article')).toBeInTheDocument();
  });

  it.each<Language>(['en', 'es'])('has no violations of accessibility (%s)', async (language) => {
    renderApp({ path: '/reports', language });
    await screen.findByRole('article');
    expect(await violations()).toEqual([]);
  });
});

describe('a week in a few sentences', () => {
  const none: LevelCounts = { informational: 0, low: 0, medium: 0, high: 0, critical: 0 };
  const report = (
    now: Partial<LevelCounts>,
    before: Partial<LevelCounts>,
    outcome: Partial<WeekReport['alerts']['outcome']> = {},
    others: Partial<WeekReport> = {},
  ): WeekReport => ({
    at: '2026-12-21T12:00:00.000Z',
    week: '2026-12-14',
    timeZone: 'America/Lima',
    from: '2026-12-14T05:00:00.000Z',
    to: '2026-12-21T05:00:00.000Z',
    alerts: {
      byLevel: { ...none, ...now },
      before: { ...none, ...before },
      byDay: [],
      outcome: {
        open: 0,
        openSevere: 0,
        truePositive: 0,
        falsePositive: 0,
        benign: 0,
        ...outcome,
      },
    },
    cases: { opened: 0, closed: 0, toOpen: null, toClose: null, items: [], total: 0 },
    rules: [],
    moreRules: 0,
    watched: { hosts: 0, events: 0 },
    exceptions: { items: [], added: 0, inForce: 0 },
    pending: null,
    ...others,
  });
  const says = (week: WeekReport, language: Language = 'es') =>
    saysOf(week, createI18n(language).t, createFormatters(localeFor(language)));

  it.each<[string, WeekReport, string]>([
    ['nothing', report({}, { low: 3 }), 'No hubo ninguna alerta.'],
    [
      'more',
      report({ low: 5 }, { low: 3 }),
      'Hubo 5 alertas, 2 más que la semana anterior. Ninguna fue de nivel alto ni crítico.',
    ],
    [
      'fewer, and one that was severe and is closed',
      report({ high: 1 }, { low: 3 }),
      'Hubo 1 alerta, 2 menos que la semana anterior. 1 fue de nivel alto o crítico, y ya está cerrada.',
    ],
    [
      'the same, and all the severe ones are open',
      report({ high: 1, critical: 1, low: 1 }, { low: 3 }, { openSevere: 2 }),
      'Hubo 3 alertas, las mismas que la semana anterior. 2 son de nivel alto o crítico y siguen sin cerrar.',
    ],
    [
      'the first ones, some of them open, with a real attack',
      report({ high: 4 }, {}, { openSevere: 1, truePositive: 3 }),
      'Hubo 4 alertas. La semana anterior no hubo ninguna. De las 4 de nivel alto o crítico, 1 sigue sin cerrar. 3 eran de un incidente real.',
    ],
  ])('says %s', (_what, week, sentence) => {
    expect(says(week)).toEqual([sentence]);
  });

  it('does not compare half a week with a whole one', () => {
    const halfway = { at: '2026-12-16T12:00:00.000Z' };
    expect(says(report({ low: 2 }, { low: 9 }, {}, halfway), 'en')).toEqual([
      'There are 2 alerts so far. There were 9 in all of the week before. None was of level high or critical.',
    ]);
    expect(says(report({}, { low: 9 }, {}, halfway), 'en')).toEqual([
      'There are no alerts so far.',
    ]);
    expect(says(report({ low: 1 }, {}, {}, halfway), 'en')[0]).toMatch(
      /^There is 1 alert so far\. There were none the week before\./,
    );
  });

  it('tells the cases, and when nothing is left to do', () => {
    const cases = { opened: 1, closed: 2, toOpen: 1_200, toClose: 9_000, items: [], total: 3 };
    const pending = {
      unseen: none,
      openCases: 0,
      casesWithoutOwner: 0,
      silentHosts: { items: [], total: 0 },
    };
    expect(says(report({}, {}, {}, { cases, pending }))).toEqual([
      'No hubo ninguna alerta.',
      'Se abrió 1 caso, 20 min después de su primera alerta. Se cerraron 2 casos.',
      'Hoy no queda nada pendiente.',
    ]);
    expect(says(report({}, {}, {}, { cases: { ...cases, opened: 4 } }))[1]).toContain(
      'En la mitad, alguien se hizo cargo en 20 min o menos desde la primera alerta.',
    );
    expect(says(report({}, {}, {}, { pending: { ...pending, openCases: 1 } }))).toHaveLength(1);
  });
});

describe('weeks', () => {
  it('begin on Monday, by the calendar of whoever looks', () => {
    // Sunday at night and Monday in the morning, by the clock of this machine.
    expect(thisWeek(new Date(2026, 11, 20, 23, 59))).toBe('2026-12-14');
    expect(thisWeek(new Date(2026, 11, 21, 0, 1))).toBe('2026-12-21');
    expect(lastWeek(new Date(2026, 11, 21, 0, 1))).toBe('2026-12-14');
    expect(lastWeek(new Date(2027, 0, 5))).toBe('2026-12-28');
  });

  it('are called by their days', () => {
    expect(weekRange('2026-12-14', 'es-419')).toMatch(/^14.20 de diciembre de 2026$/);
    expect(weekRange('2026-12-28', 'en-US')).toMatch(/^December 28, 2026.*January 3, 2027$/);
  });
});
