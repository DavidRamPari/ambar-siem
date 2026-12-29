/** "Why it was triggered" (S21b): what the rule looks for, next to what the event says. */
import type { AlertWhy, CorrelationWhy, MatchReason } from '@centinela/shared';
import { render, screen, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw';
import { I18nextProvider } from 'react-i18next';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import { WhyPanel } from '../src/features/alerts/WhyPanel';
import { createI18n, type Language } from '../src/i18n';
import { HOSTILE } from '../src/mocks/fixtures/build';
import { mockWhy } from '../src/mocks/fixtures/why';
import { mockDb } from '../src/mocks/handlers';
import { renderApp } from './render';
import { server } from './setup';
import { wideWindow } from './viewport';

const EVENT = '01930f6e-8a4b-7c2d-9e1f-000000000001';

function show(why: AlertWhy, language: Language = 'en') {
  return render(
    <I18nextProvider i18n={createI18n(language)}>
      <MemoryRouter>
        <WhyPanel why={why} />
      </MemoryRouter>
    </I18nextProvider>,
  );
}

/** `from` only for a field that the log calls otherwise, and `read` for what it has otherwise. */
type Reason = Omit<MatchReason, 'from' | 'read'> & { from?: string[]; read?: boolean };

const sigma = (...reasons: Reason[]): AlertWhy => ({
  type: 'sigma',
  eventId: EVENT,
  exceptions: false,
  reasons: reasons.map((reason) => ({ from: [], read: false, ...reason })),
});

const GIT = sigma({
  field: 'ParentCommandLine',
  kind: 'contains',
  wanted: [' -p ', 'help'],
  encoding: null,
  said: [
    { text: 'git', hit: false },
    { text: ' -p help', hit: true },
  ],
});

const marks = (container: HTMLElement) =>
  [...container.querySelectorAll('mark')].map((mark) => mark.textContent);

async function panelOf(ruleTitle: string, language: Language = 'en') {
  const alert = mockDb().alerts.find((a) => a.ruleTitle === ruleTitle);
  if (!alert) throw new Error(`no fixture alert ${ruleTitle}`);
  const view = renderApp({ path: `/alerts/${alert.id}`, language });
  const heading = await screen.findByRole('heading', {
    name: language === 'es' ? 'Por qué se disparó' : 'Why it was triggered',
  });
  const panel = heading.closest('section');
  if (!panel) throw new Error('heading outside a panel');
  return { ...view, alert, panel };
}

describe('why an alert was triggered', () => {
  it('puts what the rule looks for next to what the event says, with the match marked', () => {
    const { container } = show(GIT);
    const item = screen.getByRole('listitem');
    expect(item).toHaveTextContent('ParentCommandLine contains -p and help');
    // The spaces at the ends of a value are part of it.
    expect([...item.querySelectorAll('code')].map((code) => code.textContent)).toEqual([
      ' -p ',
      'help',
    ]);
    expect(marks(container)).toEqual([' -p help']);
  });

  it('says what the event has when it only counts as what the rule asks for (S77)', () => {
    const post = sigma({
      ...{ field: 'cs-method', kind: 'counts-as', wanted: ['GET'], encoding: null },
      said: [{ text: 'POST', hit: false }],
    });
    const { container, unmount } = show(post);
    expect(screen.getByRole('listitem')).toHaveTextContent('cs-method counts as GETPOST');
    expect(marks(container)).toEqual([]);
    unmount();
    show(post, 'es');
    expect(screen.getByRole('listitem')).toHaveTextContent('cs-method vale como GETPOST');
  });

  it('says that what it shows is a reading, and that the log has it otherwise (S79)', () => {
    const folder = {
      field: 'cs-uri-query',
      from: ['url.original'],
      kind: 'contains' as const,
      wanted: ['../../../etc/'],
      encoding: null,
      said: [
        { text: 'file=', hit: false },
        { text: '../../../etc/', hit: true },
        { text: 'passwd', hit: false },
      ],
    };
    const { unmount } = show(sigma({ ...folder, read: true }));
    expect(screen.getByRole('listitem')).toHaveTextContent(
      'file=../../../etc/passwdThis is how the server reads the address. The log has it written in another way.',
    );
    unmount();
    const spanish = show(sigma({ ...folder, read: true }), 'es');
    expect(screen.getByRole('listitem')).toHaveTextContent(
      'Así lee el servidor la dirección. En el registro está escrita de otra forma.',
    );
    spanish.unmount();
    show(sigma(folder));
    expect(screen.getByRole('listitem')).not.toHaveTextContent('how the server reads');
  });

  // Review of version 0.4.4, R08. A word that is only in the line as it says things: an entry of the
  // journal with its program in front, or a line of JSON without its escapes.
  it('says it of a line too, which is no address', () => {
    const line = {
      field: null,
      from: [],
      kind: 'contains' as const,
      wanted: ['pkexec'],
      encoding: null,
      said: [
        { text: 'pkexec', hit: true },
        { text: '[48213]: The value for the SHELL variable was not found', hit: false },
      ],
    };
    const { unmount } = show(sigma({ ...line, read: true }));
    const item = screen.getByRole('listitem');
    expect(item).toHaveTextContent(
      'This is how the line is read. The log has it written in another way.',
    );
    expect(item).not.toHaveTextContent('the address');
    unmount();
    show(sigma({ ...line, read: true }), 'es');
    expect(screen.getByRole('listitem')).toHaveTextContent(
      'Así se lee la línea. En el registro está escrita de otra forma.',
    );
  });

  it('says it in Spanish', () => {
    show(GIT, 'es');
    expect(screen.getByRole('heading', { name: 'Por qué se disparó' })).toBeInTheDocument();
    expect(screen.getByRole('listitem')).toHaveTextContent('ParentCommandLine contiene -p y help');
  });

  it('says what the log calls a field that the rule calls otherwise', () => {
    const address = sigma({
      field: 'c-uri',
      from: ['hostname', 'url'],
      kind: 'starts',
      wanted: ['http://'],
      encoding: null,
      said: [
        { text: 'http://', hit: true },
        { text: 'files.example.com/a.exe', hit: false },
      ],
    });
    const { unmount } = show(address);
    expect(screen.getByRole('listitem')).toHaveTextContent(
      'c-uri (hostname and url in the log) starts with http://',
    );
    unmount();
    show(address, 'es');
    expect(screen.getByRole('listitem')).toHaveTextContent(
      'c-uri (hostname y url en el registro) empieza con http://',
    );
  });

  it('says how much of a long value it leaves out', () => {
    show(
      sigma({
        field: 'CommandLine',
        kind: 'contains',
        wanted: ['IEX'],
        encoding: 'base64',
        said: [
          { text: 'powershell -e ', hit: false },
          { cut: 1_840 },
          { text: 'SUVY', hit: true },
          { cut: 1 },
        ],
      }),
    );
    const item = screen.getByRole('listitem');
    expect(item).toHaveTextContent('CommandLine contains IEX in base64');
    expect(screen.getByTitle('1,840 characters left out')).toBeInTheDocument();
    expect(screen.getByTitle('1 character left out')).toBeInTheDocument();
  });

  it('shows a line break as a sign, so that nothing is pushed out of sight', () => {
    show(
      sigma({
        field: null,
        kind: 'contains',
        wanted: ['curl'],
        encoding: null,
        said: [
          { text: 'sh -c true\n\r\n', hit: false },
          { text: 'curl', hit: true },
        ],
      }),
    );
    expect(screen.getByRole('listitem')).toHaveTextContent(
      'The log line contains curlsh -c true↵↵curl',
    );
  });

  it('says that a field is not there, with nothing to show for it', () => {
    const { container } = show(
      sigma({ field: 'Company', kind: 'absent', wanted: [], encoding: null, said: null }),
    );
    expect(screen.getByRole('listitem').textContent.trim()).toBe(
      'Company is not in the event, or is empty',
    );
    expect(container.querySelector('mark')).toBeNull();
  });

  it('says when the rule only names what it leaves out', () => {
    show({ type: 'sigma', eventId: EVENT, reasons: [], exceptions: true });
    expect(screen.getByText(/takes every event of this kind but a few exceptions/)).toBeVisible();
    expect(screen.queryByRole('list')).not.toBeInTheDocument();
  });

  it('is on the page of an alert, and mentions the exceptions of the rule', async () => {
    const { panel } = await panelOf('Suspicious Encoded PowerShell Command Line');
    expect(marks(panel)).toEqual(['\\powershell.exe', ' -e', ' SQBFAFgA']);
    expect(within(panel).getByText(/The rule also has exceptions/)).toBeInTheDocument();
    // One event, which is right below: no need to say which.
    expect(within(panel).queryByRole('link')).not.toBeInTheDocument();
  });

  it('says which event it is about when the alert has several', async () => {
    const { alert, panel } = await panelOf('Suspicious User-Agents Related To Recon Tools');
    const last = mockDb().alertEvents.get(alert.id)?.at(-1);
    expect(within(panel).getByRole('link', { name: /^Event of / })).toHaveAttribute(
      'href',
      `/alerts/${alert.id}?event=${last}`,
    );
  });

  it('says what a correlation counts, of which rule and what is the same in all', async () => {
    const { panel } = await panelOf('SSH password spraying from a single source', 'es');
    expect(panel).toHaveTextContent(
      'Se dispara con 10 o más valores distintos de user.name en 10 min.',
    );
    expect(within(panel).getByRole('link', { name: 'SSH authentication failure' })).toHaveAttribute(
      'href',
      expect.stringMatching(/^\/rules\/[0-9a-f-]{36}$/),
    );
    expect(within(panel).getByText('source.ip', { exact: false })).toHaveTextContent(
      'source.ip = 198.51.100.23',
    );
  });

  it.each<[Partial<CorrelationWhy>, string, string]>([
    [
      { limits: [{ is: 'gte', number: 1 }] },
      'It is triggered by 1 or more events within 5m.',
      'Se dispara con 1 o más eventos en 5 min.',
    ],
    [
      { limits: [{ is: 'gt', number: 1_000 }] },
      'It is triggered by 1,001 or more events within 5m.',
      'Se dispara con 1,001 o más eventos en 5 min.',
    ],
    [
      { limits: [{ is: 'lt', number: 2 }] },
      'It is triggered by at most 1 event within 5m.',
      'Se dispara con hasta 1 evento en 5 min.',
    ],
    [
      { limits: [{ is: 'eq', number: 3 }] },
      'It is triggered by exactly 3 events within 5m.',
      'Se dispara con exactamente 3 eventos en 5 min.',
    ],
    [
      { limits: [{ is: 'neq', number: 3 }] },
      'It is triggered by anything but 3 events within 5m.',
      'Se dispara con cualquier número menos 3 eventos en 5 min.',
    ],
    [
      {
        counts: 'value_count',
        valueField: 'user.name',
        limits: [
          { is: 'gt', number: 2 },
          { is: 'lte', number: 9 },
        ],
      },
      'It is triggered by between 3 and 9 different values of user.name within 5m.',
      'Se dispara con entre 3 y 9 valores distintos de user.name en 5 min.',
    ],
    [
      { counts: 'value_sum', valueField: 'bytes', limits: [{ is: 'gt', number: 1e6 }] },
      'It is triggered when bytes adds up to more than 1,000,000 within 5m.',
      'Se dispara cuando bytes suma más de 1,000,000 en 5 min.',
    ],
    [
      {
        counts: 'value_avg',
        valueField: 'bytes',
        limits: [
          { is: 'gte', number: 0.5 },
          { is: 'lt', number: 2 },
        ],
      },
      'It is triggered when the average of bytes within 5m is 0.5 or more and less than 2.',
      'Se dispara cuando el promedio de bytes en 5 min es de 0.5 o más y menos de 2.',
    ],
    [
      { counts: 'value_median', valueField: 'bytes', limits: [{ is: 'lte', number: 7 }] },
      'It is triggered when the median of bytes within 5m is at most 7.',
      'Se dispara cuando la mediana de bytes en 5 min es de hasta 7.',
    ],
    [
      {
        counts: 'value_percentile',
        percentile: 99.9,
        valueField: 'bytes',
        limits: [{ is: 'gt', number: 7 }],
      },
      'It is triggered when percentile 99.9 of bytes within 5m is more than 7.',
      'Se dispara cuando el percentil 99.9 de bytes en 5 min es de más de 7.',
    ],
    [
      { counts: 'temporal', limits: [{ is: 'gte', number: 2 }] },
      'It is triggered when there are events of 2 or more of these rules within 5m.',
      'Se dispara cuando hay eventos de 2 o más de estas reglas en 5 min.',
    ],
    [
      { counts: 'temporal_ordered', limits: [{ is: 'gte', number: 2 }] },
      'It is triggered when there are events of 2 or more of these rules, in this order, within 5m.',
      'Se dispara cuando hay eventos de 2 o más de estas reglas, en este orden, en 5 min.',
    ],
    [
      { limits: [{ is: 'eq', number: 0 }], silence: true },
      'It is triggered when there were events and then none for 5m.',
      'Se dispara cuando había eventos y luego no llega ninguno en 5 min.',
    ],
  ])('says what a correlation asks for: %j', (changes, english, spanish) => {
    const why: CorrelationWhy = {
      type: 'correlation',
      counts: 'event_count',
      limits: [],
      percentile: null,
      valueField: null,
      withinMs: 300_000,
      silence: false,
      same: [],
      rules: [],
      ...changes,
    };
    show(why);
    expect(screen.getByText(english)).toBeInTheDocument();
    show(why, 'es');
    expect(screen.getByText(spanish)).toBeInTheDocument();
  });

  it('numbers the rules that have to come in order', async () => {
    const { panel } = await panelOf('SSH brute force followed by a successful login');
    expect(panel).toHaveTextContent('in this order, within 30m.');
    const [rules] = within(panel).getAllByRole('list');
    expect(rules?.tagName).toBe('OL');
    expect(
      within(rules ?? panel)
        .getAllByRole('listitem')
        .map((item) => item.textContent),
    ).toEqual(['SSH brute force from a single source', 'SSH authentication success']);
  });

  it.each([
    [false, 'Events that triggered it'],
    [true, 'The last events before the silence'],
  ])(
    'says which its events are, for a rule that waits for a silence: %s',
    async (silence, title) => {
      const db = mockDb();
      const alert = db.alerts.find((a) => a.ruleType === 'correlation');
      const rule = db.rules.find(({ id }) => id === alert?.ruleId);
      const events = db.alertEvents.get(alert?.id ?? '')?.flatMap((id) => {
        const event = db.events.find((one) => one.id === id);
        return event ? [event] : [];
      });
      if (!alert || !rule || !events) throw new Error('fixture missing');
      const why = { ...mockWhy(rule, db.rules, events), silence };
      server.use(
        http.get(`/api/alerts/${alert.id}`, () =>
          HttpResponse.json({ alert, rule, monitor: null, events, why }),
        ),
      );
      renderApp({ path: `/alerts/${alert.id}`, language: 'en' });
      expect(await screen.findByRole('heading', { name: title })).toBeInTheDocument();
    },
  );

  it('is not there for a monitor, which no event triggers', async () => {
    const alert = mockDb().alerts.find((a) => a.ruleType === 'system');
    if (!alert) throw new Error('fixture missing');
    renderApp({ path: `/alerts/${alert.id}`, language: 'en' });
    await screen.findByRole('heading', { name: 'What happened' });
    expect(screen.queryByRole('heading', { name: 'Why it was triggered' })).toBeNull();
  });

  it('is in the panel beside the list too, where most alerts are decided', async () => {
    const restore = wideWindow();
    try {
      const alert = mockDb().alerts.find((a) => a.ruleTitle === 'New User Created Via Net.EXE');
      if (!alert) throw new Error('fixture missing');
      renderApp({ path: `/alerts?alert=${alert.id}`, language: 'en' });
      const heading = await screen.findByRole('heading', { name: 'Why it was triggered' });
      const panel = heading.closest('aside');
      if (!panel) throw new Error('heading outside the panel');
      expect(marks(panel)).toEqual(['\\net.exe', 'user', 'add']);
    } finally {
      restore();
    }
  });

  it('writes what an attacker sent as text', async () => {
    const { container, panel } = await panelOf('Cross Site Scripting Strings');
    expect(marks(panel)).toEqual(['GET', '=<script>', 'document.cookie', ' onerror=']);
    expect(panel).toHaveTextContent(HOSTILE.script);
    expect(container.querySelector('script, img, [onerror]')).toBeNull();
  });
});
