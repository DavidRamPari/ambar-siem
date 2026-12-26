/** Notifications (S34): the page, a new destination of each kind, and changing one. */
import {
  destinationCreateBodySchema,
  destinationUpdateBodySchema,
  type Destination,
  type DestinationRules,
} from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import {
  changesOf,
  draftOf,
  emptyDraft,
  newBodyOf,
  outsideOf,
  type Draft,
} from '../src/features/notifications/drafts';
import {
  mockDestinations,
  setDestinations,
  setTestAnswer,
} from '../src/features/notifications/mocks';
import { violations } from './axe';
import { renderApp } from './render';
import { server } from './setup';
import { phoneWindow } from './viewport';

/** What is asked of the destinations, in order, with its body. */
function sent() {
  const requests: { method: string; path: string; body: unknown }[] = [];
  server.events.on('request:start', ({ request }) => {
    const { pathname } = new URL(request.url);
    if (request.method === 'GET' || !pathname.startsWith('/api/destinations')) return;
    const one = {
      method: request.method,
      path: pathname.replace(/[0-9a-f-]{36}/, ':id'),
      body: undefined as unknown,
    };
    requests.push(one);
    void request
      .clone()
      .text()
      .then((text) => {
        if (text !== '') one.body = JSON.parse(text) as unknown;
      });
  });
  return requests;
}

function openPage(options: Parameters<typeof renderApp>[0] = {}) {
  const user = userEvent.setup();
  return { user, ...renderApp({ path: '/notifications', language: 'en', ...options }) };
}

const rowOf = async (name: string) =>
  (await screen.findAllByRole('row')).find((row) => row.textContent.startsWith(name))!;

async function openOne(name: string, options?: Parameters<typeof renderApp>[0]) {
  const requests = sent();
  const view = openPage(options);
  await view.user.click(await rowOf(name));
  const dialog = within(await screen.findByRole('dialog', { name }));
  return { ...view, dialog, requests };
}

async function openNew(kind: RegExp) {
  const requests = sent();
  const view = openPage();
  await view.user.click(await screen.findByRole('button', { name: 'Add a destination' }));
  await view.user.click(screen.getByRole('button', { name: kind }));
  const dialog = within(screen.getByRole('dialog'));
  // Whoever chose with the keyboard goes on writing.
  expect(dialog.getByLabelText('Name')).toHaveFocus();
  return { ...view, dialog, requests };
}

describe('the page', () => {
  it('says of each place what it is told, when, and whether it arrives', async () => {
    openPage();
    expect(await rowOf('Security channel')).toHaveTextContent(
      /SlackCritical and high alerts, casesAt any hour12 minutes agoOn$/,
    );
    expect(await rowOf('On call')).toHaveTextContent(
      /Telegram, -1001234567890Critical alertsAt any hour9 hours agoOn$/,
    );
    expect(await rowOf('IT manager')).toHaveTextContent(
      /Email, it\.manager@example\.orgA summary at 08:00Every day6 hours agoOn$/,
    );
    expect(await rowOf('Tickets')).toHaveTextContent(
      /Webhook, tickets\.example\.orgAlerts from medium upMon to Fri, 09:00 to 18:00\. The critical ones at any hour\.2 hours agoNot going out$/,
    );
  });

  it('says it in Spanish too', async () => {
    openPage({ language: 'es' });
    expect(await rowOf('Tickets')).toHaveTextContent(
      /Alertas de nivel medio o mayorLun a vie, de 09:00 a 18:00\. Las críticas, a cualquier hora\./,
    );
    expect(await rowOf('IT manager')).toHaveTextContent(/Un resumen a las 08:00/);
  });

  it('says which ones get the summary of the week (S35)', async () => {
    const [channel, , manager] = mockDestinations();
    if (channel === undefined || manager === undefined) throw new Error('no destinations');
    const weekly = { summaryAt: '08:00', summaryOf: 'week' } as const;
    setDestinations([
      { ...channel, rules: { ...channel.rules, ...weekly } },
      { ...manager, rules: { ...manager.rules, ...weekly } },
    ]);
    openPage();
    expect(await rowOf('Security channel')).toHaveTextContent(
      /Critical and high alerts, cases, a summary of the week, on Mondays at 08:00At any hour/,
    );
    expect(await rowOf('IT manager')).toHaveTextContent(
      /A summary of the week, on Mondays at 08:00Once a week/,
    );
  });

  it('says what it is for when nobody is told anything', async () => {
    setDestinations([]);
    const { unmount } = openPage();
    expect(await screen.findByText('Nobody is told anything yet')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Add a destination' })).toBeEnabled();
    unmount();
    openPage({ role: 'viewer' });
    expect(await screen.findByText(/needs an administrator|administrator/i)).toBeVisible();
  });

  it('says that there are some that this version cannot read', async () => {
    setDestinations([...mockDestinations()], 2);
    openPage();
    expect(await screen.findByText(/^Another version of Ámbar wrote 2 destinations/)).toBeVisible();
  });

  it('has a card for each one on a phone', async () => {
    const restore = phoneWindow();
    try {
      const { user } = openPage();
      const card = await screen.findByRole('button', { name: /Tickets.*Not going out/ });
      await user.click(card);
      expect(await screen.findByRole('dialog', { name: 'Tickets' })).toBeVisible();
    } finally {
      restore();
    }
  });
});

describe('a new destination', () => {
  it('begins with where, and is tried when it is there', async () => {
    const { user, dialog, requests } = await openNew(/^Slack/);
    const url = 'https://hooks.slack.com/services/T0/B0/x';
    await user.click(dialog.getByRole('button', { name: 'Add' }));
    expect(dialog.getByRole('alert')).toHaveTextContent('Give it a name.');
    await user.type(dialog.getByLabelText('Name'), 'Guardia');
    await user.type(dialog.getByLabelText('Address'), 'https://example.org/x');
    await user.click(dialog.getByRole('button', { name: 'Add' }));
    expect(dialog.getByRole('alert')).toHaveTextContent('That is not an address of this service.');
    expect(dialog.getByLabelText('Address')).toBeInvalid();
    expect(requests).toEqual([]);

    await user.clear(dialog.getByLabelText('Address'));
    await user.type(dialog.getByLabelText('Address'), url);
    expect(await violations()).toEqual([]);
    await user.click(dialog.getByRole('button', { name: 'Add' }));
    const made = within(await screen.findByRole('dialog', { name: 'Guardia' }));
    expect(made.getByText(/^There has been nothing to tell yet\. Send a test/)).toBeVisible();
    await waitFor(() => expect(made.queryByRole('region', { name: 'Last messages' })).toBeNull());
    expect(requests).toEqual([
      {
        method: 'POST',
        path: '/api/destinations',
        body: {
          kind: 'slack',
          name: 'Guardia',
          language: 'en',
          settings: {},
          credentials: { url },
          dashboardUrl: window.location.origin,
          rules: {
            level: 'high',
            cases: true,
            hours: null,
            summaryAt: null,
            timeZone: new Intl.DateTimeFormat().resolvedOptions().timeZone,
          },
        },
      },
    ]);
    await user.click(made.getByRole('button', { name: 'Send a test' }));
    expect(await made.findByText('The test went out. Look at whether it arrived.')).toBeVisible();
    // Nothing that is on the page has the address any more.
    expect(document.body.innerHTML).not.toContain('B0/x');
  });

  it('shows the key of a webhook once', async () => {
    const { user, dialog } = await openNew(/^Webhook/);
    await user.type(dialog.getByLabelText('Name'), 'Automation');
    await user.type(dialog.getByLabelText('Address'), 'http://192.168.1.50:8123/hook');
    await user.click(dialog.getByRole('button', { name: 'Add' }));
    const made = within(await screen.findByRole('dialog', { name: 'Automation' }));
    expect(made.getByLabelText('The key of its signatures')).toHaveTextContent(/^whsec_/);
    expect(await violations()).toEqual([]);
    await user.click(made.getByRole('button', { name: 'I have it' }));
    expect(document.body.innerHTML).not.toContain('whsec_');
    // Nor when it is opened again.
    await user.click(made.getByRole('button', { name: 'Close' }));
    await user.click(await rowOf('Automation'));
    await screen.findByRole('dialog', { name: 'Automation' });
    expect(document.body.innerHTML).not.toContain('whsec_');
  });

  it('is a mailbox, with its server', async () => {
    const { user, dialog, requests } = await openNew(/^Email/);
    await user.type(dialog.getByLabelText('Name'), 'Mail');
    await user.type(dialog.getByLabelText('Mail server'), 'smtp.example.org');
    expect(dialog.getByLabelText('Port')).toHaveValue('587');
    await user.click(dialog.getByRole('button', { name: 'TLS' }));
    expect(dialog.getByLabelText('Port')).toHaveValue('465');
    await user.type(dialog.getByLabelText('User'), 'ambar');
    await user.click(dialog.getByRole('button', { name: 'Add' }));
    expect(dialog.getByRole('alert')).toHaveTextContent('Write the password of that user.');
    await user.type(dialog.getByLabelText('Password'), 'secret');
    await user.type(dialog.getByLabelText('From'), 'ambar@example.org');
    await user.type(dialog.getByLabelText('To'), 'ana@example.org{Enter}luis@example.org');
    // Only the summary, and on working days.
    await user.selectOptions(dialog.getByLabelText('New alerts'), 'None');
    await user.click(dialog.getByLabelText(/^When a case/));
    await user.click(dialog.getByRole('button', { name: 'Add' }));
    expect(dialog.getByRole('alert')).toHaveTextContent('Choose something to tell');
    await user.selectOptions(
      dialog.getByLabelText('A summary'),
      'Of the week that ended, on Mondays',
    );
    expect(dialog.getByLabelText('At')).toHaveValue('08:00');
    await user.selectOptions(dialog.getByLabelText('Time zone'), 'America/Bogota');
    await user.click(dialog.getByRole('button', { name: 'Español' }));
    await user.clear(dialog.getByLabelText('Address of this dashboard'));
    await user.click(dialog.getByRole('button', { name: 'Add' }));
    await screen.findByRole('dialog', { name: 'Mail' });
    expect(requests[0]?.body).toEqual({
      kind: 'email',
      name: 'Mail',
      language: 'es',
      settings: {
        host: 'smtp.example.org',
        port: 465,
        security: 'tls',
        username: 'ambar',
        from: 'ambar@example.org',
        to: ['ana@example.org', 'luis@example.org'],
      },
      credentials: { password: 'secret' },
      dashboardUrl: null,
      rules: {
        level: null,
        cases: false,
        hours: null,
        summaryAt: '08:00',
        summaryOf: 'week',
        timeZone: 'America/Bogota',
      },
    });
  });

  it('says when another one has its name', async () => {
    const { user, dialog } = await openNew(/^Telegram/);
    await user.type(dialog.getByLabelText('Name'), 'on call');
    await user.type(dialog.getByLabelText('Token of the bot'), `123456789:AA${'x'.repeat(33)}`);
    await user.type(dialog.getByLabelText('Chat'), '-100123');
    await user.click(dialog.getByRole('button', { name: 'Add' }));
    expect(await dialog.findByText('Another destination has that name.')).toBeVisible();
    await user.click(dialog.getByRole('button', { name: 'Back' }));
    expect(screen.getByRole('dialog', { name: 'Where should Ámbar write?' })).toBeVisible();
    expect(await violations()).toEqual([]);
  });
});

describe('a destination', () => {
  it('says why nothing goes out, and what waits', async () => {
    const { user, dialog } = await openOne('Tickets');
    expect(dialog.getByText(/^Something is failing at tickets\.example\.org/)).toHaveTextContent(
      /It answered 503\.$/,
    );
    expect(dialog.getByText(/^Nothing has gone out since .* nothing is lost/)).toHaveTextContent(
      /It is tried again at \d\d:\d\d\.$/,
    );
    expect(dialog.getByText(/There are 3 messages waiting to go out\.$/)).toBeVisible();
    const messages = within(dialog.getByRole('region', { name: 'Last messages' }));
    expect((await messages.findAllByRole('listitem')).map((item) => item.textContent)).toEqual([
      '2 alertas nuevasWaiting',
      expect.stringMatching(/^Alerta media en web-01/),
    ]);
    expect(await violations()).toEqual([]);

    await user.click(dialog.getByRole('button', { name: 'Send a test' }));
    expect(await dialog.findByText('The test did not go out')).toBeVisible();
    setTestAnswer({ code: 'gone', status: 404, at: new Date().toISOString() });
    await user.click(dialog.getByRole('button', { name: 'Send a test' }));
    expect(await dialog.findByText(/nobody is at that address/)).toBeVisible();
  });

  it('is not said to be on until something gets there (S54)', async () => {
    const { user, dialog: form } = await openNew(/^Slack/);
    await user.type(form.getByLabelText('Name'), 'Nights');
    await user.type(form.getByLabelText('Address'), 'https://hooks.slack.com/services/T0/B0/abc');
    await user.click(form.getByRole('button', { name: 'Add' }));
    const dialog = within(await screen.findByRole('dialog', { name: 'Nights' }));
    expect(dialog.getByText('Not tried yet')).toBeVisible();
    expect(dialog.getByText(/until one gets there, nobody knows whether it works/)).toBeVisible();
    setTestAnswer({ code: 'not_allowed', status: 403, at: new Date().toISOString() });
    await user.click(dialog.getByRole('button', { name: 'Send a test' }));
    expect(await dialog.findByText('The test did not go out')).toBeVisible();
    expect(await dialog.findByText('Not going out')).toBeVisible();
    setTestAnswer(null);
    await user.click(dialog.getByRole('button', { name: 'Send a test' }));
    expect(await dialog.findByText(/^The test went out/)).toBeVisible();
    expect(await dialog.findByText('On')).toBeVisible();
  });

  it('is paused and turned on again', async () => {
    const { user, dialog, requests } = await openOne('Security channel');
    await user.click(dialog.getByRole('button', { name: 'Pause' }));
    expect(await dialog.findByText(/^It is told nothing until somebody turns it on/)).toBeVisible();
    await user.click(await dialog.findByRole('button', { name: 'Turn on' }));
    expect(await dialog.findByRole('button', { name: 'Pause' })).toBeVisible();
    expect(requests.map(({ body }) => body)).toEqual([
      { kind: 'slack', enabled: false },
      { kind: 'slack', enabled: true },
    ]);
  });

  it('is changed, and keeps its secret unless another one is written', async () => {
    const { user, dialog, requests } = await openOne('Security channel');
    const save = dialog.getByRole('button', { name: 'Save' });
    expect(save).toBeDisabled();
    expect(dialog.getByLabelText('Address')).toHaveValue('');
    await user.click(dialog.getByRole('button', { name: 'In working hours' }));
    await user.click(dialog.getByRole('button', { name: 'Sat' }));
    await user.click(dialog.getByRole('button', { name: 'Mon' }));
    await user.selectOptions(dialog.getByLabelText('New alerts'), 'Critical alerts');
    // Of the rest of the time, only what it is told can be chosen.
    expect(
      within(dialog.getByLabelText('The rest of the time'))
        .getAllByRole('option')
        .map(({ textContent }) => textContent),
    ).toEqual(['Everything waits', 'Critical alerts do not wait']);
    await user.click(save);
    expect(await screen.findByText('Destination saved')).toBeVisible();
    expect(requests[0]?.body).toMatchObject({
      kind: 'slack',
      rules: {
        level: 'critical',
        hours: { days: [2, 3, 4, 5, 6], from: '09:00', to: '18:00', outside: 'critical' },
      },
    });
    expect(requests[0]?.body).not.toHaveProperty('credentials');
    expect(await rowOf('Security channel')).toHaveTextContent(/Tue to Sat, 09:00 to 18:00\./);
    // The form has what was saved.
    await waitFor(() => expect(dialog.getByRole('button', { name: 'Save' })).toBeDisabled());
  });

  it('is deleted, after asking', async () => {
    const { user, dialog, requests } = await openOne('On call');
    await user.click(dialog.getByRole('button', { name: 'Delete' }));
    expect(dialog.getByText(/^Nobody is told anything there any more/)).toBeVisible();
    await user.click(dialog.getByRole('button', { name: 'Keep it' }));
    await user.click(dialog.getByRole('button', { name: 'Delete' }));
    await user.click(dialog.getByRole('button', { name: 'Delete it' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(await screen.findByText('Destination deleted: On call')).toBeVisible();
    expect(requests.map(({ method }) => method)).toEqual(['DELETE']);
    expect(await rowOf('On call')).toBeUndefined();
  });

  it('is only looked at by whoever is not an administrator', async () => {
    const { dialog } = await openOne('Tickets', { role: 'analyst' });
    expect(dialog.getByText('Alerts from medium up')).toBeVisible();
    expect(dialog.getByText(/^Mon to Fri, 09:00 to 18:00/)).toBeVisible();
    expect(dialog.queryByRole('button', { name: /test|Pause|Save|Delete/ })).toBeNull();
    expect(dialog.queryByRole('textbox')).toBeNull();
    expect(await violations()).toEqual([]);
  });
});

describe('what is written', () => {
  const rules: DestinationRules = {
    level: 'medium',
    hours: { days: [6, 7], from: '10:00', to: '12:30', outside: null },
    cases: false,
    summaryAt: '07:15',
    summaryOf: 'week',
    timeZone: 'UTC',
  };
  const good: Partial<Draft> = {
    name: 'x',
    url: 'https://hooks.slack.com/services/x',
    host: 'smtp.example.org',
    from: 'a@example.org',
    to: 'b@example.org',
    token: `123456789:AA${'x'.repeat(33)}`,
    chatId: '1',
  };

  it('is what there was, when nothing changes', () => {
    for (const destination of mockDestinations()) {
      for (const one of [destination, { ...destination, rules }] as Destination[]) {
        const { kind, name, language, settings, dashboardUrl } = one;
        const { body } = changesOf(kind, draftOf(one));
        expect(destinationUpdateBodySchema.parse(body)).toEqual({
          kind,
          name,
          language,
          settings,
          dashboardUrl,
          rules: one.rules,
        });
      }
    }
  });

  it('asks for the password again when the mail server is another one', () => {
    const mail = mockDestinations().find(({ kind }) => kind === 'email');
    if (mail?.kind !== 'email') throw new Error('no mailbox among the mocks');
    const read = (changes: Partial<Draft>) =>
      changesOf('email', { ...draftOf(mail), ...changes }, mail);
    // The one that it has is of the server that it was written for, and is not taken to another.
    expect(read({ host: 'smtp.another.example' }).invalid).toBe('password');
    expect(read({ host: 'smtp.another.example', password: 'another' }).invalid).toBeUndefined();
    // Another port, or another way to encrypt, is the same server.
    expect(read({ port: '465', security: 'tls' }).invalid).toBeUndefined();
    expect(read({ host: ' SMTP.example.org ' }).invalid).toBeUndefined();
    // A server that asks for no user gets no password: the one that there was is forgotten.
    expect(read({ host: 'relay.internal', username: '' }).body).toMatchObject({
      credentials: { password: '' },
    });
    expect(read({ username: '' }).body).not.toHaveProperty('credentials');
  });

  it('says the first thing to put right, in the order of the form', () => {
    const draft = emptyDraft('en');
    const first = (kind: Destination['kind'], changes: Partial<Draft>) =>
      newBodyOf(kind, { ...draft, ...good, ...changes }).invalid;
    expect(first('slack', {})).toBeUndefined();
    expect(first('slack', { name: ' ', url: '' })).toBe('name');
    expect(first('slack', { url: ' ', dashboardUrl: 'x' })).toBe('url');
    expect(first('slack', { dashboardUrl: 'x' })).toBe('dashboardUrl');
    expect(first('telegram', { chatId: 'x', token: '' })).toBe('token');
    expect(first('telegram', { chatId: 'x' })).toBe('chatId');
    expect(first('email', { username: 'x', from: '' })).toBe('password');
    expect(first('email', { port: '' })).toBe('port');
    expect(first('email', { port: 'x', to: 'x' })).toBe('port');
    expect(first('email', { to: ' , ' })).toBe('to');
    expect(first('email', { to: 'b@example.org, nobody' })).toBe('to');
    expect(first('slack', { working: true, days: [] })).toBe('days');
    expect(first('slack', { working: true, begins: '18:00', ends: '09:00' })).toBe('hours');
    expect(first('slack', { working: true, begins: '' })).toBe('hours');
    expect(first('slack', { summary: 'day', summaryAt: '' })).toBe('summaryAt');
    expect(first('slack', { timeZone: 'Lima' })).toBe('timeZone');
    expect(first('slack', { level: 'none', cases: false })).toBe('told');
    // A mail server that does not ask who sends needs no password.
    const { body } = newBodyOf('email', { ...draft, ...good });
    expect(destinationCreateBodySchema.parse(body)).toMatchObject({
      credentials: { password: '' },
    });
  });

  it('leaves to wait only what it is told', () => {
    expect(outsideOf({ level: 'high', outside: 'medium' })).toBe('high');
    expect(outsideOf({ level: 'high', outside: 'critical' })).toBe('critical');
    expect(outsideOf({ level: 'high', outside: 'none' })).toBe('none');
    expect(outsideOf({ level: 'none', outside: 'critical' })).toBe('none');
  });
});
