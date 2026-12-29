/** Exceptions (S26): writing one from an alert or a rule, reading them, and the noise. */
import type { Alert, ExceptionBody, ExceptionReach } from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { delay, http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import {
  choicesOf,
  conditionOf,
  draftOf,
  draftsOfRepeated,
  isWhole,
  isWrittenByAnybody,
  kindsFor,
} from '../src/features/exceptions/choices';
import { mockExceptions } from '../src/features/exceptions/mocks';
import { mockDb } from '../src/mocks/handlers';
import { alertDetail } from '../src/mocks/queries';
import { renderApp } from './render';
import { server } from './setup';

const NOT_IN_SUDOERS = 'b7b1255e-2d9d-4c62-ae0f-b373fd8a9212';

const alertOf = (wanted: (alert: Alert) => boolean): Alert => {
  const alert = mockDb().alerts.find(wanted);
  if (!alert) throw new Error('the mock has no such alert');
  return alert;
};
const sigma = () => alertOf((a) => a.ruleType === 'sigma' && a.status === 'new' && a.host !== null);
const correlation = () => alertOf((a) => a.ruleType === 'correlation' && a.groupKey !== null);

/** The assistant, opened from the page of an alert. */
async function openFrom(alert: Alert, language: 'en' | 'es' = 'en') {
  const user = userEvent.setup();
  renderApp({ path: `/alerts/${alert.id}`, language });
  const add = language === 'en' ? 'Add an exception' : 'Crear excepción';
  await user.click(await screen.findByRole('button', { name: add }));
  const dialog = await screen.findByRole('dialog');
  return { user, dialog, form: within(dialog) };
}

/** What is sent when one is added. */
function sent(): ExceptionBody[] {
  const bodies: ExceptionBody[] = [];
  server.events.on('request:start', ({ request }) => {
    if (request.method === 'POST' && request.url.endsWith('/api/exceptions')) {
      void request
        .clone()
        .json()
        .then((body) => bodies.push(body as ExceptionBody));
    }
  });
  return bodies;
}

describe('adding an exception from an alert', () => {
  it('asks for what is ticked, says what it would have done and closes what it covers', async () => {
    const bodies = sent();
    const alert = sigma();
    const { user, form } = await openFrom(alert);
    expect(
      form.getByText('Tick something to see which alerts would not have been raised.'),
    ).toBeVisible();

    await user.click(await form.findByRole('checkbox', { name: /^Host host\.name/ }));
    expect(form.getByLabelText('Value of Host')).toHaveValue(alert.host);
    expect(await form.findByText(/would not have been raised\.$/)).toBeVisible();

    await user.type(form.getByLabelText('Reason'), 'It is the nightly backup.');
    await user.selectOptions(form.getByLabelText('For'), 'One month');
    // What it closes is asked for with it, and it is something normal unless they say otherwise.
    expect(form.queryByLabelText('What it closes is')).toBeNull();
    await user.click(form.getByRole('checkbox', { name: /^Close this alert/ }));
    expect(form.getByLabelText('What it closes is')).toHaveDisplayValue(
      'Benign: it happened, and it is allowed',
    );
    await user.click(form.getByRole('button', { name: 'Add exception' }));

    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(await screen.findByText('Exception added')).toBeVisible();
    expect(bodies).toEqual([
      {
        ruleId: alert.ruleId,
        conditions: [{ field: 'host.name', kind: 'is', values: [alert.host] }],
        reason: 'It is the nightly backup.',
        days: 30,
        closeOpen: true,
        closeAs: 'benign',
        alertId: alert.id,
      },
    ]);
    // The alert it was opened from is one of them.
    expect(await screen.findByText(/^Closed as "?Benign/i)).toBeVisible();
    expect(mockDb().alerts.find(({ id }) => id === alert.id)).toMatchObject({
      status: 'closed',
      resolution: 'benign',
      note: 'It is the nightly backup.',
    });
  });

  it('closes them as a false alarm when the rule was wrong (S79)', async () => {
    const bodies = sent();
    const alert = sigma();
    const { user, form } = await openFrom(alert, 'es');
    await user.click(await form.findByRole('checkbox', { name: /^Host host\.name/ }));
    await user.type(form.getByLabelText('Motivo'), 'La regla busca otra cosa.');
    await user.click(await form.findByRole('checkbox', { name: /^Cerrar esta alerta/ }));
    await user.selectOptions(
      form.getByLabelText('Lo que cierra es'),
      'Falso positivo: la regla se equivocó',
    );
    await user.click(form.getByRole('button', { name: 'Crear excepción' }));
    await waitFor(() =>
      expect(bodies).toMatchObject([{ closeOpen: true, closeAs: 'false_positive' }]),
    );
    expect(await screen.findByText('Excepción creada')).toBeVisible();
    expect(mockDb().alerts.find(({ id }) => id === alert.id)).toMatchObject({
      status: 'closed',
      resolution: 'false_positive',
    });
  });

  it('does not close anything unless it is asked to', async () => {
    const bodies = sent();
    const { user, form } = await openFrom(sigma());
    await user.click(await form.findByRole('checkbox', { name: /^Host host\.name/ }));
    await user.type(form.getByLabelText('Reason'), 'Normal');
    await user.click(form.getByRole('button', { name: 'Add exception' }));
    await waitFor(() => expect(bodies).toMatchObject([{ closeOpen: false, days: 90 }]));
  });

  it('is not sent without something ticked, nor without a reason', async () => {
    const bodies = sent();
    const { user, form } = await openFrom(sigma(), 'es');
    const submit = form.getByRole('button', { name: 'Crear excepción' });
    await user.click(submit);
    expect(await form.findByRole('alert')).toHaveTextContent(
      'Marca al menos una cosa y completa su valor.',
    );
    await user.click(await form.findByRole('checkbox', { name: /^Host host\.name/ }));
    expect(form.getByRole('alert')).toHaveTextContent('Escribe el motivo.');
    await user.type(form.getByLabelText('Motivo'), 'x');
    expect(form.queryByRole('alert')).toBeNull();
    expect(bodies).toEqual([]);
  });

  it('of a correlation offers what its events have in common, and nothing else', async () => {
    const alert = correlation();
    const { form } = await openFrom(alert);
    const names = (alert.groupKey ?? '').split(',').map((pair) => pair.split('=')[0]);
    const boxes = await form.findAllByRole('checkbox', { name: /\./ });
    expect(boxes).toHaveLength(names.length);
    expect(form.queryByText(/more fields of the event/)).toBeNull();
    expect(form.queryByRole('button', { name: 'Write another field' })).toBeNull();
  });

  it('says that a value is not complete, and that it covers nothing', async () => {
    const alert = alertOf((a) => a.ruleType === 'correlation' && a.entities.ips.length === 1);
    const { user, form } = await openFrom(alert);
    await user.click(await form.findByRole('checkbox', { name: /^Source IP/ }));
    await user.selectOptions(form.getByLabelText('How Source IP is compared'), 'is in the network');
    const value = form.getByLabelText('Value of Source IP');
    await user.clear(value);
    await user.type(value, '10.99.0.0/2');
    expect(value).toHaveAttribute('aria-invalid', 'true');
    expect(form.getByText(/^Complete the value\./)).toBeVisible();
    await user.type(value, '4');
    expect(value).not.toHaveAttribute('aria-invalid');
    expect(await form.findByText(/would have been raised all the same\.$/)).toBeVisible();
  });

  it('for every rule lasts three months at most', async () => {
    const bodies = sent();
    const { user, form } = await openFrom(sigma());
    await user.click(await form.findByRole('checkbox', { name: /^Host host\.name/ }));
    await user.selectOptions(form.getByLabelText('For'), 'One year');
    await user.click(
      form.getByRole('checkbox', {
        name: 'For every rule, not only this one (three months at most)',
      }),
    );
    const days = form.getByLabelText<HTMLSelectElement>('For');
    expect(days).toHaveDisplayValue('Three months');
    expect([...days.options].map((option) => option.text)).toEqual([
      'One week',
      'One month',
      'Three months',
    ]);
    expect(
      await form.findByText(/alerts of every rule would not have been raised\.$/),
    ).toBeVisible();
    await user.type(form.getByLabelText('Reason'), 'Scanner');
    await user.click(form.getByRole('button', { name: 'Add exception' }));
    await waitFor(() => expect(bodies).toMatchObject([{ ruleId: null, days: 90 }]));
  });

  it('stays open with what was written when the server refuses it', async () => {
    server.use(
      http.post('/api/exceptions', () =>
        HttpResponse.json(
          { title: 'At most 500 exceptions in force; end one first', status: 409 },
          { status: 409, headers: { 'content-type': 'application/problem+json' } },
        ),
      ),
    );
    const { user, form } = await openFrom(sigma());
    await user.click(await form.findByRole('checkbox', { name: /^Host host\.name/ }));
    await user.type(form.getByLabelText('Reason'), 'Normal');
    await user.click(form.getByRole('button', { name: 'Add exception' }));
    expect(await form.findByRole('alert')).toBeVisible();
    expect(form.getByLabelText('Reason')).toHaveValue('Normal');
  });

  it('does not show the answer for what was written before', async () => {
    const { user, form } = await openFrom(sigma());
    let calls = 0;
    const answer: ExceptionReach = {
      alerts: 9,
      looked: 9,
      covered: 9,
      partly: { alerts: 0, events: 0, kept: 0 },
      own: true,
      open: 9,
    };
    server.use(
      http.post('/api/exceptions/reach', async () => {
        calls += 1;
        if (calls === 2) await delay('infinite');
        return HttpResponse.json(answer);
      }),
    );
    await user.click(await form.findByRole('checkbox', { name: /^Host host\.name/ }));
    expect(
      await form.findByText('9 of the 9 alerts of this rule would not have been raised.'),
    ).toBeVisible();
    expect(form.getByText(/turning it off is clearer/)).toBeVisible();
    await user.type(form.getByLabelText('Value of Host'), 'x');
    expect(form.queryByText(/of the 9 alerts/)).toBeNull();
    expect(form.getByText('Working it out…')).toBeVisible();
    expect(form.queryByRole('checkbox', { name: /open alerts/ })).toBeNull();
  });

  /** One alert of six hundred requests, which holds a hundred of them. */
  const SCANNER = { alerts: 1, events: 600, kept: 100 };
  /** The answer of the server, whatever is asked. */
  const answering = (answer: Partial<ExceptionReach>) =>
    server.use(
      http.post('/api/exceptions/reach', () =>
        HttpResponse.json({
          alerts: 2,
          looked: 2,
          covered: 0,
          partly: { alerts: 0, events: 0, kept: 0 },
          own: null,
          open: 0,
          ...answer,
        }),
      ),
    );

  it('says of an alert that counts more than it keeps that the rest is not known (S54)', async () => {
    answering({ covered: 1, partly: SCANNER, own: true, open: 2 });
    const { user, form } = await openFrom(sigma(), 'es');
    await user.click(await form.findByRole('checkbox', { name: /^Host host\.name/ }));
    expect(
      await form.findByText(
        '1 de las 2 alertas de esta regla no habrían salido. Otra junta 600 eventos y guarda 100: ' +
          'los que guarda coinciden, y los demás no se pueden mirar.',
      ),
    ).toBeVisible();
    // Between one and the other they are all of them.
    expect(form.getByText(/^Son todas\./)).toBeVisible();
    expect(
      form.getByRole('checkbox', {
        name: 'Cerrar esta alerta y otra abierta que coincide',
      }),
    ).not.toBeChecked();
  });

  it('does not say that one like that would have been raised all the same (S54)', async () => {
    answering({ alerts: 1, looked: 1, partly: SCANNER, own: true, open: 1 });
    const { user, form } = await openFrom(sigma(), 'es');
    await user.click(await form.findByRole('checkbox', { name: /^Host host\.name/ }));
    expect(
      await form.findByText(
        'Una alerta junta 600 eventos y guarda 100: los que guarda coinciden, y los demás no se ' +
          'pueden mirar.',
      ),
    ).toBeVisible();
    expect(form.getByRole('checkbox', { name: 'Cerrar esta alerta' })).toBeVisible();
  });

  it('says that the alert in front of them is not one of those (S54)', async () => {
    answering({ covered: 1, own: false, open: 1 });
    const { user, form } = await openFrom(sigma());
    await user.click(await form.findByRole('checkbox', { name: /^Host host\.name/ }));
    expect(
      await form.findByText(/^The alert that you are writing it from is not one of them/),
    ).toBeVisible();
    expect(form.getByRole('checkbox', { name: 'Close the open alert that matches' })).toBeVisible();
  });

  it('has no serious accessibility problem', async () => {
    const { user, dialog, form } = await openFrom(sigma());
    await user.click(await form.findByRole('checkbox', { name: /^Host host\.name/ }));
    await user.click(form.getByRole('button', { name: 'Write another field' }));
    const { violations } = await axe.run(dialog, {
      rules: { 'color-contrast': { enabled: false } },
    });
    expect(violations.map(({ id }) => id)).toEqual([]);
  });
});

describe('what can be asked for', () => {
  const detail = (alert: Alert) => {
    const found = alertDetail(mockDb(), alert.id);
    if (!found) throw new Error('no detail');
    return found;
  };

  it('is what the event says, the telling things first and each field once', () => {
    const { first, others } = choicesOf(detail(sigma()));
    expect(first[0]).toMatchObject({ field: 'host.name', known: 'host' });
    const fields = [...first, ...others].map(({ field }) => field);
    expect(new Set(fields).size).toBe(fields.length);
    expect(others.map(({ field }) => field)).toEqual(
      others.map(({ field }) => field).sort((a, b) => a.localeCompare(b)),
    );
    expect(others.every(({ known, value }) => known === undefined && value.trim() !== '')).toBe(
      true,
    );
  });

  it('knows the names of a FortiGate and of Microsoft Defender', () => {
    const [event] = detail(sigma()).events;
    if (!event) throw new Error('the mock has no event');
    const knownIn = (fields: Record<string, string>) =>
      choicesOf({
        ...detail(sigma()),
        why: null,
        events: [{ ...event, user: undefined, srcIp: undefined, fields }],
      }).first.map(({ field, known }) => [known, field]);
    const web = { hostname: 'a.example', url: 'https://a.example/x', agent: 'curl/8.4.0' };
    expect(knownIn({ ...web, 'destination.ip': '198.51.100.20' })).toEqual([
      ['host', 'host.name'],
      ['domain', 'hostname'],
      ['destination', 'destination.ip'],
      ['url', 'url'],
      ['agent', 'agent'],
    ]);
    expect(knownIn({ qname: 'a.example' })).toContainEqual(['domain', 'qname']);
    expect(knownIn({ virus: 'EICAR_TEST_FILE', filename: 'a.com' })).toEqual([
      ['host', 'host.name'],
      ['threat', 'virus'],
      ['file', 'filename'],
    ]);
    expect(knownIn({ ThreatName: 'x' })).toContainEqual(['threat', 'ThreatName']);
  });

  it('tells the program that somebody ran from the one that wrote the line (S54)', () => {
    const [event] = detail(sigma()).events;
    if (!event) throw new Error('the mock has no event');
    const known = (fields: Record<string, string>) =>
      choicesOf({ ...detail(sigma()), why: null, events: [{ ...event, fields }] }).first.flatMap(
        ({ field, known }) => (known === 'program' || known === 'writer' ? [[known, field]] : []),
      );
    expect(known({ 'process.name': 'nginx' })).toEqual([['writer', 'process.name']]);
    const run = { 'process.name': 'curl', 'process.executable': '/usr/bin/curl' };
    expect(known(run)).toEqual([['program', 'process.executable']]);
  });

  it('comes ticked with what repeats, if the event has it (S54)', () => {
    const choices = choicesOf(detail(sigma()));
    const often = [
      { what: 'host' as const, value: 'db-09', alerts: 5 },
      { what: 'ip' as const, value: '192.0.2.10', alerts: 4 },
    ];
    const first = choices.first.filter(({ known }) => known !== 'ip');
    expect([...draftsOfRepeated({ ...choices, first }, often).values()]).toEqual([
      { field: 'host.name', kind: 'is', value: 'db-09' },
    ]);
    expect(draftsOfRepeated({ first: [], others: [] }, often).size).toBe(0);
  });

  it('is nothing for an alert whose events are gone', () => {
    expect(choicesOf({ ...detail(sigma()), events: [], why: null })).toEqual({
      first: [],
      others: [],
    });
  });

  it('of a value that is too long is how it begins', () => {
    const choice = { field: 'CommandLine', value: 'a'.repeat(5_000), known: undefined };
    expect(draftOf(choice)).toEqual({
      field: 'CommandLine',
      kind: 'starts',
      value: 'a'.repeat(200),
    });
    expect(draftOf({ ...choice, value: ' ls ' })).toEqual({
      field: 'CommandLine',
      kind: 'is',
      value: ' ls ',
    });
  });

  it('of an account that Windows makes for each session is what stays in the next one', () => {
    const of = (field: string, value: string) => draftOf({ field, value, known: 'user' });
    expect(of('user.name', 'sshd_4148')).toEqual({
      field: 'user.name',
      kind: 'starts',
      value: 'sshd_',
    });
    expect(of('User', 'VIRTUAL USERS\\sshd_4148')).toEqual({
      field: 'User',
      kind: 'starts',
      value: 'VIRTUAL USERS\\sshd_',
    });
    expect(of('user.name', 'WinRM VA_3_ANDES_maria')).toEqual({
      field: 'user.name',
      kind: 'ends',
      value: '_ANDES_maria',
    });
    expect(of('user.name', 'sshd')).toEqual({ field: 'user.name', kind: 'is', value: 'sshd' });
    expect(draftOf({ field: 'TaskName', value: 'sshd_4148', known: 'service' })).toEqual({
      field: 'TaskName',
      kind: 'is',
      value: 'sshd_4148',
    });
  });

  it('is a network only when the value is an address', () => {
    expect(kindsFor('10.0.0.9')).toContain('network');
    expect(kindsFor('web-01')).not.toContain('network');
  });

  it.each([
    [{ field: 'a', kind: 'is', value: 'b' }, true],
    [{ field: ' ', kind: 'is', value: 'b' }, false],
    [{ field: 'a', kind: 'is', value: '' }, false],
    [{ field: 'a', kind: 'contains', value: 'bc' }, false],
    [{ field: 'a', kind: 'contains', value: 'bcd' }, true],
    [{ field: 'a', kind: 'network', value: '10.0.0.0/24' }, true],
    [{ field: 'a', kind: 'network', value: '0.0.0.0/0' }, false],
  ] as const)('%j is whole: %s', (draft, whole) => {
    expect(isWhole(draft)).toBe(whole);
  });

  it('keeps the value as it is and not the spaces around a field', () => {
    expect(conditionOf({ field: ' a ', kind: 'is', value: ' b ' })).toEqual({
      field: 'a',
      kind: 'is',
      values: [' b '],
    });
  });

  it('knows what an attacker can write as they please', () => {
    expect(isWrittenByAnybody('User_Agent.original')).toBe(true);
    expect(isWrittenByAnybody('CommandLine')).toBe(true);
    expect(isWrittenByAnybody('agent')).toBe(true);
    expect(isWrittenByAnybody('source.ip')).toBe(false);
    expect(isWrittenByAnybody('ThreatName')).toBe(false);
  });
});

describe('the exceptions of a rule', () => {
  it('are on its page, with the ones for every rule, and one can be added by hand', async () => {
    const bodies = sent();
    const quiet = mockDb().rules.find(
      (rule) =>
        rule.supported &&
        !rule.buildingBlock &&
        !mockDb().alerts.some((alert) => alert.ruleId === rule.id),
    );
    const user = userEvent.setup();
    renderApp({ path: `/rules/${quiet?.id ?? ''}` });
    const panel = within(await screen.findByRole('region', { name: 'Exceptions' }));
    const list = await panel.findByRole('list', { name: 'Exceptions' });
    expect(within(list).getByText('Every rule')).toBeVisible();
    expect(within(list).getByText('10.20.0.0/28')).toBeVisible();

    await user.click(panel.getByRole('button', { name: 'Add an exception' }));
    const form = within(await screen.findByRole('dialog'));
    expect(await form.findByText(/has no recent alerts to take an example from/)).toBeVisible();
    await user.type(form.getByLabelText('Field'), 'cs-user-agent');
    await user.selectOptions(form.getByLabelText('How this field is compared'), 'contains');
    await user.type(form.getByLabelText('Value of this field'), 'uptime');
    expect(
      await form.findByText('There are no alerts from those days to try it on.'),
    ).toBeVisible();
    // Whoever attacks can say that they are the one who checks that the web is up.
    expect(form.getByText(/^An attacker can write the same/)).toBeVisible();
    await user.type(form.getByLabelText('Reason'), 'Monitoring');
    await user.click(form.getByRole('button', { name: 'Add exception' }));
    await waitFor(() =>
      expect(bodies[0]?.conditions).toEqual([
        { field: 'cs-user-agent', kind: 'contains', values: ['uptime'] },
      ]),
    );
    expect(await within(list).findByText('uptime')).toBeVisible();
  });

  it('are not on the page of a rule that raises no alerts of its own', async () => {
    const block = mockDb().rules.find((rule) => rule.buildingBlock);
    renderApp({ path: `/rules/${block?.id ?? ''}` });
    await screen.findByRole('heading', { level: 1, name: block?.title ?? '' });
    expect(screen.queryByRole('region', { name: 'Exceptions' })).toBeNull();
    expect(screen.queryByLabelText('Level of its alerts')).toBeNull();
  });
});

describe('the page of the exceptions', () => {
  const open = async (language: 'en' | 'es' = 'en') => {
    renderApp({ path: '/exceptions', language });
    const name = language === 'en' ? 'Exceptions in force' : 'Excepciones en vigor';
    const list = await screen.findByRole('list', { name });
    return { user: userEvent.setup(), list: within(list) };
  };

  it('says what each one leaves out, why, until when and how much', async () => {
    const { list } = await open();
    const items = list
      .getAllByRole('listitem')
      .filter((item) => item.textContent?.includes('Added by'));
    expect(items).toHaveLength(2);
    const [every, own] = items;
    // The first to end comes first, and says that it is soon.
    expect(every).toHaveTextContent('source.ip is in the network 10.20.0.0/28');
    expect(every).toHaveTextContent(/It left out 1,204 matches, the last one \d+ hours ago\./);
    expect(every).toHaveTextContent(/Ends in 3 days\./);
    expect(own).toHaveTextContent('user.name is practicante');
    expect(own).toHaveTextContent('It has left nothing out yet.');
    expect(own).toHaveTextContent(/Ends on \w+ \d+, \d{4}\./);
    expect(within(own as HTMLElement).getByRole('link')).toHaveAttribute(
      'href',
      `/rules/${NOT_IN_SUDOERS}`,
    );
  });

  it('renews one, for three months at most when it is for every rule', async () => {
    const { user, list } = await open();
    await user.click(list.getAllByRole('button', { name: 'Renew' })[0] as HTMLElement);
    const days = list.getByLabelText<HTMLSelectElement>('For how long');
    expect(days).toHaveFocus();
    expect([...days.options].map((option) => option.text)).toEqual([
      'One month from today',
      'Three months from today',
    ]);
    await user.selectOptions(days, 'One month from today');
    await user.click(list.getAllByRole('button', { name: 'Renew' })[0] as HTMLElement);
    expect(await screen.findByText('Exception renewed')).toBeVisible();
    const until = Date.parse(mockExceptions()[0]?.until ?? '');
    expect((until - Date.now()) / 86_400_000).toBeCloseTo(30, 1);
  });

  it('ends one once it is confirmed, and keeps it below', async () => {
    const { user, list } = await open('es');
    await user.click(list.getAllByRole('button', { name: 'Terminar' })[1] as HTMLElement);
    expect(
      list.getByText('La regla volverá a avisar de esto desde ahora. ¿La terminas?'),
    ).toBeVisible();
    expect(list.getByRole('button', { name: 'Terminarla' })).toHaveFocus();
    await user.click(list.getByRole('button', { name: 'Cancelar' }));
    expect(list.getAllByRole('button', { name: 'Renovar' })[1]).toHaveFocus();
    expect(mockExceptions()[1]?.state).toBe('active');
    await user.click(list.getAllByRole('button', { name: 'Terminar' })[0] as HTMLElement);
    expect(list.getByText(/^Las reglas volverán a avisar/)).toBeVisible();
    await user.click(list.getByRole('button', { name: 'Cancelar' }));
    await user.click(list.getAllByRole('button', { name: 'Terminar' })[1] as HTMLElement);
    await user.click(list.getByRole('button', { name: 'Terminarla' }));
    expect(await screen.findByText('Excepción terminada')).toBeVisible();
    await waitFor(() => expect(list.queryByText('practicante')).toBeNull());

    await user.click(screen.getByText('Terminadas y vencidas'));
    const past = within(await screen.findByRole('list', { name: 'Terminadas y vencidas' }));
    expect(past.getByText('practicante')).toBeVisible();
    // What somebody wrote is text, whatever it looks like.
    expect(
      past.getByText('Mudanza de las bases de datos. <img src=x onerror=alert(1)>'),
    ).toBeVisible();
    expect(document.querySelector('img[src="x"]')).toBeNull();
    expect(past.queryByRole('button', { name: 'Renovar' })).toBeNull();
  });

  it('puts the noisiest rules first, and starts an exception from one of them', async () => {
    const { user } = await open();
    const noise = within(
      await screen.findByRole('list', { name: 'The rules that repeat the most' }),
    );
    const amounts = noise
      .getAllByRole('link', { name: /^[\d,]+ alerts?$/ })
      .map((link) => Number(/^[\d,]+/.exec(link.textContent)?.[0].replaceAll(',', '')));
    expect(amounts.length).toBeGreaterThan(3);
    expect(amounts).toEqual([...amounts].sort((a, b) => b - a));
    const [add] = noise.getAllByRole('button', { name: /^Add an exception for / });
    const rule = add?.textContent.replace('Add an exception for ', '') ?? '';
    await user.click(add as HTMLElement);
    const dialog = within(await screen.findByRole('dialog'));
    expect(dialog.getByText(rule)).toBeVisible();
    expect(await dialog.findByRole('checkbox', { name: /host\.name/ })).toBeVisible();
    // What the table says that repeats comes ticked (S54).
    const item = add?.closest('li');
    const often = [
      ...(item?.querySelectorAll('ul[aria-label="What is the same in more than half"] li') ?? []),
    ].map((one) => one.querySelector('.font-mono')?.textContent);
    const ticked = dialog
      .getAllByRole<HTMLInputElement>('textbox', { name: /^Value of / })
      .map(({ value }) => value);
    // All of it that its newest alert has: what is not in an event cannot be asked for.
    expect(ticked).toContain(often[0]);
    expect(often).toEqual(expect.arrayContaining(ticked));

    await user.click(dialog.getByRole('button', { name: 'Cancel' }));
    await user.selectOptions(screen.getByLabelText('Period'), 'Last 7 days');
    await waitFor(() =>
      expect(screen.getByRole('list', { name: 'The rules that repeat the most' })).toBeVisible(),
    );
  });

  it('says that there is nothing when there is nothing', async () => {
    server.use(
      http.get('/api/exceptions', () => HttpResponse.json({ items: [] })),
      http.get('/api/noise', () =>
        HttpResponse.json({ days: 30, from: '2026-11-23T00:00:00.000Z', alerts: 0, rules: [] }),
      ),
    );
    renderApp({ path: '/exceptions' });
    expect(await screen.findByText('There is no exception in force.')).toBeVisible();
    expect(
      await screen.findByText('No rule raised more than one alert in this period.'),
    ).toBeVisible();
  });
});

describe('the level of a rule', () => {
  it('can be another here, and be given back', async () => {
    const user = userEvent.setup();
    renderApp({ path: `/rules/${NOT_IN_SUDOERS}` });
    const level = await screen.findByLabelText<HTMLSelectElement>('Level of its alerts');
    expect(level).toHaveDisplayValue("Medium, its author's");
    await user.selectOptions(level, 'Critical');
    expect(await screen.findByText('Its new alerts will be of level Critical')).toBeVisible();
    expect(mockDb().rules.find((rule) => rule.id === NOT_IN_SUDOERS)).toMatchObject({
      level: 'critical',
      authorLevel: 'medium',
    });
    await waitFor(() => expect(level).toHaveDisplayValue('Critical'));
    await waitFor(() => expect(level).toBeEnabled());
    await user.selectOptions(level, "Medium, its author's");
    await waitFor(() =>
      expect(mockDb().rules.find((rule) => rule.id === NOT_IN_SUDOERS)).not.toHaveProperty(
        'authorLevel',
      ),
    );
  });
});
