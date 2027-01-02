/** Cases in the dashboard (S33). */
import { alertSchema, caseDetailSchema, type CaseDetail } from '@centinela/shared';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { HttpResponse, http } from 'msw';
import { describe, expect, it } from 'vitest';
import { MOCK_ACCOUNT_OF, MOCK_USERNAME } from '../src/features/auth/account-mocks';
import { titleFor } from '../src/features/cases/links';
import { findMockCase, mockCaseOf, write } from '../src/features/cases/mocks';
import { inOrder, rowsOf } from '../src/features/cases/steps';
import { mockDb } from '../src/mocks/handlers';
import { problem } from '../src/mocks/respond';
import { violations } from './axe';
import { createFakeLiveSource } from './live-fake';
import { currentSearch, renderApp } from './render';
import { server } from './setup';
import { phoneWindow, wideWindow } from './viewport';

/** The case that is open when the mock begins, and one of its alerts. */
function openOne() {
  const db = mockDb();
  for (const alert of db.alerts) {
    const found = mockCaseOf(db, alert.id);
    if (found?.state === 'open') return { ...found, path: `/cases/${found.id}`, alert };
  }
  throw new Error('there is no open case');
}

/** The case as the API has it, without the dashboard. */
async function ask(id: string, what = '', body?: object): Promise<CaseDetail> {
  const res = await fetch(`/api/cases/${id}${what}`, {
    ...(body && { method: 'POST', body: JSON.stringify(body) }),
  });
  return caseDetailSchema.parse(await res.json());
}

/** A new alert of a host with others, so that something is near it. */
function newAlert(host = 'bastion-01') {
  const alert = mockDb().alerts.find((one) => one.status === 'new' && one.host === host);
  if (alert === undefined) throw new Error(`no new alert of ${host}`);
  return alert;
}

const timeline = (name = 'What happened and what was done') => screen.findByRole('list', { name });

describe('the list of cases', () => {
  it('has the open ones, with who has them and how long they take', async () => {
    const { id, title } = openOne();
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/cases', language: 'en' });
    const table = await screen.findByRole('table', { name: 'Cases' });
    const row = within(table).getByRole('row', { name: new RegExp(title) });
    expect(row).toHaveTextContent('Ana Torres');
    expect(within(table).getAllByRole('row')).toHaveLength(2); // Its header, and the case.
    const times = screen.getByLabelText('How many there are, and how long they take');
    expect(times).toHaveTextContent(/open\s*1/);
    expect(times).toHaveTextContent(/without an owner\s*0/);
    expect(times).toHaveTextContent('until it is closed');
    expect(screen.getByText(/for half of the cases of the last 30 days/)).toBeInTheDocument();

    await user.click(row);
    expect(router.state.location.pathname).toBe(`/cases/${id}`);
    expect(await screen.findByRole('heading', { level: 1, name: title })).toBeInTheDocument();
  });

  it('is looked through by state, by who has them and by words', async () => {
    const { title } = openOne();
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/cases', language: 'en' });
    expect(await screen.findByText(title)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Closed' }));
    expect(await screen.findByText('Something is trying every page of web-02')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText(title)).toBeNull());
    await user.click(screen.getByRole('button', { name: 'All' }));
    expect(await screen.findByText(title)).toBeInTheDocument();

    const search = screen.getByRole('searchbox', { name: 'Search by title or number' });
    await user.type(search, 'every page{Enter}');
    await waitFor(() => expect(screen.queryByText(title)).toBeNull());
    expect(currentSearch(router).get('q')).toBe('every page');
    // Emptied, it asks for all of them again.
    await user.clear(screen.getByRole('searchbox', { name: 'Search by title or number' }));
    expect(await screen.findByText(title)).toBeInTheDocument();
    expect(currentSearch(router).get('q')).toBeNull();

    await user.selectOptions(screen.getByLabelText('Who has it'), 'Without an owner');
    expect(await screen.findByText('No case is like that')).toBeInTheDocument();
  });

  it('says what a case is for when there is none', async () => {
    const { id } = openOne();
    renderApp({ path: '/overview', language: 'en' });
    await ask(id, '/close', { resolution: 'benign', summary: 'Nothing.' });
    renderApp({ path: '/cases', language: 'en' });
    expect(await screen.findByText('There are no open cases')).toBeInTheDocument();
    expect(screen.getByText(/Open one from an alert/)).toBeInTheDocument();
  });

  it('is of cards on a phone', async () => {
    const { number, title } = openOne();
    const restore = phoneWindow();
    try {
      renderApp({ path: '/cases', language: 'es' });
      const card = await screen.findByRole('button', { name: new RegExp(title) });
      expect(card).toHaveTextContent(`Caso ${number}: ${title}`);
      expect(card).toHaveTextContent('Abierto');
      expect(card).toHaveTextContent('Ana Torres');
    } finally {
      restore();
    }
  });
});

describe('one case', () => {
  it('has what happened and what was done, the first thing first', async () => {
    const { path, id } = openOne();
    renderApp({ path, language: 'en' });
    const list = await timeline();
    const { alerts, entries } = await ask(id);
    const items = within(list).getAllByRole('listitem');
    expect(items.length).toBeGreaterThan(entries.length);
    const times = items.flatMap((item) => {
      const time = item.querySelector('time');
      return time ? [Date.parse(time.dateTime)] : [];
    });
    expect(times).toEqual(times.toSorted((a, b) => a - b));
    for (const { ruleTitle } of alerts.slice(0, 5)) {
      expect(within(list).getAllByRole('link', { name: ruleTitle }).length).toBeGreaterThan(0);
    }
    expect(list).toHaveTextContent(`${MOCK_USERNAME} opened the case with`);
    expect(list).toHaveTextContent(`${MOCK_USERNAME} gave it to ${MOCK_ACCOUNT_OF.analyst}`);
    expect(list).toHaveTextContent('I called whoever uses deploy');
  });

  it('takes what somebody writes as text, whatever it is', async () => {
    const { path, id } = openOne();
    const user = userEvent.setup();
    renderApp({ path, language: 'en' });
    const list = await timeline();
    const add = screen.getByRole('button', { name: 'Add to the case' });
    expect(add).toBeDisabled();
    const field = screen.getByLabelText('Write what you found or did');
    await user.click(field);
    await user.paste('<img src=x onerror=alert(1)>\nThe second line.');
    await user.click(add);
    await waitFor(() => expect(list).toHaveTextContent('<img src=x onerror=alert(1)>'));
    expect(list.querySelector('img')).toBeNull();
    expect(field).toHaveValue('');
    expect((await ask(id)).entries.at(-1)).toMatchObject({
      by: MOCK_USERNAME,
      action: { kind: 'comment', text: '<img src=x onerror=alert(1)>\nThe second line.' },
    });
  });

  it('says what a program did with the key of somebody (S41)', async () => {
    const { path, id } = openOne();
    const detail = await ask(id);
    const [first, ...rest] = detail.entries;
    const entries = [{ ...first, key: '<b>Ticketing</b>' }, ...rest];
    server.use(http.get(`/api/cases/${id}`, () => HttpResponse.json({ ...detail, entries })));
    renderApp({ path, language: 'en' });
    const said = await within(await timeline()).findAllByText(/^with the key/);
    expect(said.map((one) => one.textContent)).toEqual(['with the key <b>Ticketing</b>']);
  });

  it('goes from one person to another', async () => {
    const { path, id } = openOne();
    const user = userEvent.setup();
    renderApp({ path, language: 'en' });
    const list = await timeline();
    await user.click(screen.getByRole('button', { name: 'I take it' }));
    await waitFor(() => expect(list).toHaveTextContent(`${MOCK_USERNAME} has it now`));
    expect(screen.queryByRole('button', { name: 'I take it' })).toBeNull();

    const owner = screen.getByLabelText('Who has it');
    // Who can only look, or cannot come in any more, cannot have one.
    const names = within(owner)
      .getAllByRole('option')
      .map((option) => option.textContent);
    expect(names).toContain('Ana Torres');
    expect(names.join()).not.toMatch(/Luis Vega|night\.shift/);
    await user.selectOptions(owner, 'Nobody yet');
    await waitFor(() =>
      expect(list).toHaveTextContent(`${MOCK_USERNAME} left it without an owner`),
    );
    expect((await ask(id)).case.owner).toBeNull();
  });

  it('is called as somebody says', async () => {
    const { path } = openOne();
    const user = userEvent.setup();
    renderApp({ path, language: 'en' });
    await user.click(await screen.findByRole('button', { name: 'Change the title' }));
    const field = screen.getByLabelText('What is it about?');
    expect(field).toHaveFocus();
    await user.clear(field);
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
    await user.type(field, 'A stolen key{Enter}');
    expect(
      await screen.findByRole('heading', { level: 1, name: 'A stolen key' }),
    ).toBeInTheDocument();
    expect(await timeline()).toHaveTextContent('changed the title to “A stolen key”');
  });

  it('brings alerts that could go with it, and lets them go', async () => {
    const { path, id } = openOne();
    const user = userEvent.setup();
    renderApp({ path, language: 'en' });
    await timeline();
    const before = await ask(id);
    const [first] = before.near;
    if (first === undefined) throw new Error('nothing is near the case');
    const near = screen.getByRole('list', { name: 'Could go with it' });
    // Some of them, and the rest when somebody asks.
    expect(before.near.length).toBeGreaterThan(7);
    expect(within(near).getAllByRole('listitem')).toHaveLength(6);
    await user.click(
      screen.getByRole('button', { name: `Show ${before.near.length - 6} more alerts` }),
    );
    expect(within(near).getAllByRole('listitem')).toHaveLength(before.near.length);
    expect(screen.getByRole('button', { name: 'Bring them' })).toBeDisabled();
    const [box] = within(near).getAllByRole('checkbox', { name: `Choose ${first.ruleTitle}` });
    if (box === undefined) throw new Error('no box');
    await user.click(box);
    await user.click(screen.getByRole('button', { name: 'Bring 1 alert' }));
    await waitFor(async () =>
      expect(await timeline()).toHaveTextContent(`${MOCK_USERNAME} brought 1 alert`),
    );
    expect(mockDb().alerts.find((alert) => alert.id === first.id)?.status).not.toBe('new');
    expect((await ask(id)).case.alerts).toBe(before.case.alerts + 1);

    const out = screen.getAllByRole('button', {
      name: `Take “${first.ruleTitle}” out of the case`,
    });
    expect(out.length).toBeGreaterThan(0);
    for (const button of out.slice(0, 1)) await user.click(button);
    await waitFor(async () =>
      expect(await timeline()).toHaveTextContent(`${MOCK_USERNAME} took 1 alert out`),
    );
  });

  it('ends with how it ended and what was done, and can begin again', async () => {
    const { path, id, number, alert } = openOne();
    const user = userEvent.setup();
    renderApp({ path, language: 'en' });
    const list = await timeline();
    const close = screen.getByRole('button', { name: 'Close the case' });
    await user.click(close);
    expect(await screen.findByRole('alert')).toHaveTextContent('Say how it ended');
    await user.selectOptions(screen.getByLabelText('How did it end?'), 'true_positive');
    await user.click(close);
    expect(screen.getByRole('alert')).toHaveTextContent('Say how it ended');
    await user.type(
      screen.getByLabelText('What happened, and what was done'),
      'A stolen password. It was changed.',
    );
    await user.click(close);
    expect(await screen.findByText(`Case ${number} is closed`)).toBeInTheDocument();
    await waitFor(() =>
      expect(list).toHaveTextContent(`${MOCK_USERNAME} closed it: True positive`),
    );
    expect(mockDb().alerts.find((one) => one.id === alert.id)).toMatchObject({
      status: 'closed',
      resolution: 'true_positive',
    });
    // Nothing is brought to a case that is closed, but what was learned can be written.
    expect(screen.queryByRole('list', { name: 'Could go with it' })).toBeNull();
    expect(screen.queryByRole('button', { name: /out of the case$/ })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Change the title' })).toBeNull();
    expect(screen.getByLabelText('Write what you found or did')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Open it again' }));
    await waitFor(() => expect(list).toHaveTextContent(`${MOCK_USERNAME} opened it again`));
    expect((await ask(id)).case.state).toBe('open');
  });

  it('stays open while there is something in it that whoever closes it has not read (S55)', async () => {
    const { path, id, number } = openOne();
    const live = createFakeLiveSource();
    const user = userEvent.setup();
    renderApp({ path, language: 'en', liveSource: live.source });
    const list = await timeline();
    act(() => live.open());
    await user.selectOptions(screen.getByLabelText('How did it end?'), 'benign');
    await user.type(screen.getByLabelText('What happened, and what was done'), 'A test.');

    // Somebody writes in it meanwhile. It is on the page, further down than who is writing.
    const found = findMockCase(mockDb(), id);
    if (found === undefined) throw new Error('no case');
    write(found, { kind: 'comment', text: 'Wait, there is another machine.' }, 'lucia');
    act(() => live.emit('case.changed', JSON.stringify({ id })));
    await waitFor(() => expect(list).toHaveTextContent('there is another machine'));

    const close = screen.getByRole('button', { name: 'Close the case' });
    await user.click(close);
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Somebody did something in the case after you began to write.',
    );
    expect((await ask(id)).case.state).toBe('open');
    // What was written is still there, and the second time it is closed.
    await user.click(close);
    expect(await screen.findByText(`Case ${number} is closed`)).toBeInTheDocument();
  });

  it('says when somebody closed it meanwhile', async () => {
    const { path, id } = openOne();
    const user = userEvent.setup();
    renderApp({ path, language: 'en' });
    await timeline();
    await ask(id, '/close', { resolution: 'benign', summary: 'Nothing.' });
    await user.click(screen.getByRole('button', { name: 'I take it' }));
    expect(
      await screen.findByText('Somebody closed the case meanwhile. Open it again first.'),
    ).toBeInTheDocument();
  });

  it('shows at once what the others do in it', async () => {
    const { path, id } = openOne();
    const live = createFakeLiveSource();
    renderApp({ path, language: 'en', liveSource: live.source });
    const list = await timeline();
    act(() => live.open());
    await ask(id, '/comments', { text: 'From another desk.' });
    expect(list).not.toHaveTextContent('From another desk.');
    act(() => live.emit('case.changed', JSON.stringify({ id })));
    await waitFor(() => expect(list).toHaveTextContent('From another desk.'));
  });

  it('is only looked at by whoever can only look', async () => {
    const { path } = openOne();
    const { unmount } = renderApp({ path, language: 'en', role: 'viewer' });
    await timeline();
    expect(screen.getByText('Ana Torres')).toBeInTheDocument();
    expect(screen.getByText(/Your account can only look/)).toBeInTheDocument();
    expect(within(screen.getByRole('main')).queryAllByRole('button')).toEqual([]);
    expect(within(screen.getByRole('main')).queryAllByRole('textbox')).toEqual([]);
    unmount();
    renderApp({ path: '/cases', language: 'en', role: 'viewer' });
    await screen.findByRole('table', { name: 'Cases' });
    expect(screen.queryByRole('button', { name: 'Open a case' })).toBeNull();
  });

  it.each([
    ['one that is not there', '/cases/01930f6e-8a4b-7c2d-9e1f-00000000dead'],
    ['something else', '/cases/first'],
  ])('says so for %s', async (_what, path) => {
    renderApp({ path, language: 'en' });
    expect(await screen.findByText('There is no such case')).toBeInTheDocument();
  });
});

describe('opening a case', () => {
  it('begins with an alert, and with those that somebody chooses among what is near', async () => {
    const alert = newAlert();
    const user = userEvent.setup();
    const { router } = renderApp({ path: `/alerts/${alert.id}`, language: 'en' });
    await user.click(await screen.findByRole('button', { name: 'Open a case' }));
    const dialog = await screen.findByRole('dialog', { name: 'Open a case' });
    const field = within(dialog).getByLabelText('What is it about?');
    expect(field).toHaveValue(titleFor([alert]));
    const near = await within(dialog).findByRole('list', { name: 'Could go with it' });
    // Nothing is chosen by itself: that two alerts share a host says little.
    const boxes = within(near).getAllByRole('checkbox');
    for (const box of boxes) expect(box).not.toBeChecked();
    expect(await violations()).toEqual([]);
    expect(within(dialog).getByRole('button', { name: 'Open with 1 alert' })).toBeInTheDocument();
    // All of them are seen before all of them are chosen.
    const all = within(dialog).getByRole('checkbox', { name: /^All \d+$/ });
    await user.click(all);
    const chosen = within(near).getAllByRole('checkbox');
    expect(chosen.length).toBeGreaterThan(boxes.length);
    for (const box of chosen) expect(box).toBeChecked();
    const [none] = chosen;
    if (none === undefined) throw new Error('no box');
    await user.click(none);
    expect(all).toBePartiallyChecked();
    await user.clear(field);
    await user.click(within(dialog).getByRole('button', { name: /^Open with \d+ alerts$/ }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Write what the case is');
    await user.type(field, 'Somebody is in the bastion');
    await user.click(within(dialog).getByRole('button', { name: /^Open with \d+ alerts$/ }));

    expect(
      await screen.findByRole('heading', { level: 1, name: 'Somebody is in the bastion' }),
    ).toBeInTheDocument();
    expect(await screen.findByText('Case 3 is open')).toBeInTheDocument();
    const found = await ask(router.state.location.pathname.split('/').at(-1) ?? '');
    expect(found.case).toMatchObject({
      alerts: chosen.length, // All but one, and the one that it began with.
      owner: { username: MOCK_USERNAME },
    });
    // Somebody has them now.
    expect(found.alerts.filter(({ status }) => status === 'new')).toEqual([]);
    // Its alert says where it is.
    await act(() => router.navigate(`/alerts/${alert.id}`));
    expect(await screen.findByText('In case 3')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Somebody is in the bastion' })).toHaveAttribute(
      'href',
      `/cases/${found.case.id}`,
    );
  });

  it('is not needed for an alert about the same as a case that there is', async () => {
    const { id, number } = openOne();
    const { near } = await ask(id);
    const [alert] = near;
    if (alert === undefined) throw new Error('nothing is near the case');
    const user = userEvent.setup();
    renderApp({ path: `/alerts/${alert.id}`, language: 'en' });
    await user.click(await screen.findByRole('button', { name: `Add it to case ${number}` }));
    expect(await screen.findByText(`It is in case ${number} now`)).toBeInTheDocument();
    expect(await screen.findByText(`In case ${number}`)).toBeInTheDocument();
    expect((await ask(id)).alerts.map((one) => one.id)).toContain(alert.id);
  });

  it('begins with those that were ticked in the list of alerts', async () => {
    const restore = wideWindow();
    try {
      const user = userEvent.setup();
      renderApp({ path: '/alerts?range=30d&status=new', language: 'en' });
      const table = await screen.findByRole('table', { name: 'Alerts, newest first' });
      const [, first, second] = await within(table).findAllByRole('checkbox');
      if (!first || !second) throw new Error('too few alerts');
      await user.click(first);
      await user.click(second);
      await user.click(screen.getByRole('button', { name: 'Put in a case' }));
      const dialog = await screen.findByRole('dialog', { name: 'Put in a case' });
      // In a new one, unless they say that it is one of those that are open.
      expect(within(dialog).getByRole('button', { name: 'A new one' })).toHaveAttribute(
        'aria-pressed',
        'true',
      );
      expect(dialog).toHaveTextContent('With these 2 alerts');
      expect(within(dialog).queryByText('Could go with it')).toBeNull();
      await user.selectOptions(within(dialog).getByLabelText('Who has it'), 'Ana Torres');
      await user.click(within(dialog).getByRole('button', { name: 'Open with 2 alerts' }));
      expect(await timeline()).toHaveTextContent(`${MOCK_USERNAME} opened the case with 2 alerts`);
      expect(screen.getByLabelText('Who has it')).toHaveDisplayValue('Ana Torres');
    } finally {
      restore();
    }
  });

  it('is not needed when they go with one that is open', async () => {
    const { id, number, title } = openOne();
    const restore = wideWindow();
    try {
      const user = userEvent.setup();
      renderApp({ path: '/alerts?range=30d&status=new', language: 'en' });
      const table = await screen.findByRole('table', { name: 'Alerts, newest first' });
      const [, first, second] = await within(table).findAllByRole('checkbox');
      if (!first || !second) throw new Error('too few alerts');
      await user.click(first);
      await user.click(second);
      const before = (await ask(id)).case.alerts;
      await user.click(screen.getByRole('button', { name: 'Put in a case' }));
      const dialog = await screen.findByRole('dialog', { name: 'Put in a case' });
      await user.click(await within(dialog).findByRole('button', { name: 'An open one' }));
      const open = within(dialog).getByRole('list', { name: 'Open cases' });
      expect(open).toHaveTextContent(`Case ${number}: ${title}`);
      expect(await violations()).toEqual([]);
      await user.click(within(open).getByRole('button', { name: `Add to case ${number}` }));
      expect(await screen.findByText(`The 2 alerts are in case ${number} now`)).toBeInTheDocument();
      expect(screen.queryByRole('dialog')).toBeNull();
      expect((await ask(id)).case.alerts).toBe(before + 2);
      // Whoever goes on with the list begins with none ticked.
      expect(screen.queryByRole('button', { name: 'Put in a case' })).toBeNull();
    } finally {
      restore();
    }
  });

  it('begins without alerts, for what somebody was told', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/cases', language: 'es' });
    await user.click(await screen.findByRole('button', { name: 'Abrir un caso' }));
    const dialog = await screen.findByRole('dialog', { name: 'Abrir un caso' });
    await user.type(within(dialog).getByLabelText('¿De qué se trata?'), 'Un correo raro');
    await user.click(within(dialog).getByRole('button', { name: 'Abrir el caso' }));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Un correo raro' }),
    ).toBeInTheDocument();
    expect(screen.getByText('Al momento')).toBeInTheDocument();

    // The alerts are looked for from it, by the name of somebody or of something (S54).
    expect(screen.getByRole('heading', { name: 'Este caso no tiene alertas' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Buscar alertas' }));
    const bring = await screen.findByRole('dialog', { name: 'Traer alertas' });
    const list = await within(bring).findByRole('list', { name: 'Traer alertas' });
    expect(within(list).getAllByRole('listitem').length).toBeGreaterThan(1);
    expect(await violations()).toEqual([]);
    const field = within(bring).getByRole('searchbox', { name: 'Host, usuario o dirección' });
    await user.type(field, 'nobody-is-called-so{Enter}');
    expect(await within(bring).findByRole('status')).toHaveTextContent(
      'Ninguna alerta abierta fuera de un caso nombra «nobody-is-called-so».',
    );
    await user.clear(field);
    await user.type(field, 'bastion{Enter}');
    const found = await within(bring).findByRole('list', { name: 'Traer alertas' });
    await waitFor(() => {
      for (const item of within(found).getAllByRole('listitem')) {
        expect(item).toHaveTextContent('bastion');
      }
    });
    expect(within(bring).getByRole('button', { name: 'Traerlas' })).toBeDisabled();
    const [box] = within(found).getAllByRole('checkbox');
    if (box === undefined) throw new Error('no alert');
    await user.click(box);
    await user.click(within(bring).getByRole('button', { name: 'Traer 1 alerta' }));
    expect(await screen.findByText('La alerta ya está en el caso')).toBeInTheDocument();
    expect(await timeline('Qué pasó y qué se hizo')).toHaveTextContent('trajo 1 alerta');
  });

  it('that was a mistake ends as one, and only when it has no alerts', async () => {
    const { path } = openOne();
    const user = userEvent.setup();
    const { router } = renderApp({ path, language: 'en' });
    await timeline();
    const ways = () =>
      within(screen.getByLabelText('How did it end?'))
        .getAllByRole('option')
        .map(({ textContent }) => textContent);
    const mistake = 'By mistake: there was another one, or it was not needed';
    expect(ways()).not.toContain(mistake);
    await act(() => router.navigate('/cases'));
    await user.click(await screen.findByRole('button', { name: 'Open a case' }));
    const dialog = await screen.findByRole('dialog', { name: 'Open a case' });
    await user.type(within(dialog).getByLabelText('What is it about?'), 'The same again');
    await user.click(within(dialog).getByRole('button', { name: 'Open the case' }));
    await screen.findByRole('heading', { level: 1, name: 'The same again' });
    await user.selectOptions(screen.getByLabelText('How did it end?'), mistake);
    await user.type(screen.getByLabelText('What happened, and what was done'), 'See case 2.');
    await user.click(screen.getByRole('button', { name: 'Close the case' }));
    await waitFor(async () =>
      expect(await timeline()).toHaveTextContent(`${MOCK_USERNAME} closed it: Opened by mistake`),
    );
  });

  it('says in which case some of them are already', async () => {
    const alert = newAlert();
    const user = userEvent.setup();
    server.use(
      http.post('/api/cases', () =>
        problem(409, 'Conflict', undefined, [{ path: 'in-other-case', message: '4, 7' }]),
      ),
    );
    renderApp({ path: `/alerts/${alert.id}`, language: 'en' });
    await user.click(await screen.findByRole('button', { name: 'Open a case' }));
    const dialog = await screen.findByRole('dialog', { name: 'Open a case' });
    await user.click(await within(dialog).findByRole('button', { name: 'Open with 1 alert' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(
      'Some of those alerts are in another case already (4, 7).',
    );
  });

  // The guide asks for that order, and the page of the alert is left for the one of the case: the
  // note and the answer were lost, and nothing said so (S92).
  describe('from an alert of which something is written and not saved', () => {
    const says = { resolution: 'true_positive', note: 'Somebody from outside got in' } as const;

    async function writeOf(alert: { id: string }) {
      const user = userEvent.setup();
      renderApp({ path: `/alerts/${alert.id}`, language: 'en' });
      await user.selectOptions(await screen.findByLabelText('What it is'), says.resolution);
      await user.type(screen.getByLabelText('Note'), says.note);
      return user;
    }
    async function openFrom(user: ReturnType<typeof userEvent.setup>) {
      await user.click(screen.getByRole('button', { name: 'Open a case' }));
      const dialog = await screen.findByRole('dialog', { name: 'Open a case' });
      await user.click(await within(dialog).findByRole('button', { name: 'Open with 1 alert' }));
    }

    it('saves it with the alert, and then opens', async () => {
      const alert = newAlert();
      await openFrom(await writeOf(alert));
      await waitFor(() => expect(mockCaseOf(mockDb(), alert.id)).not.toBeNull());
      expect(alert).toMatchObject({ status: 'acknowledged', ...says });
    });

    it('saves it too when the alert goes to a case that there is', async () => {
      const alert = newAlert();
      const user = await writeOf(alert);
      const [add] = await screen.findAllByRole('button', { name: /^Add it to case / });
      if (add === undefined) throw new Error('no case is near');
      await user.click(add);
      await waitFor(() => expect(mockCaseOf(mockDb(), alert.id)).not.toBeNull());
      expect(alert).toMatchObject({ status: 'acknowledged', ...says });
    });

    it('does not open when it could not be saved, and it is still there', async () => {
      const alert = newAlert();
      server.use(http.patch('/api/alerts/:id', () => problem(500, 'Internal Server Error')));
      await openFrom(await writeOf(alert));
      expect(await screen.findAllByText('The alert could not be updated.')).not.toHaveLength(0);
      expect(mockCaseOf(mockDb(), alert.id)).toBeNull();
      expect(screen.getByLabelText('Note')).toHaveValue(says.note);
      expect(screen.getByLabelText('What it is')).toHaveValue(says.resolution);
    });
  });

  it('is not offered for an alert that is closed', async () => {
    const closed = mockDb().alerts.find(
      ({ id, status }) => status === 'closed' && mockCaseOf(mockDb(), id) === null,
    );
    renderApp({ path: `/alerts/${closed?.id}`, language: 'en' });
    await screen.findByRole('heading', { level: 1 });
    await waitFor(() => expect(document.querySelector('[aria-busy="true"]')).toBeNull());
    expect(screen.queryByRole('button', { name: 'Open a case' })).toBeNull();
  });
});

describe('the parts of it', () => {
  const at = (minute: number) => new Date(Date.UTC(2026, 11, 24, 10, minute)).toISOString();
  const base = () => alertSchema.parse(mockDb().alerts[0]);
  const alertAt = (minute: number) => ({
    ...base(),
    id: crypto.randomUUID(),
    firstSeen: at(minute),
  });
  const entryAt = (minute: number, by: string) => ({
    id: crypto.randomUUID(),
    at: at(minute),
    by,
    action: { kind: 'reopened' as const },
  });

  it('puts alerts and entries in the order in which they happened', () => {
    const [a, b, c, d] = [alertAt(1), alertAt(2), alertAt(5), alertAt(9)];
    // Two entries of the same moment stay as they come.
    const [first, second, third] = [entryAt(5, 'one'), entryAt(5, 'two'), entryAt(7, 'three')];
    const steps = inOrder([d, b, a, c], [first, second, third]).map((step) =>
      step.kind === 'entry' ? step.entry.by : step.alerts.map(({ id }) => id),
    );
    expect(steps).toEqual([[a.id, b.id, c.id], 'one', 'two', 'three', [d.id]]);
    expect(inOrder([], [])).toEqual([]);
    expect(inOrder([a], [])).toEqual([{ kind: 'alerts', alerts: [a] }]);
  });

  it('shows some of many alerts in a row, and all of those that somebody opened', () => {
    const many = [1, 2, 3, 4, 5, 6, 7, 8].map(alertAt);
    const entry = entryAt(20, 'one');
    const rows = (alerts: typeof many, opened: string[] = []) =>
      rowsOf(inOrder(alerts, [entry]), new Set(opened)).map((row) =>
        row.kind === 'more' ? `${row.count} more` : row.at,
      );
    const [first, ...others] = many;
    if (!first) throw new Error('no alerts');
    expect(rows(many)).toEqual([...many.slice(0, 5).map((a) => a.firstSeen), '3 more', entry.at]);
    expect(rows(many, [first.id])).toEqual([...many.map((a) => a.firstSeen), entry.at]);
    // Never a button for one more.
    expect(rows(others.slice(0, 6))).toHaveLength(7);
  });

  it('calls a case as the highest of its alerts, and says the host if it is one', () => {
    const low = { ...base(), level: 'low' as const, ruleTitle: 'Low', host: 'web-01' };
    const high = { ...base(), level: 'high' as const, ruleTitle: 'High\u202e', host: 'web-01' };
    expect(titleFor([low, high])).toBe('High  (web-01)');
    expect(titleFor([low, { ...high, host: 'db-01' }])).toBe('High ');
    expect(titleFor([{ ...low, host: null }])).toBe('Low');
    expect(titleFor([{ ...low, ruleTitle: 'x'.repeat(400) }])).toHaveLength(200);
    expect(titleFor([])).toBe('');
  });
});
