/** Tasks of a case, and actions that a person approves (S36). */
import {
  actionListSchema,
  caseDetailSchema,
  type CaseDetail,
  type CaseTask,
} from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http } from 'msw';
import { describe, expect, it } from 'vitest';
import { MOCK_ACCOUNT_OF, MOCK_USERNAME } from '../src/features/auth/account-mocks';
import { MOCK_OFFICE, mockCaseOf } from '../src/features/cases/mocks';
import { groupsOf, inTurn, namesIn, progressOf } from '../src/features/response/groups';
import { firstActions } from '../src/features/response/mock-actions';
import { setMockActionTest, setMockActions } from '../src/features/response/mocks';
import { mockDb } from '../src/mocks/handlers';
import { problem } from '../src/mocks/respond';
import { violations } from './axe';
import { renderApp } from './render';
import { server } from './setup';

const INTRUDER = '203.0.113.77';
/** An action is on its way for a moment, and the page asks for it every three seconds. */
const SENT = { timeout: 7_000 };

function openCase(): string {
  const db = mockDb();
  for (const { id } of db.alerts) {
    const found = mockCaseOf(db, id);
    if (found?.state === 'open') return found.id;
  }
  throw new Error('there is no open case');
}
async function read(id: string): Promise<CaseDetail> {
  return caseDetailSchema.parse(await (await fetch(`/api/cases/${id}`)).json());
}
const send = (path: string, body: object, method = 'POST') =>
  fetch(`/api/${path}`, { method, body: JSON.stringify(body) });

/** A new case, with an alert of a rule of somebody, or with none. */
async function newCase(license?: 'DRL-1.1' | 'MIT'): Promise<{ id: string; rule: string }> {
  const alert = mockDb().alerts.find((one) => one.status === 'new' && one.license === license);
  if (license !== undefined && alert === undefined) throw new Error(`no new alert of ${license}`);
  const alertIds = alert === undefined ? [] : [alert.id];
  const res = await send('cases', { title: 'Something odd', alertIds });
  const { case: found } = caseDetailSchema.parse(await res.json());
  return { id: found.id, rule: alert?.ruleTitle ?? '' };
}
/** The rules of SigmaHQ have a guide in the mock, and those of Ámbar have none. */
const caseWithGuide = () => newCase('DRL-1.1');

const region = (name: string | RegExp) => screen.findByRole('region', { name });
const timeline = () => screen.findByRole('list', { name: 'What happened and what was done' });

describe('the tasks of a case', () => {
  it('are written, done, and said how they ended', async () => {
    const id = openCase();
    const user = userEvent.setup();
    renderApp({ path: `/cases/${id}`, language: 'en' });
    const tasks = await region('Tasks');
    expect(tasks).toHaveTextContent('1 of 2 done');
    const done = within(tasks).getByRole('checkbox', { name: /Change the keys of deploy/ });
    expect(done).toBeChecked();
    expect(tasks).toHaveTextContent('It had one on six servers. All of them are new.');

    const field = within(tasks).getByLabelText('Something to do');
    await user.type(field, 'Copy the disk{Enter}');
    const added = await within(tasks).findByRole('checkbox', { name: 'Copy the disk' });
    expect(field).toHaveValue('');
    expect(tasks).toHaveTextContent('1 of 3 done');
    await user.click(added);
    await waitFor(() => expect(tasks).toHaveTextContent('2 of 3 done'));
    expect(within(tasks).getByRole('checkbox', { name: 'Copy the disk' })).toBeChecked();

    const other = 'Look for the same address in the other servers, a week back';
    await user.click(within(tasks).getByRole('button', { name: `Say how “${other}” ended` }));
    await user.type(within(tasks).getByLabelText('What you found or did'), 'There is one only.');
    await user.click(within(tasks).getByRole('button', { name: 'It is not needed' }));
    expect(await within(tasks).findByText(/^Not needed, says admin/)).toBeInTheDocument();
    expect(tasks).toHaveTextContent('There is one only.');
    // One that is not needed is not one that is left.
    expect(tasks).toHaveTextContent('2 of 2 done');
    await user.click(within(tasks).getByRole('button', { name: 'It is needed after all' }));
    expect(await within(tasks).findByRole('checkbox', { name: other })).not.toBeChecked();

    const said = await timeline();
    expect(said).toHaveTextContent('admin added a taskCopy the disk');
    expect(said).toHaveTextContent('admin did a taskCopy the disk');
    expect(said).toHaveTextContent(`admin left a task: it is not needed${other}There is one only.`);
    expect(said).toHaveTextContent(`admin opened a task again${other}`);
  });

  it('come from the guides of its rules, when somebody chooses them', async () => {
    const { id, rule } = await caseWithGuide();
    const user = userEvent.setup();
    renderApp({ path: `/cases/${id}`, language: 'en' });
    const tasks = await region('Tasks');
    expect(tasks).toHaveTextContent('Nobody has said what there is to do.');
    await user.click(within(tasks).getByRole('button', { name: 'Steps of the guides' }));
    const drawer = await screen.findByRole('dialog', { name: 'Steps of the guides' });
    const triage = await within(drawer).findByRole('group', { name: 'To find out what happened' });
    // They are of the rule, and were written with AI.
    expect(within(drawer).getByRole('heading', { level: 3, name: new RegExp(rule) })).toBeVisible();
    expect(drawer).toHaveTextContent('They were written with AI, from each rule.');
    expect(within(drawer).getByRole('button', { name: 'Add the tasks' })).toBeDisabled();
    await user.click(within(triage).getByRole('checkbox', { name: 'Choose all' }));
    const steps = within(triage).getAllByRole('checkbox').slice(1);
    expect(steps.every((step) => (step as HTMLInputElement).checked)).toBe(true);
    await user.click(steps[0] ?? drawer);
    await user.click(
      within(drawer).getByRole('button', { name: new RegExp(`^Add ${steps.length - 1} task`) }),
    );

    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    const guide = await within(tasks).findByRole('region', { name: `Guide of ${rule}` });
    expect(within(guide).getAllByRole('checkbox')).toHaveLength(steps.length - 1);
    expect(guide).toHaveTextContent('Written with AI from the rule.');
    expect(await timeline()).toHaveTextContent(/admin added (a task|\d+ tasks)/);

    // The next time they are said to be tasks, and cannot be brought again.
    await user.click(within(tasks).getByRole('button', { name: 'Steps of the guides' }));
    const again = await screen.findByRole('dialog', { name: 'Steps of the guides' });
    await waitFor(() =>
      expect(within(again).getAllByText('It is a task already')).toHaveLength(steps.length - 1),
    );
    expect(
      within(again)
        .getAllByRole('checkbox')
        .filter((box) => (box as HTMLInputElement).disabled),
    ).toHaveLength(steps.length - 1);
  });

  it('say so when no rule of the case has a guide', async () => {
    const { id } = await newCase('MIT');
    const user = userEvent.setup();
    renderApp({ path: `/cases/${id}`, language: 'es' });
    await user.click(await screen.findByRole('button', { name: 'Pasos de las guías' }));
    expect(
      await screen.findByText(/Las reglas de este caso no tienen guía\. Escribe tú/),
    ).toBeInTheDocument();
  });

  it('are said when somebody closes the case, which they do not hold', async () => {
    const id = openCase();
    const user = userEvent.setup();
    renderApp({ path: `/cases/${id}`, language: 'en' });
    await user.selectOptions(await screen.findByLabelText('How did it end?'), 'true_positive');
    expect(screen.getByText('There is still 1 task to do. It stays as it is.')).toBeInTheDocument();
    await user.type(screen.getByLabelText('What happened, and what was done'), 'It ended.');
    await user.click(screen.getByRole('button', { name: 'Close the case' }));
    const tasks = await region('Tasks');
    await waitFor(() =>
      expect(within(tasks).queryByLabelText('Something to do')).not.toBeInTheDocument(),
    );
    expect(
      within(tasks)
        .getAllByRole('checkbox')
        .every((box) => box.hasAttribute('disabled')),
    ).toBe(true);
    // What nobody had approved is not going to be.
    const { runs, entries } = await read(id);
    expect(runs).toMatchObject([{ state: 'rejected', decidedBy: MOCK_USERNAME }]);
    expect(entries.at(-1)?.action?.kind).toBe('closed');
  });

  it('are read by whoever only looks', async () => {
    renderApp({ path: `/cases/${openCase()}`, language: 'en', role: 'viewer' });
    const tasks = await region('Tasks');
    expect(within(tasks).queryByRole('button')).toBeNull();
    for (const box of within(tasks).getAllByRole('checkbox')) expect(box).toBeDisabled();
  });

  it('say why one was not taken', async () => {
    const id = openCase();
    const user = userEvent.setup();
    server.use(
      http.post(`/api/cases/${id}/tasks`, () =>
        problem(409, 'Conflict', 'The case cannot be changed so', [
          { path: 'too-many-tasks', message: 'at most 200' },
        ]),
      ),
      http.patch(`/api/cases/${id}/tasks/:task`, () =>
        problem(409, 'Conflict', 'The case cannot be changed so', [
          { path: 'closed', message: 'it is closed' },
        ]),
      ),
    );
    renderApp({ path: `/cases/${id}`, language: 'en' });
    const tasks = await region('Tasks');
    await user.type(within(tasks).getByLabelText('Something to do'), 'One more{Enter}');
    expect(await within(tasks).findByRole('alert')).toHaveTextContent(
      'A case can have 200 tasks at most.',
    );
    // What somebody wrote is still there.
    expect(within(tasks).getByLabelText('Something to do')).toHaveValue('One more');
    await user.click(within(tasks).getByRole('checkbox', { name: /Look for the same address/ }));
    expect(await screen.findByText(/Somebody closed the case meanwhile/)).toBeInTheDocument();
    expect(within(tasks).getByRole('checkbox', { name: /Look for the same/ })).not.toBeChecked();
  });
});

describe('the actions of a case', () => {
  const actionsOf = () => region('Actions');

  it('are approved by somebody who sees all that is sent, and then are done', async () => {
    const id = openCase();
    const user = userEvent.setup();
    renderApp({ path: `/cases/${id}`, language: 'en' });
    const actions = await actionsOf();
    expect(actions).toHaveTextContent('1 to approve');
    expect(within(actions).getByRole('heading', { level: 3 })).toHaveTextContent(
      `Block an address ${INTRUDER}`,
    );
    expect(actions).toHaveTextContent('Waits for approval');
    expect(actions).toHaveTextContent('The firewall drops what comes from it for a day');
    expect(actions).toHaveTextContent('It guessed the password of deploy');
    expect(actions).toHaveTextContent(`${MOCK_ACCOUNT_OF.analyst} asks for it`);
    expect(actions).toHaveTextContent('It is asked of firewall.example.org as soon as somebody');
    // What Ámbar knows of the address, so that nobody blocks their own router.
    expect(actions).toHaveTextContent('Netherlands');

    await user.click(within(actions).getByRole('button', { name: 'Approve' }));
    expect(await within(actions).findByText('On its way')).toBeInTheDocument();
    expect(within(actions).queryByRole('button', { name: 'Approve' })).toBeNull();
    expect(await within(actions).findByText('Done', {}, SENT)).toBeInTheDocument();
    expect(actions).toHaveTextContent('admin approved it');
    const said = await timeline();
    expect(said).toHaveTextContent(`admin approved “Block an address” for ${INTRUDER}`);
    expect(said).toHaveTextContent(`“Block an address” was done for ${INTRUDER}`);
  }, 15_000);

  it('are not done when somebody says no, with a reason or without', async () => {
    const id = openCase();
    const user = userEvent.setup();
    renderApp({ path: `/cases/${id}`, language: 'es' });
    const actions = await region('Acciones');
    await user.click(within(actions).getByRole('button', { name: 'Rechazar' }));
    await user.type(within(actions).getByLabelText('Por qué no'), 'Es de un cliente.');
    await user.click(within(actions).getByRole('button', { name: 'Rechazar' }));
    expect(await within(actions).findByText('Rechazada')).toBeInTheDocument();
    expect(actions).toHaveTextContent('Es de un cliente.');
    expect(actions).toHaveTextContent('admin dijo que no');
    expect(within(actions).queryByRole('button')).toBeNull();
    expect((await read(id)).runs).toMatchObject([{ state: 'rejected', note: 'Es de un cliente.' }]);
  });

  it('are asked for one target of the case, and by whoever asks only taken back', async () => {
    const id = openCase();
    const user = userEvent.setup();
    renderApp({ path: `/cases/${id}`, language: 'en' });
    await user.click(await screen.findByRole('button', { name: 'Ask for an action' }));
    const drawer = await screen.findByRole('dialog', { name: 'Ask for an action' });
    expect(drawer).toHaveTextContent('Nothing is done until somebody approves it.');
    await user.selectOptions(
      within(drawer).getByLabelText('What has to be done'),
      'Disable a user',
    );
    expect(drawer).toHaveTextContent('Closes the account in the directory');
    expect(drawer).toHaveTextContent('Somebody else has to approve it.');
    // Those that the alerts of the case name, and another one.
    const target = within(drawer).getByLabelText('To which user');
    expect(target).toHaveValue('deploy');
    await user.click(within(drawer).getByRole('button', { name: 'Ask for it' }));
    expect(within(drawer).getByRole('alert')).toHaveTextContent('Say why it has to be done.');
    await user.type(within(drawer).getByLabelText('Why'), 'Somebody else has its password.');
    await user.click(within(drawer).getByRole('button', { name: 'Ask for it' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());

    const actions = await actionsOf();
    await waitFor(() => expect(actions).toHaveTextContent('2 to approve'));
    const own = within(actions)
      .getAllByRole('listitem')
      .find((item) => item.textContent.includes('Disable a user'));
    if (own === undefined) throw new Error('it is not in the case');
    expect(own).toHaveTextContent('Somebody else has to approve it.');
    expect(within(own).queryByRole('button', { name: 'Approve' })).toBeNull();
    await user.click(within(own).getByRole('button', { name: 'Take it back' }));
    await waitFor(() => expect(actions).toHaveTextContent('1 to approve'));
    expect(actions).toHaveTextContent('Rejected');
  });

  it('take an address that is one, also of no alert of the case', async () => {
    const id = openCase();
    const user = userEvent.setup();
    renderApp({ path: `/cases/${id}`, language: 'en' });
    await user.click(await screen.findByRole('button', { name: 'Ask for an action' }));
    const drawer = await screen.findByRole('dialog', { name: 'Ask for an action' });
    await user.selectOptions(within(drawer).getByLabelText('To which address'), 'Another one…');
    await user.type(within(drawer).getByLabelText('Why'), 'It is of the same people.');
    const which = within(drawer).getByLabelText('Which one');
    await user.type(which, '198.51.100.0/24');
    await user.click(within(drawer).getByRole('button', { name: 'Ask for it' }));
    expect(within(drawer).getByRole('alert')).toHaveTextContent(
      'Write one address, such as 203.0.113.7.',
    );
    await user.clear(which);
    await user.type(which, '198.51.100.7');
    await user.click(within(drawer).getByRole('button', { name: 'Ask for it' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    const actions = await actionsOf();
    await waitFor(() => expect(actions).toHaveTextContent('198.51.100.7'));
    expect(actions).toHaveTextContent('not in the alerts of this case');
  });

  it('say when it would leave out the ones who look after this', async () => {
    const id = openCase();
    const user = userEvent.setup();
    renderApp({ path: `/cases/${id}`, language: 'es' });
    await user.click(await screen.findByRole('button', { name: 'Pedir una acción' }));
    const drawer = await screen.findByRole('dialog', { name: 'Pedir una acción' });
    await user.selectOptions(within(drawer).getByLabelText('A qué dirección'), 'Otro…');
    await user.type(within(drawer).getByLabelText('Por qué'), 'Hace muchas peticiones.');
    await user.type(within(drawer).getByLabelText('Cuál'), MOCK_OFFICE);
    await user.click(within(drawer).getByRole('button', { name: 'Pedirla' }));
    const warning = await screen.findByText(
      /^2 personas de tu equipo entran a Ámbar desde esta dirección, la última vez .+\. Si la bloqueas/,
    );
    const item = warning.closest('li')!;
    expect(item).toHaveTextContent(MOCK_OFFICE);
    // Once it is decided there is nothing to warn of.
    await user.click(within(item).getAllByRole('button').at(-1)!);
    await waitFor(() => expect(screen.queryByText(/entran a Ámbar desde/)).toBeNull());
  });

  it('are approved by whoever asks where the action says so', async () => {
    const [block] = firstActions();
    if (block === undefined) throw new Error('there are no actions');
    setMockActions([{ ...block, approvers: 'anyone' }]);
    // One that somebody opened after a phone call: there is no name to choose, and no guide.
    const { id } = await newCase();
    const user = userEvent.setup();
    renderApp({ path: `/cases/${id}`, language: 'en' });
    await user.click(await screen.findByRole('button', { name: 'Ask for an action' }));
    expect(screen.queryByRole('button', { name: 'Steps of the guides' })).toBeNull();
    const drawer = await screen.findByRole('dialog', { name: 'Ask for an action' });
    expect(drawer).toHaveTextContent('You can approve it yourself, or anybody else.');
    await user.type(within(drawer).getByLabelText('To which address'), '198.51.100.7');
    await user.type(within(drawer).getByLabelText('Why'), 'I am alone.');
    await user.click(within(drawer).getByRole('button', { name: 'Ask for it' }));
    const actions = await actionsOf();
    await user.click(await within(actions).findByRole('button', { name: 'Approve' }));
    expect(await within(actions).findByText('On its way')).toBeInTheDocument();
  });

  it('say why the server did not take what somebody decided', async () => {
    const id = openCase();
    const user = userEvent.setup();
    server.use(
      http.post(`/api/cases/${id}/runs/:run/approve`, () =>
        problem(409, 'Conflict', 'The case cannot be changed so', [
          { path: 'action-changed', message: 'the action changed after it was asked for' },
        ]),
      ),
    );
    renderApp({ path: `/cases/${id}`, language: 'en' });
    await user.click(await screen.findByRole('button', { name: 'Approve' }));
    expect(
      await screen.findByText(/Somebody changed the action after it was asked for/),
    ).toBeInTheDocument();
    expect(await actionsOf()).toHaveTextContent('Waits for approval');
  });

  it('are read by whoever only looks, and nobody asks when there is none', async () => {
    const id = openCase();
    const viewer = renderApp({ path: `/cases/${id}`, language: 'en', role: 'viewer' });
    const actions = await actionsOf();
    expect(actions).toHaveTextContent('Waits for approval');
    expect(within(actions).queryByRole('button')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Ask for an action' })).toBeNull();
    viewer.unmount();

    setMockActions(firstActions().map((action) => ({ ...action, enabled: false })));
    renderApp({ path: `/cases/${id}`, language: 'en' });
    await actionsOf();
    expect(screen.queryByRole('button', { name: 'Ask for an action' })).toBeNull();
  });

  it('that wait are said in the list of cases, and go in its report', async () => {
    const id = openCase();
    const list = renderApp({ path: '/cases', language: 'en' });
    expect(await screen.findByText('1 action to approve')).toBeInTheDocument();
    list.unmount();
    renderApp({ path: `/cases/${id}/report`, language: 'en' });
    const paper = await screen.findByRole('article');
    expect(paper).toHaveTextContent(
      `${MOCK_ACCOUNT_OF.analyst} asked for “Block an address” for ${INTRUDER}`,
    );
    expect(paper).toHaveTextContent('It guessed the password of deploy');
  });
});

describe('the page of actions', () => {
  const list = async () => actionListSchema.parse(await (await fetch('/api/actions')).json()).items;

  it('says what each one does, to what, who approves it and how it went', async () => {
    renderApp({ path: '/actions', language: 'es' });
    const table = await screen.findByRole('table', { name: 'Acciones' });
    const row = within(table).getByRole('row', { name: /Block an address/ });
    expect(row).toHaveTextContent('Una dirección');
    expect(row).toHaveTextContent('Otra persona');
    expect(row).toHaveTextContent('Hecha');
    expect(row).toHaveTextContent('Encendida');
    expect(within(table).getByRole('row', { name: /Disable a user/ })).toHaveTextContent('Ninguna');
  });

  it('adds one, whose key is shown once, and sends it a test', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/actions', language: 'en' });
    await user.click(await screen.findByRole('button', { name: 'Add an action' }));
    const form = await screen.findByRole('dialog', { name: 'What can be asked for?' });
    await user.click(within(form).getByRole('button', { name: 'Add it' }));
    expect(within(form).getByRole('alert')).toHaveTextContent('Give it a name.');
    await user.type(within(form).getByLabelText('Name'), 'Isolate a host');
    await user.selectOptions(within(form).getByLabelText('What is it done to?'), 'A host');
    await user.selectOptions(
      within(form).getByLabelText('Who can approve it?'),
      'Anybody, also whoever asks',
    );
    await user.type(within(form).getByLabelText('Address of your program'), 'http://edr.example');
    await user.click(within(form).getByRole('button', { name: 'Add it' }));
    expect(within(form).getByRole('alert')).toHaveTextContent('Write an address that begins with');
    await user.clear(within(form).getByLabelText('Address of your program'));
    await user.type(
      within(form).getByLabelText('Address of your program'),
      'https://edr.example.org/isolate',
    );
    await user.click(within(form).getByRole('button', { name: 'Add it' }));

    const drawer = await screen.findByRole('dialog', { name: 'Isolate a host' });
    expect(within(drawer).getByLabelText('The key of its signatures')).toHaveTextContent(/^whsec_/);
    await user.click(within(drawer).getByRole('button', { name: 'I have it' }));
    expect(within(drawer).queryByLabelText('The key of its signatures')).toBeNull();
    await user.click(within(drawer).getByText('What your program gets'));
    const body = within(drawer).getByLabelText('Example of the body');
    expect(JSON.parse(body.textContent)).toMatchObject({
      type: 'action.run',
      data: { action: 'Isolate a host', target: { kind: 'host' } },
    });

    await user.click(within(drawer).getByRole('button', { name: 'Send a test' }));
    expect(await within(drawer).findByRole('status')).toHaveTextContent('took the test');
    setMockActionTest({ code: 'not_allowed', status: 401, at: new Date().toISOString() });
    await user.click(within(drawer).getByRole('button', { name: 'Send a test' }));
    expect(await within(drawer).findByRole('alert')).toHaveTextContent(
      'edr.example.org does not let Ámbar ask for anything. It answered 401.',
    );
    await user.click(within(drawer).getByRole('button', { name: 'Turn it off' }));
    expect(await within(drawer).findByText(/^It is off/)).toBeInTheDocument();
    expect(await list()).toContainEqual(
      expect.objectContaining({ name: 'Isolate a host', enabled: false, approvers: 'anyone' }),
    );
  });

  it('changes one, or says why not, and deletes it', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/actions', language: 'en' });
    await user.click(await screen.findByRole('row', { name: /Block an address/ }));
    const drawer = await screen.findByRole('dialog', { name: 'Block an address' });
    const save = within(drawer).getByRole('button', { name: 'Save' });
    expect(save).toBeDisabled();
    expect(drawer).toHaveTextContent('There is one, which is not shown.');
    const name = within(drawer).getByLabelText('Name');
    await user.clear(name);
    await user.type(name, 'disable a user');
    await user.click(save);
    expect(await within(drawer).findByRole('alert')).toHaveTextContent(
      'There is another action with that name.',
    );
    await user.clear(name);
    await user.type(name, 'Block for a week');
    await user.click(within(drawer).getByRole('button', { name: 'Save' }));
    const changed = await screen.findByRole('dialog', { name: 'Block for a week' });
    expect(await screen.findByText('Action saved')).toBeInTheDocument();

    await user.click(within(changed).getByRole('button', { name: 'Delete' }));
    expect(within(changed).getByRole('alert')).toHaveTextContent('Nobody can ask for it any more.');
    await user.click(within(changed).getByRole('button', { name: 'Delete it' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect((await list()).map((action) => action.name)).toEqual(['Disable a user']);
  });

  it('is read by the others, without what they cannot do', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/actions', language: 'en', role: 'analyst' });
    await user.click(await screen.findByRole('row', { name: /Block an address/ }));
    const drawer = await screen.findByRole('dialog', { name: 'Block an address' });
    expect(drawer).toHaveTextContent('Somebody else');
    expect(within(drawer).queryByRole('textbox')).toBeNull();
    expect(within(drawer).queryByRole('button', { name: 'Send a test' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Add an action' })).toBeNull();
  });

  it('says what one is when there is none', async () => {
    setMockActions([]);
    renderApp({ path: '/actions', language: 'en' });
    expect(await screen.findByText('There are no actions yet')).toBeInTheDocument();
    expect(screen.getByText(/nothing is done until a person approves it/)).toBeInTheDocument();
  });
});

describe('for everybody', () => {
  it.each(['en', 'es'] as const)('has no accessibility violations (%s)', async (language) => {
    const { id } = await caseWithGuide();
    const user = userEvent.setup();
    const first = renderApp({ path: `/cases/${openCase()}`, language });
    await region(language === 'en' ? 'Tasks' : 'Tareas');
    expect(await violations()).toEqual([]);
    await user.click(
      screen.getByRole('button', { name: language === 'en' ? 'Ask for an action' : /Pedir una/ }),
    );
    await screen.findByRole('dialog');
    expect(await violations()).toEqual([]);
    first.unmount();

    const second = renderApp({ path: `/cases/${id}`, language });
    const guides = language === 'en' ? 'Steps of the guides' : 'Pasos de las guías';
    await user.click(await screen.findByRole('button', { name: guides }));
    const drawer = await screen.findByRole('dialog');
    await within(drawer).findAllByRole('checkbox');
    expect(await violations()).toEqual([]);
    second.unmount();

    renderApp({ path: '/actions', language });
    await user.click(await screen.findByRole('row', { name: /Block an address/ }));
    await screen.findByRole('dialog');
    expect(await violations()).toEqual([]);
  });
});

describe('the order of what a case has', () => {
  const task = (text: string, more: Partial<CaseTask> = {}): CaseTask => ({
    id: crypto.randomUUID(),
    text,
    state: 'open',
    guide: null,
    addedAt: '2026-12-24T10:00:00Z',
    addedBy: 'ana',
    endedAt: null,
    endedBy: null,
    note: null,
    ...more,
  });
  const of = (ruleId: string, part: 'triage' | 'response') => ({
    guide: { ruleId, title: ruleId, part },
  });

  it('puts what people wrote first, and in a guide finding out before ending it', () => {
    const tasks = [
      task('end', of('b', 'response')),
      task('own'),
      task('find', of('b', 'triage')),
      task('other', of('a', 'response')),
      task('own too'),
    ];
    const read = groupsOf(tasks).map(({ guide, parts }) => [
      guide?.ruleId ?? null,
      parts.map(({ part, tasks: own }) => [part, own.map(({ text }) => text)]),
    ]);
    expect(read).toEqual([
      [null, [[null, ['own', 'own too']]]],
      [
        'b',
        [
          ['triage', ['find']],
          ['response', ['end']],
        ],
      ],
      ['a', [['response', ['other']]]],
    ]);
    expect(groupsOf([])).toEqual([]);
  });

  it('counts the ones that are needed', () => {
    const tasks = [task('a', { state: 'done' }), task('b', { state: 'skipped' }), task('c')];
    expect(progressOf(tasks)).toEqual({ done: 1, total: 2 });
    expect(progressOf([])).toEqual({ done: 0, total: 0 });
  });

  it('puts the actions that wait before the others, the one that waits longest first', async () => {
    const [run] = (await read(openCase())).runs;
    if (run === undefined) throw new Error('the case has no action');
    const as = (id: string, state: typeof run.state) => ({ ...run, id, state });
    // As the server gives them, the last one first.
    const runs = [as('4', 'done'), as('3', 'waiting'), as('2', 'rejected'), as('1', 'waiting')];
    expect(inTurn(runs).map(({ id }) => id)).toEqual(['1', '3', '4', '2']);
  });

  it('names those of more alerts first, and no account that every machine has', () => {
    const [alert] = mockDb().alerts;
    if (alert === undefined) throw new Error('there are no alerts');
    const about = (users: string[], host: string | null = null) => ({
      ...alert,
      host,
      entities: { ips: ['198.51.100.7'], users, hosts: [] },
    });
    const alerts = [about(['root', 'ana']), about(['luis'], 'web-01'), about(['luis', 'luis'])];
    expect(namesIn(alerts, 'user')).toEqual(['luis', 'ana']);
    expect(namesIn(alerts, 'host')).toEqual(['web-01']);
    expect(namesIn(alerts, 'address')).toEqual(['198.51.100.7']);
    expect(namesIn([], 'address')).toEqual([]);
  });
});
