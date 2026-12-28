/** The keys of programs in the dashboard (S41): one's own, and those of everybody. */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { MOCK_PASSWORD, MOCK_WRONG_CODE } from '../src/features/auth/account-mocks';
import { audit } from '../src/features/auth/mocks';
import { violations } from './axe';
import { renderApp } from './render';

type User = ReturnType<typeof userEvent.setup>;

const keysTable = () => screen.findByRole('table', { name: 'Keys for programs' });
const rowOf = async (name: string) => {
  const cell = await within(await keysTable()).findByText(name);
  const row = cell.closest('tr');
  if (row === null) throw new Error(`no row for ${name}`);
  return within(row);
};

async function openForm(user: User) {
  await user.click(await screen.findByRole('button', { name: 'New key' }));
  return within(await screen.findByRole('dialog', { name: 'A new key' }));
}

describe('the keys of one’s own programs', () => {
  it('are made with the password again, and shown once', async () => {
    const user = userEvent.setup();
    const { container } = renderApp({ path: '/account', language: 'en' });
    const form = await openForm(user);
    // A program that only reads is what is offered first.
    expect(form.getByRole('radio', { name: 'Read' })).toBeChecked();
    expect(form.getByLabelText('How long it lasts')).toHaveValue('90');
    await user.click(form.getByRole('button', { name: 'Make the key' }));
    expect(form.getByRole('alert')).toHaveTextContent('Fill in everything first.');

    await user.type(form.getByLabelText('What it is for'), '<b>Backup</b> check');
    await user.click(form.getByRole('radio', { name: 'Read and change' }));
    await user.selectOptions(form.getByLabelText('How long it lasts'), '365 days');
    await user.type(form.getByLabelText('Your password'), 'not this one');
    await user.click(form.getByRole('button', { name: 'Make the key' }));
    expect(await form.findByText('That is not your password.')).toBeVisible();
    await user.clear(form.getByLabelText('Your password'));
    await user.type(form.getByLabelText('Your password'), MOCK_PASSWORD);
    expect(await violations()).toEqual([]);
    await user.click(form.getByRole('button', { name: 'Make the key' }));

    expect(await screen.findByText('The key "<b>Backup</b> check" is ready')).toBeVisible();
    const secret = screen.getByLabelText('New key').textContent;
    expect(secret).toMatch(/^amb_mock\w{39}$/);
    // The example does not have it: it would end in the history of a terminal.
    expect(screen.getByLabelText('How a program uses it:')).toHaveTextContent(
      'curl -H "Authorization: Bearer $AMBAR_KEY" http://localhost:3000/api/alerts',
    );
    const row = await rowOf('<b>Backup</b> check');
    expect(row.getByText('Read and change')).toBeVisible();
    expect(row.getByText('Never')).toBeInTheDocument();
    expect(row.getByText(/^Until /)).toBeVisible();

    await user.click(screen.getByRole('button', { name: 'I have copied it' }));
    expect(screen.queryByLabelText('New key')).not.toBeInTheDocument();
    expect(container.innerHTML).not.toContain(secret);
  });

  it('say why they ended, and are ended with a second click', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/account', language: 'en' });
    expect((await rowOf('First try')).getByText('Its days are over')).toBeVisible();
    const row = await rowOf('Weekly report');
    await user.click(row.getByRole('button', { name: 'End it: the key "Weekly report"' }));
    await user.click(row.getByRole('button', { name: 'Yes, end it: the key "Weekly report"' }));
    await waitFor(async () =>
      expect((await rowOf('Weekly report')).getByText('Ended')).toBeVisible(),
    );
    expect(screen.queryByRole('button', { name: /^End it/ })).not.toBeInTheDocument();
  });

  it('ask for a code of whoever has the second factor', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/account', language: 'en', role: 'analyst' });
    const form = await openForm(user);
    await user.type(form.getByLabelText('What it is for'), 'Tickets');
    await user.type(form.getByLabelText('Your password'), MOCK_PASSWORD);
    const code = form.getByLabelText('Code from the app, or a recovery code');
    await user.type(code, MOCK_WRONG_CODE);
    await user.click(form.getByRole('button', { name: 'Make the key' }));
    expect(await form.findByText(/^That code is not right/)).toBeVisible();
    await user.clear(code);
    await user.type(code, '123456');
    await user.click(form.getByRole('button', { name: 'Make the key' }));
    expect(await screen.findByLabelText('New key')).toBeVisible();
  });

  it('do no more than their account', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/account', language: 'en', role: 'viewer' });
    expect(await screen.findByText('None of your programs has a key')).toBeVisible();
    const form = await openForm(user);
    expect(
      form.getAllByRole('radio').map((radio) => radio.getAttribute('aria-labelledby')),
    ).toEqual([expect.stringMatching(/viewer$/)]);
  });

  it('end with another password, and the page says so before', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/account', language: 'en', role: 'analyst' });
    expect(await screen.findByText(/^With another password your keys/)).toBeVisible();
    await user.type(screen.getByLabelText('Current password'), MOCK_PASSWORD);
    await user.type(screen.getByLabelText('New password'), 'a cat on the roof');
    await user.type(screen.getByLabelText('New password, once more'), 'a cat on the roof');
    await user.click(screen.getByRole('button', { name: 'Change password' }));
    expect(
      await (await rowOf('Ticketing')).findByText('Ended with the change of password'),
    ).toBeVisible();
    expect(screen.queryByText(/^With another password your keys/)).not.toBeInTheDocument();
  });

  it('are in Spanish too', async () => {
    renderApp({ path: '/account', language: 'es' });
    const table = await screen.findByRole('table', { name: 'Claves para programas' });
    expect(within(table).getByText('Ya pasaron sus días')).toBeVisible();
    expect(within(table).getByText(/^Hasta el /)).toBeVisible();
  });
});

describe('the keys of everybody', () => {
  it('say whose each one is, and an administrator ends any', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/security', language: 'en' });
    const row = await rowOf('Ticketing');
    expect(row.getByText('ana.torres')).toBeVisible();
    await user.click(row.getByRole('button', { name: 'End it: the key "Ticketing"' }));
    await user.click(row.getByRole('button', { name: 'Yes, end it: the key "Ticketing"' }));
    await waitFor(async () => expect((await rowOf('Ticketing')).getByText('Ended')).toBeVisible());
    const log = await screen.findByRole('table', { name: 'Audit log' });
    expect(await within(log).findByText('Key for a program ended')).toBeVisible();
  });

  it('are named in the audit log beside whose they are', async () => {
    audit({
      actor: 'ana.torres',
      action: 'alert.triage',
      target: null,
      details: { status: 'closed', key: '<img src=x>' },
    });
    renderApp({ path: '/security', language: 'en' });
    const log = await screen.findByRole('table', { name: 'Audit log' });
    expect(await within(log).findByText('with the key <img src=x>')).toBeVisible();
    expect(within(log).getByText('status=closed')).toBeInTheDocument();
  });
});
