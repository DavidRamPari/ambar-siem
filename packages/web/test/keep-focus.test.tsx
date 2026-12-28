import { act, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { mockDb } from '../src/mocks/handlers';
import { renderApp } from './render';

/** Lets the observer of the page say what it saw. */
const settle = () => act(() => Promise.resolve());

describe('the focus when what had it is gone (S71)', () => {
  it('stays in the panel where an alert was acknowledged', async () => {
    const user = userEvent.setup();
    const alert = mockDb().alerts.find(({ status }) => status === 'new');
    renderApp({ path: `/alerts/${alert?.id ?? ''}`, language: 'en' });
    const next = await screen.findByRole('region', { name: 'What to do next' });
    const button = await within(next).findByRole('button', { name: 'Acknowledge' });
    button.focus();
    await user.keyboard('{Enter}');
    await within(next).findByRole('button', { name: 'Save' });
    expect(button).not.toBeInTheDocument();
    expect(next).toHaveFocus();

    // It is no stop of the Tab key once the focus goes on, and the next one is inside.
    await user.tab();
    expect(next).toContainElement(document.activeElement as HTMLElement);
    expect(next).not.toHaveAttribute('tabindex');
  });

  it('stays in a drawer, which goes on hearing the keys', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/hosts', language: 'en' });
    await user.click(await screen.findByRole('button', { name: 'Add a host' }));
    const drawer = await screen.findByRole('dialog');
    // Something of the drawer that takes the focus and leaves.
    const passing = document.createElement('button');
    drawer.append(passing);
    passing.focus();
    passing.remove();
    expect(document.body).toHaveFocus();
    await settle();
    expect(drawer).toHaveFocus();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('stays on what was chosen when a machine to add becomes a firewall', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/hosts', language: 'en' });
    await user.click(await screen.findByRole('button', { name: 'Add a host' }));
    const drawer = within(await screen.findByRole('dialog'));
    const firewall = drawer.getByRole('button', { name: 'Firewall or other' });
    await user.click(firewall);
    expect(drawer.getByLabelText('Address that it sends from')).toBeInTheDocument();
    expect(firewall).toHaveFocus();
  });

  it('goes to nobody when nothing around it is left, and is not taken from who has it', async () => {
    renderApp({ path: '/hosts', language: 'en' });
    const add = await screen.findByRole('button', { name: 'Add a host' });
    const outside = document.createElement('button');
    document.body.append(outside);
    outside.focus();
    outside.remove();
    await settle();
    expect(document.body).toHaveFocus();

    const passing = document.createElement('button');
    screen.getByRole('main').append(passing);
    passing.focus();
    add.focus();
    passing.remove();
    await settle();
    expect(add).toHaveFocus();
  });
});
