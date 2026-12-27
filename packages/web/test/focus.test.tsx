/** Where the keyboard goes on from after each thing that somebody does (S61). */
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { Button } from '../src/components/ui/Button';
import { findMockCase, mockCaseOf } from '../src/features/cases/mocks';
import { mockDb } from '../src/mocks/handlers';
import { renderApp } from './render';

describe('a button', () => {
  it('has the focus while it works, and does nothing more until it ends', async () => {
    const user = userEvent.setup();
    const save = vi.fn((event: React.FormEvent) => event.preventDefault());
    const click = vi.fn();
    const button = (loading: boolean) => (
      <form onSubmit={save}>
        <input aria-label="Name" />
        <Button type="submit" loading={loading} onClick={click}>
          Save
        </Button>
      </form>
    );
    const { rerender } = render(button(false));
    await user.click(screen.getByRole('button'));
    expect(save).toHaveBeenCalledTimes(1);

    rerender(button(true));
    expect(screen.getByRole('button')).toHaveFocus();
    expect(screen.getByRole('button')).toBeEnabled();
    expect(screen.getByRole('button')).toHaveAttribute('aria-disabled', 'true');
    await user.keyboard('{Enter}');
    await user.click(screen.getByRole('button'));
    // Enter in a field is a click on the button of its form.
    await user.type(screen.getByLabelText('Name'), 'x{Enter}');
    expect(save).toHaveBeenCalledTimes(1);
    expect(click).toHaveBeenCalledTimes(1);

    rerender(button(false));
    await user.click(screen.getByRole('button'));
    expect(save).toHaveBeenCalledTimes(2);
  });

  it('keeps the focus when there is nothing more to do with it, until it is left', async () => {
    const user = userEvent.setup();
    const saved = vi.fn();
    function Saves() {
      const [same, setSame] = useState(false);
      return (
        <>
          <Button
            disabled={same}
            onClick={() => {
              saved();
              setSame(true);
            }}
          >
            Save
          </Button>
          <button type="button">Next</button>
        </>
      );
    }
    render(<Saves />);
    const save = screen.getByRole('button', { name: 'Save' });
    await user.tab();
    await user.keyboard('{Enter}');
    expect(save).toHaveFocus();
    expect(save).toHaveAttribute('aria-disabled', 'true');
    await user.keyboard('{Enter}');
    fireEvent.click(save);
    expect(saved).toHaveBeenCalledTimes(1);

    await user.tab();
    expect(screen.getByRole('button', { name: 'Next' })).toHaveFocus();
    expect(save).toBeDisabled();
    expect(save).not.toHaveAttribute('aria-disabled');
  });
});

describe('a case', () => {
  /** One that is open and that nobody has. */
  function openOne() {
    const db = mockDb();
    for (const alert of db.alerts) {
      const id = mockCaseOf(db, alert.id)?.id;
      const one = id === undefined ? undefined : findMockCase(db, id);
      if (one?.end !== null) continue;
      one.ownerId = null;
      return { path: `/cases/${one.id}` };
    }
    throw new Error('there is no open case');
  }

  it('goes back to the box of the comment, and says that it is there', async () => {
    const user = userEvent.setup();
    renderApp({ path: openOne().path, language: 'en' });
    const field = await screen.findByLabelText('Write what you found or did');
    await user.type(field, 'It was a test.');
    await user.tab();
    await user.keyboard('{Enter}');
    await waitFor(() => expect(field).toHaveFocus());
    expect(field).toHaveValue('');
    expect(screen.getByText('Comment added')).toHaveAttribute('role', 'status');
  });

  it('goes on from what took the place of what was pressed', async () => {
    const user = userEvent.setup();
    renderApp({ path: openOne().path, language: 'en' });
    const take = 'I take it';
    const own = await screen.findByRole('button', { name: take });
    const work = screen.getByRole('region', { name: 'What to do now' });
    await user.click(own);
    await waitFor(() => expect(within(work).queryByRole('button', { name: take })).toBeNull());
    const box = work.querySelector('[tabindex="-1"]');
    expect(box).toHaveFocus();
    // The next one after it is the first thing of the same panel.
    await user.tab();
    expect(within(work).getByRole('combobox', { name: 'Who has it' })).toHaveFocus();

    await user.selectOptions(screen.getByLabelText('How did it end?'), 'true_positive');
    await user.type(screen.getByLabelText('What happened, and what was done'), 'It was changed.');
    await user.click(within(work).getByRole('button', { name: 'Close the case' }));
    expect(await within(work).findByRole('button', { name: 'Open it again' })).toBeVisible();
    expect(box).toHaveFocus();
    await user.keyboard('{Tab}{Enter}');
    expect(await within(work).findByRole('button', { name: 'Close the case' })).toBeVisible();
    expect(box).toHaveFocus();
  });
});

describe('another page', () => {
  it('begins at itself when what opened it is gone', async () => {
    const user = userEvent.setup();
    const alert = mockDb().alerts.find((one) => one.status === 'new' && one.host === 'bastion-01');
    renderApp({ path: `/alerts/${alert?.id}`, language: 'en' });
    await user.click(await screen.findByRole('button', { name: 'Open a case' }));
    const dialog = within(await screen.findByRole('dialog', { name: 'Open a case' }));
    await user.click(dialog.getByRole('button', { name: /^Open with/ }));
    expect(await screen.findByText(/^Case \d+ is open$/)).toBeVisible();
    await waitFor(() => expect(screen.getByRole('main')).toHaveFocus());
  });

  it('leaves the focus in the menu, which is still there', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/', language: 'en' });
    const [rules] = await screen.findAllByRole('link', { name: 'Rules' });
    await user.click(rules!);
    expect(await screen.findByRole('heading', { level: 1, name: 'Rules' })).toBeVisible();
    expect(rules).toHaveFocus();
  });
});
