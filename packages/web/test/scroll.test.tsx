/** Where a page opens: another one at its top, and the same one, filtered, where it was. */
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { currentSearch, renderApp } from './render';

const scrolledTo = vi.fn();
beforeEach(() => vi.spyOn(window, 'scrollTo').mockImplementation(scrolledTo));
afterEach(() => {
  vi.restoreAllMocks();
  scrolledTo.mockClear();
  window.scrollY = 0;
});

describe('the scroll of a page', () => {
  it('is at the top of another page, and where it was when one goes back', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/rules', language: 'en' });
    const rule = await screen.findByRole('row', { name: /SSH brute force from a single source/ });
    window.scrollY = 700;
    scrolledTo.mockClear();
    await user.click(rule);
    await screen.findByRole('heading', { name: 'SSH brute force from a single source', level: 1 });
    expect(router.state.location.pathname).toMatch(/^\/rules\/.+/);
    expect(scrolledTo.mock.calls).toEqual([[0, 0]]);

    window.scrollY = 0;
    scrolledTo.mockClear();
    await act(() => router.navigate(-1));
    await screen.findByRole('table', { name: 'Detection rules' });
    expect(scrolledTo.mock.calls).toEqual([[0, 700]]);
  });

  it('stays when a filter changes', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/rules', language: 'en' });
    await screen.findByRole('table', { name: 'Detection rules' });
    scrolledTo.mockClear();
    await user.selectOptions(screen.getByLabelText('Support'), 'false');
    await waitFor(() => expect(currentSearch(router).get('supported')).toBe('false'));
    expect(scrolledTo).not.toHaveBeenCalled();
  });
});
