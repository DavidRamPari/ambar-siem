/** A page that breaks, or whose file is gone after an update, says what to do. */
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createMemoryRouter, RouterProvider, type RouteObject } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { loadPage, PageFileMissing } from '../src/app/page-files';
import { PageError } from '../src/app/PageError';
import { Providers } from '../src/app/providers';
import { createQueryClient } from '../src/app/query-client';
import { routes } from '../src/app/routes';
import { createI18n } from '../src/i18n';
import { renderApp } from './render';

const { HOSTILE } = vi.hoisted(() => ({ HOSTILE: '<img src=x onerror=alert(1)> is not a host' }));
vi.mock('../src/pages/RulesPage', () => ({
  default: () => {
    throw new Error(HOSTILE);
  },
}));

const GONE = new TypeError('Failed to fetch dynamically imported module: /assets/RulesPage-1.js');

beforeEach(() => {
  // React and the router write every error down; here they are expected.
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});
afterEach(() => {
  vi.restoreAllMocks();
  window.sessionStorage.clear();
});

describe('a page that breaks', () => {
  it('gives its place to what to do, and the rest of the dashboard still works', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/rules', language: 'en' });
    const alert = await screen.findByRole('alert');
    expect(within(alert).getByRole('heading', { name: 'This page failed' })).toBeVisible();
    expect(document.title).toBe('This page failed · Ámbar');
    // The message is text, whatever it says.
    expect(within(alert).getByLabelText('Error message')).toHaveTextContent(HOSTILE);
    expect(document.querySelector('img[src="x"]')).toBeNull();

    const [events] = screen.getAllByRole('link', { name: 'Events' });
    if (!events) throw new Error('the menu is gone');
    await user.click(events);
    expect(await screen.findByRole('heading', { name: 'Events', level: 1 })).toBeVisible();
    expect(screen.queryByText('This page failed')).not.toBeInTheDocument();
  });

  it('has a way out wherever it is', () => {
    const uncovered = (route: RouteObject, covered: boolean): string[] => {
      const own = covered || route.errorElement !== undefined;
      if (route.children === undefined) return own ? [] : [route.path ?? '(index)'];
      // The frame has to stay, so what covers it does not count for the pages inside.
      return route.children.flatMap((child) =>
        uncovered(child, route.element === undefined && own),
      );
    };
    expect(routes.flatMap((route) => uncovered(route, false))).toEqual([]);
  });

  it('says so in another way when its file did not arrive, and loads again when asked', async () => {
    const user = userEvent.setup();
    const reload = vi.fn();
    const Broken = () => {
      throw new PageFileMissing(GONE);
    };
    const router = createMemoryRouter([
      { path: '/', element: <Broken />, errorElement: <PageError reload={reload} /> },
    ]);
    render(
      <Providers i18n={createI18n('es')} queryClient={createQueryClient()}>
        <RouterProvider router={router} />
      </Providers>,
    );
    const title = { name: 'Esta página no se pudo cargar' };
    expect(await screen.findByRole('heading', title)).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Volver a cargar' }));
    expect(reload).toHaveBeenCalledTimes(1);
  });
});

describe('the file of a page', () => {
  const gone = () => Promise.reject<never>(GONE);

  it('is given when it is there', async () => {
    const reload = vi.fn();
    await expect(loadPage(() => Promise.resolve('page'), reload)).resolves.toBe('page');
    expect(reload).not.toHaveBeenCalled();
  });

  it('is asked for with a new tab once, and then it is an error', async () => {
    const reload = vi.fn();
    const settled = vi.fn();
    void loadPage(gone, reload).then(settled, settled);
    await vi.waitFor(() => expect(reload).toHaveBeenCalledTimes(1), 20_000);
    await expect(loadPage(gone, reload)).rejects.toThrow(PageFileMissing);
    await expect(loadPage(gone, reload)).rejects.toThrow(GONE.message);
    expect(reload).toHaveBeenCalledTimes(1);
    // The first never answers: the tab is on its way out.
    expect(settled).not.toHaveBeenCalled();
  });

  it('is asked for again at the next update', async () => {
    const reload = vi.fn();
    void loadPage(gone, reload);
    await vi.waitFor(() => expect(reload).toHaveBeenCalledTimes(1), 20_000);
    vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 61_000);
    void loadPage(gone, reload);
    await vi.waitFor(() => expect(reload).toHaveBeenCalledTimes(2), 20_000);
  });

  it('never loads the tab without end when nothing can be remembered', async () => {
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new DOMException('blocked', 'SecurityError');
    });
    const reload = vi.fn();
    await expect(loadPage(gone, reload)).rejects.toThrow(PageFileMissing);
    expect(reload).not.toHaveBeenCalled();
  });
});
