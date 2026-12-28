/** What there is to do after installing it, on the Overview (S43). */
import type { Status } from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { beforeEach, describe, expect, it } from 'vitest';
import { mockNothingYet, mockStatus } from '../src/features/health/mocks';
import { mockDb } from '../src/mocks/handlers';
import { violations } from './axe';
import { renderApp } from './render';
import { server } from './setup';

const steps = async (name = 'First steps') => within(await screen.findByRole('region', { name }));

describe('an installation to which nothing has arrived', () => {
  beforeEach(mockNothingYet);

  it('says what to do, and not that there are no alerts', async () => {
    renderApp({ language: 'en' });
    const list = await steps();
    expect(list.getAllByRole('heading', { level: 3 }).map((one) => one.textContent)).toEqual([
      'Connect a machine',
      'Choose where to get alerts',
      'Protect your account with a second factor',
      'Give each person an account',
    ]);
    expect(list.getAllByRole('img', { name: 'To do' })).toHaveLength(4);
    expect(screen.queryByText('No new alerts')).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Needs your attention' })).toBeNull();
    // There is no period to choose, and no other one to compare it with.
    expect(screen.queryByText(/how activity compares with before/)).toBeNull();
    expect(screen.queryByRole('combobox', { name: 'Time range' })).toBeNull();
    expect(list.getByRole('link', { name: /Open the demo/ })).toHaveAttribute('target', '_blank');
    // Or with what one has, and nothing installed anywhere (S72).
    expect(list.getByRole('link', { name: 'upload the logs of a machine' })).toHaveAttribute(
      'href',
      '/ingest',
    );
    expect(await violations()).toEqual([]);
  });

  it('opens the form to add a host, and leaves the page of hosts when it closes', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ language: 'es' });
    const list = await steps('Primeros pasos');
    await user.click(list.getByRole('link', { name: 'Agregar un host' }));
    const form = await screen.findByRole('dialog', { name: /Agregar un host/ });
    await user.click(within(form).getByRole('button', { name: 'Cancelar' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(router.state.location).toMatchObject({ pathname: '/hosts', search: '' });
  });

  it('tells whoever cannot do them who can', async () => {
    renderApp({ language: 'en', role: 'viewer' });
    const said = await steps('Nothing has arrived yet');
    expect(said.getByText(/An administrator has to connect the first machine/)).toBeVisible();
    expect(said.queryByRole('list')).toBeNull();
    expect(said.queryByRole('link', { name: 'upload the logs of a machine' })).toBeNull();
    // The form is not theirs either, whatever address they write.
    renderApp({ path: '/hosts?add', language: 'en', role: 'viewer' });
    await screen.findByRole('heading', { name: 'Hosts', level: 1 });
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('counts what was done, and asks for a limit where nobody set one', async () => {
    server.use(
      http.get('/api/status', () => {
        const status: Status = mockStatus(mockDb());
        const done = {
          host: false,
          notices: true,
          noticesAdded: true,
          people: true,
          retention: false,
        };
        return HttpResponse.json({ ...status, steps: done });
      }),
    );
    renderApp({ language: 'en' });
    const list = await steps();
    expect(list.getAllByRole('img', { name: 'Done' })).toHaveLength(2);
    expect(list.queryByRole('link', { name: 'Add a destination' })).toBeNull();
    expect(list.getByText(/EVENT_RETENTION_DAYS, in the .env file/)).toBeVisible();
    // It is not done from the dashboard, and there is where it says how (S54).
    expect(list.getByRole('link', { name: /^See how it is done/ })).toHaveAttribute(
      'href',
      expect.stringMatching(/docs\/INSTALL\.md#look-after-it$/),
    );
  });
});

describe('where to be told (S54)', () => {
  beforeEach(mockNothingYet);

  it('is not done until something gets there', async () => {
    server.use(
      http.get('/api/status', () => {
        const status: Status = mockStatus(mockDb());
        return HttpResponse.json({ ...status, steps: { ...status.steps, noticesAdded: true } });
      }),
    );
    renderApp({ language: 'en' });
    const list = await steps();
    expect(list.queryByRole('heading', { name: 'Choose where to get alerts' })).toBeNull();
    const step = list.getByRole('heading', { name: 'See that the notices arrive' }).closest('li');
    expect(within(step as HTMLElement).getByRole('img', { name: 'To do' })).toBeVisible();
    expect(within(step as HTMLElement).getByRole('link', { name: 'Send a test' })).toHaveAttribute(
      'href',
      '/notifications',
    );
  });
});

describe('once something arrives', () => {
  it('says in one line what is left, until it is hidden', async () => {
    const user = userEvent.setup();
    const { unmount } = renderApp({ language: 'en' });
    const left = await steps('One step is left');
    expect(left.getByRole('link', { name: 'Turn on your second factor' })).toHaveAttribute(
      'href',
      '/account',
    );
    expect(await screen.findByRole('heading', { name: 'Needs your attention' })).toBeVisible();
    await user.click(left.getByRole('button', { name: 'Hide' }));
    expect(screen.queryByRole('region', { name: 'One step is left' })).toBeNull();
    unmount();
    renderApp({ language: 'en' });
    expect(await screen.findByRole('heading', { name: 'Needs your attention' })).toBeVisible();
    expect(screen.queryByRole('region', { name: 'One step is left' })).toBeNull();
  });

  it('says in words what is written in the server, with where it says how (S54)', async () => {
    server.use(
      http.get('/api/status', () => {
        const status: Status = mockStatus(mockDb());
        return HttpResponse.json({ ...status, steps: { ...status.steps, retention: false } });
      }),
    );
    renderApp({ language: 'es' });
    const left = await steps('Faltan 2 pasos');
    expect(
      left.getByRole('link', { name: /^Decidir cuánto tiempo guardar los logs/ }),
    ).toHaveAttribute('href', expect.stringMatching(/docs\/INSTALL\.es\.md#cuidarlo$/));
    expect(left.queryByText(/EVENT_RETENTION_DAYS/)).toBeNull();
  });

  it('says nothing to whoever cannot do it, nor when nothing is left', async () => {
    renderApp({ language: 'en', role: 'analyst' });
    expect(await screen.findByRole('heading', { name: 'Needs your attention' })).toBeVisible();
    expect(screen.queryByRole('region', { name: /left$/ })).toBeNull();
  });
});
