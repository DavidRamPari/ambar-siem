import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { delay, http } from 'msw';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { backoffDelay } from '../src/features/live/live-source';
import { mockDb } from '../src/mocks/handlers';
import { createFakeLiveSource } from './live-fake';
import { renderApp } from './render';
import { server } from './setup';

afterEach(() => {
  vi.useRealTimers();
});

function newAlert() {
  const template = mockDb().alerts.find(
    (a) => a.ruleTitle === 'SSH brute force followed by a successful login',
  );
  if (!template) throw new Error('fixture missing');
  const now = new Date().toISOString();
  const alert = {
    ...template,
    id: '019a1b2c-3d4e-7f00-8a00-0000000000aa',
    status: 'new' as const,
    resolution: null,
    firstSeen: now,
    lastSeen: now,
    createdAt: now,
    updatedAt: now,
    ruleTitle: 'Live brute force alert',
  };
  return alert;
}

describe('live updates (SSE)', () => {
  it('shows a toast and refreshes the alerts list when an alert is created', async () => {
    const live = createFakeLiveSource();
    renderApp({ path: '/alerts', language: 'en', liveSource: live.source });
    const table = await screen.findByRole('table', { name: /Alerts, newest first/ });
    act(() => live.open());
    expect(await screen.findByText('Live updates on')).toBeInTheDocument();

    const alert = newAlert();
    mockDb().alerts.unshift(alert); // the server stored it before publishing
    act(() => live.emit('alert.created', alert));

    const region = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(region).findByText('New alert')).toBeInTheDocument();
    expect(within(region).getByText('Live brute force alert')).toBeInTheDocument();
    expect(within(region).getByRole('link', { name: 'Open alert' })).toHaveAttribute(
      'href',
      `/alerts/${alert.id}`,
    );
    await waitFor(() =>
      expect(within(table).getByText('Live brute force alert')).toBeInTheDocument(),
    );
  });

  it('does not cover the page with the alerts of a file that is being uploaded (S72)', async () => {
    let answer: () => void = () => undefined;
    server.use(
      http.post('/api/ingest/upload', async () => {
        await new Promise<void>((resolve) => (answer = resolve));
        // Nothing is returned: the handler of the mocks answers.
      }),
    );
    const live = createFakeLiveSource();
    renderApp({ path: '/ingest', language: 'en', liveSource: live.source });
    act(() => live.open());
    const line = '2026-12-20T06:25:01Z web-01 sshd[1]: Connection closed\n';
    await userEvent.upload(await screen.findByLabelText('Log files'), new File([line], 'auth.log'));
    await userEvent.click(await screen.findByRole('button', { name: 'Upload one file' }));
    const region = screen.getByRole('region', { name: 'Notifications' });
    act(() => live.emit('alert.created', newAlert()));
    expect(within(region).queryByText('New alert')).not.toBeInTheDocument();
    await waitFor(() => {
      answer();
      expect(screen.getByText('Upload processed')).toBeInTheDocument();
    });
    act(() =>
      live.emit('alert.created', { ...newAlert(), id: '019a1b2c-3d4e-7f00-8a00-0000000000ab' }),
    );
    expect(await within(region).findByText('New alert')).toBeInTheDocument();
  });

  it('goes on showing what arrives while alerts keep arriving', async () => {
    // The list takes longer to answer than the time between two changes, as in an attack that
    // goes on: a request that every change cancelled would never end until it is over.
    const requests = { begun: 0, answered: 0 };
    server.use(
      http.get('/api/alerts', async () => {
        requests.begun += 1;
        await delay(150);
        requests.answered += 1;
        // Nothing is returned: the handler of the mocks answers.
      }),
    );
    const live = createFakeLiveSource();
    renderApp({ path: '/alerts', language: 'en', liveSource: live.source });
    const table = await screen.findByRole('table', { name: /Alerts, newest first/ });
    act(() => live.open());

    const alert = newAlert();
    mockDb().alerts.unshift(alert);
    let changes = 0;
    const going = setInterval(() => {
      changes += 1;
      act(() => live.emit('alert.updated', { ...alert, count: alert.count + changes }));
    }, 25);
    try {
      // It is there while they still come, and not only once they stop.
      await waitFor(
        () => expect(within(table).getByText('Live brute force alert')).toBeInTheDocument(),
        { timeout: 20_000 },
      );
    } finally {
      clearInterval(going);
    }
    expect(changes).toBeGreaterThan(0);
    // Not a request for each change, either.
    expect(requests.begun).toBeLessThan(changes);
  });

  it('asks once more after the last change of many', async () => {
    const live = createFakeLiveSource();
    renderApp({ path: '/alerts', language: 'en', liveSource: live.source });
    const table = await screen.findByRole('table', { name: /Alerts, newest first/ });
    act(() => live.open());
    const first = { ...newAlert(), ruleTitle: 'The first of a burst' };
    const last = {
      ...newAlert(),
      id: '019a1b2c-3d4e-7f00-8a00-0000000000ab',
      ruleTitle: 'The last of a burst',
    };
    mockDb().alerts.unshift(first);
    act(() => live.emit('alert.created', first));
    // The second one is stored when the list was already asked for.
    await waitFor(() =>
      expect(within(table).getByText('The first of a burst')).toBeInTheDocument(),
    );
    mockDb().alerts.unshift(last);
    act(() => {
      live.emit('alert.created', last);
      live.emit('alert.updated', last);
    });
    await waitFor(() => expect(within(table).getByText('The last of a burst')).toBeInTheDocument());
  });

  it('ignores malformed messages and alert.updated does not toast', async () => {
    const live = createFakeLiveSource();
    renderApp({ path: '/alerts', language: 'en', liveSource: live.source });
    await screen.findByRole('table', { name: /Alerts, newest first/ });
    act(() => {
      live.open();
      live.emit('alert.created', 'not json');
      live.emit('alert.created', JSON.stringify({ id: '<script>' }));
      live.emit('alert.updated', newAlert());
    });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(
      within(screen.getByRole('region', { name: 'Notifications' })).queryAllByRole('status'),
    ).toHaveLength(0);
  });

  it('reconnects with backoff after an error', async () => {
    // Only the clock of the page: the network of the tests goes on with its own steps.
    vi.useFakeTimers({ shouldAdvanceTime: true, toFake: ['setTimeout', 'clearTimeout', 'Date'] });
    const live = createFakeLiveSource();
    renderApp({ path: '/', language: 'en', liveSource: live.source });
    act(() => live.open());
    act(() => live.fail());
    expect(await screen.findByText('Reconnecting live updates…')).toBeInTheDocument();
    expect(live.connections).toHaveLength(1);
    await act(() => vi.advanceTimersByTimeAsync(1000));
    expect(live.connections).toHaveLength(2);
    act(() => live.open());
    expect(await screen.findByText('Live updates on')).toBeInTheDocument();
  });

  it('backs off exponentially up to 30 seconds', () => {
    expect([1, 2, 3, 4, 5, 6, 10].map(backoffDelay)).toEqual([
      1000, 2000, 4000, 8000, 16000, 30000, 30000,
    ]);
  });
});
