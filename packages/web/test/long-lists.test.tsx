/**
 * The hosts and the tokens of a company with many machines (S48): a box finds one, each state
 * shows its hosts alone, and the page draws a hundred at a time.
 */
import type { HostSummary, IngestToken } from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import { findRows } from '../src/lib/find-rows';
import { currentSearch, renderApp } from './render';
import { server } from './setup';

const AT = '2026-10-25T14:03:12.000Z';

function manyHosts(count: number): HostSummary[] {
  return Array.from({ length: count }, (_, i) => ({
    name: `pc-${String(i).padStart(3, '0')}`,
    sources: i % 2 === 0 ? ['windows_event'] : ['linux_auth'],
    firstSeenAt: AT,
    lastSeenAt: AT,
    lastEventAt: AT,
    lagSeconds: 1,
    eventsLast24h: 10,
    linesRejected: 0,
    lastRejectedAt: null,
    silentAfterSeconds: 86_400,
    note: i === 7 ? 'The one at the Front Desk' : null,
    declared: true,
    retiredAt: null,
    retiredBy: null,
    awaited: [],
    status: i % 40 === 3 ? 'silent' : 'ok',
  }));
}

const serveHosts = (count: number) =>
  server.use(http.get('/api/hosts', () => HttpResponse.json({ items: manyHosts(count) })));

const namesIn = async () => {
  const table = await screen.findByRole('table', { name: 'Hosts, by name' });
  return within(table)
    .getAllByText(/^pc-\d+$/)
    .map((cell) => cell.textContent);
};

describe('findRows', () => {
  const rows = ['web-01 Linux', 'web-02 Windows', 'db-01 Linux'];
  const find = (typed: string) => findRows(rows, (row) => row, typed);

  it('asks for every word, in any order and whatever their capitals', () => {
    expect(find('linux WEB')).toEqual(['web-01 Linux']);
    expect(find(' 01  ')).toEqual(['web-01 Linux', 'db-01 Linux']);
    expect(find('web mac')).toEqual([]);
  });

  it('leaves all of them without words, and reads no pattern in what is typed', () => {
    expect(find('')).toEqual(rows);
    expect(find('   ')).toEqual(rows);
    expect(find('.*')).toEqual([]);
    expect(find('(')).toEqual([]);
  });
});

describe('many hosts', () => {
  it('draws a hundred, and the rest when they are asked for', async () => {
    const user = userEvent.setup();
    serveHosts(130);
    renderApp({ path: '/hosts', language: 'en' });
    expect(await namesIn()).toHaveLength(100);
    expect(screen.getByText('Showing 100')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Load more' }));
    expect(await namesIn()).toHaveLength(130);
    expect(screen.getByText('End of the list')).toBeInTheDocument();
  });

  it('finds them by what the table says: name, note, source or state', async () => {
    const user = userEvent.setup();
    serveHosts(130);
    renderApp({ path: '/hosts', language: 'en' });
    const box = await screen.findByRole('searchbox', { name: 'Find a host' });
    await user.type(box, 'pc-12');
    expect(await namesIn()).toHaveLength(10);
    expect(screen.getByText('10 found')).toHaveAttribute('role', 'status');
    await user.clear(box);
    await user.type(box, 'front desk');
    expect(await namesIn()).toEqual(['pc-007']);
    await user.clear(box);
    await user.type(box, 'silent linux');
    expect(await namesIn()).toEqual(['pc-003', 'pc-043', 'pc-083', 'pc-123']);
    await user.type(box, ' nothing');
    expect(screen.getByText('Nothing here has "silent linux nothing"')).toBeInTheDocument();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
  });

  it('shows the hosts of one state, which the address keeps', async () => {
    const user = userEvent.setup();
    serveHosts(130);
    const { router } = renderApp({ path: '/hosts', language: 'en' });
    const silent = await screen.findByRole('button', { name: '4 Silent for longer than allowed' });
    expect(silent).toHaveAttribute('aria-pressed', 'false');
    await user.click(silent);
    expect(silent).toHaveAttribute('aria-pressed', 'true');
    expect(await namesIn()).toEqual(['pc-003', 'pc-043', 'pc-083', 'pc-123']);
    expect(currentSearch(router).get('state')).toBe('silent');
    await user.click(silent);
    await waitFor(async () => expect(await namesIn()).toHaveLength(100));
    expect(currentSearch(router).has('state')).toBe(false);
  });

  it('opens with the hosts of a state, and lets go of it although there are few', async () => {
    const user = userEvent.setup();
    serveHosts(5);
    renderApp({ path: '/hosts?state=silent', language: 'en' });
    expect(await namesIn()).toEqual(['pc-003']);
    expect(screen.queryByRole('searchbox', { name: 'Find a host' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: '1 Silent for longer than allowed' }));
    expect(await namesIn()).toHaveLength(5);
  });
});

describe('many tokens', () => {
  it('finds a token by its label, how it begins or its hosts', async () => {
    const tokens: IngestToken[] = manyHosts(130).map(({ name }, i) => ({
      id: `01890000-0000-7000-8000-${String(i).padStart(12, '0')}`,
      label: `agent ${i}`,
      prefix: `cnt_${String(i).padStart(8, 'x')}`,
      sources: [],
      hosts: [name],
      createdAt: AT,
      lastUsedAt: null,
      revokedAt: null,
    }));
    server.use(http.get('/api/tokens', () => HttpResponse.json({ items: tokens })));
    const user = userEvent.setup();
    renderApp({ path: '/security', language: 'en' });
    const table = await screen.findByRole('table', { name: 'Ingest tokens' });
    expect(within(table).getAllByRole('button', { name: 'Revoke' })).toHaveLength(100);
    const box = screen.getByRole('searchbox', { name: 'Find a token' });
    await user.type(box, 'pc-128');
    expect(within(table).getAllByRole('button', { name: 'Revoke' })).toHaveLength(1);
    expect(within(table).getByText('agent 128')).toBeInTheDocument();
  });
});
