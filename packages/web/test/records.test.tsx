/** Whether the audit log is as it was written, above its entries (S41). */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { RecordFinding } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { changeMockRecords } from '../src/features/auth/mocks';
import { violations } from './axe';
import { renderApp } from './render';

const changed: RecordFinding = {
  what: 'changed',
  entry: {
    at: '2026-12-12T19:03:00.000Z',
    by: '<img src=x onerror=alert(1)>',
    action: 'rule.update',
    case: null,
  },
};
const found: RecordFinding[] = [
  changed,
  { what: 'missing', entries: 3, at: '2026-12-13T08:00:00.000Z' },
  { what: 'added', entry: { at: null, by: null, action: 'from.a.newer.one', case: null } },
  {
    what: 'changed',
    entry: {
      at: '2026-12-14T08:00:00.000Z',
      by: 'ana',
      action: null,
      case: '01930f6e-8a4b-7c2d-9e1f-000000000001',
    },
  },
  { what: 'cut', at: '2026-12-15T08:00:00.000Z' },
  {
    what: 'unchecked',
    entry: { at: '2026-12-13T08:00:01.000Z', by: 'eva', action: 'account.update', case: null },
  },
];

describe('the state of the audit log', () => {
  it('says that nobody changed it, and looks again when it is asked', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/security', language: 'en' });
    expect(await screen.findByText('Nobody changed anything since it was written')).toBeVisible();
    expect(screen.getByText(/^1,284 entries/)).toHaveTextContent('3 hours ago');
    await user.click(screen.getByRole('button', { name: 'Look again' }));
    await waitFor(() =>
      expect(screen.getByText(/^1,284 entries/)).toHaveTextContent(/now|seconds? ago/),
    );
  });

  it('says it in Spanish', async () => {
    renderApp({ path: '/security', language: 'es' });
    expect(await screen.findByText('Nadie cambió nada desde que se escribió')).toBeVisible();
  });

  it('says that nobody has looked yet', async () => {
    changeMockRecords([], { at: null, since: null, entries: 0 });
    renderApp({ path: '/security', language: 'en' });
    expect(await screen.findByText(/^Nobody has looked yet/)).toBeVisible();
    expect(screen.getByRole('button', { name: 'Look now' })).toBeEnabled();
  });

  it('says each thing that somebody changed, as text', async () => {
    changeMockRecords(found);
    renderApp({ path: '/security', language: 'en' });
    const wrong = await screen.findByRole('region', {
      name: '6 things are not as Ámbar wrote them',
    });
    const items = within(wrong).getAllByRole('listitem');
    expect(items.map((item) => item.textContent)).toEqual([
      expect.stringMatching(
        /^The entry of .*2026.* does not say what it said.*<img src=x/,
      ) as string,
      expect.stringMatching(/^3 entries from around .*2026.* are missing$/) as string,
      expect.stringContaining('a date that cannot be read') as string,
      expect.stringContaining('From the history of a case') as string,
      expect.stringMatching(/^The last entries that there were on .* are missing$/) as string,
      expect.stringMatching(
        /^The entry of .*2026.* comes after one that is missing, and nobody can tell.*eva/,
      ) as string,
    ]);
    expect(within(wrong).getByText('Rule changed')).toBeVisible();
    expect(within(wrong).getByText('from.a.newer.one')).toBeVisible();
    expect(within(wrong).getByRole('link', { name: 'From the history of a case' })).toHaveAttribute(
      'href',
      '/cases/01930f6e-8a4b-7c2d-9e1f-000000000001',
    );
    expect(document.querySelector('img[src="x"]')).toBeNull();
    expect(await violations()).toEqual([]);
  });

  it('says how many more there are, and that the secret may be another one', async () => {
    changeMockRecords(
      Array.from({ length: 45 }, () => changed),
      { otherSecret: true },
    );
    renderApp({ path: '/security', language: 'en' });
    const wrong = await screen.findByRole('region', { name: /^45 things/ });
    expect(within(wrong).getByText('And 25 more.')).toBeVisible();
    expect(within(wrong).getByText(/SESSION_SECRET_PREVIOUS/)).toBeVisible();
  });

  it('takes note of it with a reason, and it is in the log', async () => {
    const user = userEvent.setup();
    changeMockRecords([changed]);
    renderApp({ path: '/security', language: 'en' });
    await user.click(await screen.findByRole('button', { name: 'I know why' }));
    const write = screen.getByRole('button', { name: 'Write it down' });
    expect(write).toBeDisabled();
    await user.type(screen.getByRole('textbox', { name: 'Why it is so' }), 'A test of the copies');
    await user.click(write);
    expect(await screen.findByText('Nobody changed anything since it was written')).toBeVisible();
    const log = await screen.findByRole('table', { name: 'Audit log' });
    expect(await within(log).findByText('Changes of the log noted')).toBeVisible();
    expect(screen.queryByRole('textbox', { name: 'Why it is so' })).toBeNull();
  });
});
