import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { mockDb } from '../src/mocks/handlers';
import { currentSearch, renderApp } from './render';

/** A phone-sized window: tables become cards below 640 px. */
function phoneWindow(): () => void {
  Object.defineProperty(window, 'matchMedia', {
    configurable: true,
    value: (query: string) => ({
      matches: query === '(max-width: 639.98px)',
      media: query,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
    }),
  });
  // jsdom has no matchMedia of its own.
  return () => Reflect.deleteProperty(window, 'matchMedia');
}

async function ruleRows() {
  const table = await screen.findByRole('table', { name: 'Detection rules' });
  return within(table).getAllByRole('row').slice(1);
}

describe('rules', () => {
  it('lists rules with support status and the reason when unsupported', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/rules', language: 'en' });
    expect(await ruleRows()).toHaveLength(50);
    await user.selectOptions(screen.getByLabelText('Support'), 'false');
    expect(currentSearch(router).get('supported')).toBe('false');
    await waitFor(async () => expect(await ruleRows()).toHaveLength(2));
    for (const row of await ruleRows()) expect(row).toHaveTextContent('Unsupported');
    expect(screen.getByText(/regex:not-re2/)).toBeInTheDocument();
  });

  it('searches by technique from the URL', async () => {
    renderApp({ path: '/rules?technique=T1110.001', language: 'en' });
    const rows = await ruleRows();
    expect(rows.map((row) => row.textContent)).toEqual([
      expect.stringContaining('SSH brute force followed by a successful login'),
      expect.stringContaining('SSH brute force from a single source'),
    ]);
  });

  it('shows the YAML source and attribution, and enables or disables a rule', async () => {
    const user = userEvent.setup();
    const rule = mockDb().rules.find((r) =>
      r.path.endsWith('web_sql_injection_in_access_logs.yml'),
    );
    if (!rule) throw new Error('fixture missing');
    renderApp({ path: `/rules/${rule.id}`, language: 'en' });
    const source = await screen.findByLabelText('YAML source', { selector: 'pre' });
    expect(source).toHaveTextContent(`id: ${rule.id}`);
    expect(source).toHaveTextContent("- 'UNION ALL SELECT'");
    expect(screen.getByText(rule.author ?? 'missing')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Detection Rule License/ })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Disable rule' }));
    await waitFor(() => expect(rule.enabled).toBe(false));
    expect(await screen.findByRole('button', { name: 'Enable rule' })).toBeInTheDocument();
    expect(screen.getByText('Rule disabled')).toBeInTheDocument();
  });

  it('opens a rule with Enter from the table', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/rules', language: 'en' });
    const rows = await ruleRows();
    rows[0]?.focus();
    await user.keyboard('{Enter}');
    expect(router.state.location.pathname).toBe(
      `/rules/${rows[0]?.getAttribute('data-row-id') ?? ''}`,
    );
  });

  it('shows each rule as a card on a phone, which opens the rule', async () => {
    const restore = phoneWindow();
    try {
      const user = userEvent.setup();
      const { router } = renderApp({ path: '/rules?technique=T1110.001', language: 'en' });
      const list = await screen.findByRole('list', { name: 'Detection rules' });
      expect(screen.queryByRole('table')).toBeNull();
      const cards = within(list).getAllByRole('button');
      expect(cards).toHaveLength(2);
      const card = within(list).getByRole('button', {
        name: /SSH brute force from a single source/,
      });
      expect(card).toHaveTextContent('T1110.001');
      expect(card).toHaveTextContent(/Ámbar · (Enabled|Disabled)/);
      expect(card).toHaveTextContent(/\d+ alerts?/);
      await user.click(card);
      expect(router.state.location.pathname).toMatch(/^\/rules\/[0-9a-f-]{36}$/);
    } finally {
      restore();
    }
  });

  it('puts the rule\'s actions at the top and its attribution in "The rule"', async () => {
    const rule = mockDb().rules.find((r) => r.origin === 'sigmahq' && r.url !== null);
    if (!rule) throw new Error('fixture missing');
    renderApp({ path: `/rules/${rule.id}`, language: 'en' });
    const title = await screen.findByRole('heading', { level: 1, name: rule.title });
    const header = title.closest('header') as HTMLElement;
    const crumbs = within(header).getByRole('navigation', { name: 'Breadcrumb' });
    expect(within(crumbs).getByRole('link', { name: 'Rules' })).toHaveAttribute('href', '/rules');
    expect(
      within(header).getByRole('link', { name: 'View alerts from this rule' }),
    ).toHaveAttribute('href', `/alerts?ruleId=${rule.id}&range=30d`);
    expect(
      within(header).getByRole('button', { name: rule.enabled ? 'Disable rule' : 'Enable rule' }),
    ).toBeInTheDocument();
    const about = screen.getByRole('region', { name: 'The rule' });
    expect(within(about).getByRole('link', { name: /View the rule on SigmaHQ/ })).toHaveAttribute(
      'href',
      rule.url,
    );
    expect(within(about).getByText(rule.author ?? 'missing')).toBeInTheDocument();
    expect(within(about).getByRole('link', { name: /Detection Rule License/ })).toBeInTheDocument();
  });
});
