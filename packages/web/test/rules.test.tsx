import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { MOCK_RULE_WITHOUT_PLAYBOOK } from '../src/features/alerts/playbook/mock';
import { shortRulePath } from '../src/features/rules/rule-path';
import { mockDb } from '../src/mocks/handlers';
import { currentSearch, renderApp } from './render';
import { phoneWindow } from './viewport';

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

  it('says how settled a rule is, whether it is on, and where it is, without repeating itself', async () => {
    renderApp({ path: '/rules?technique=T1110.001', language: 'en' });
    const table = await screen.findByRole('table', { name: 'Detection rules' });
    const headers = within(table)
      .getAllByRole('columnheader')
      .map((header) => header.textContent);
    // Sigma's "status" is the maturity: "State" is the only column about on and off (S50b-06).
    expect(headers).toEqual([
      'Rule',
      'Level',
      'Techniques',
      'Maturity',
      'Origin',
      'State',
      'Alerts',
    ]);
    for (const row of await ruleRows()) {
      expect(row).toHaveTextContent('Experimental');
      expect(row).not.toHaveTextContent('Supported');
      expect(row).toHaveTextContent(/correlation\/[a-z_]+/);
      expect(row).not.toHaveTextContent('.yml');
    }
  });

  it('shortens a path to what tells one rule from another', () => {
    expect(shortRulePath('rules/sigma/web/webserver_generic/web_xss.yml')).toBe(
      'web/webserver_generic/web_xss',
    );
    expect(shortRulePath('rules/correlation/ssh_bruteforce.yml')).toBe(
      'correlation/ssh_bruteforce',
    );
    expect(shortRulePath('elsewhere/rule.yaml')).toBe('elsewhere/rule.yaml');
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
      expect(card).toHaveTextContent('Ámbar');
      // Nearly every rule is on, so a card names the state only of one that is not.
      expect(card).not.toHaveTextContent('Enabled');
      expect(card).toHaveTextContent(/\d+ alerts?/);
      await user.click(card);
      expect(router.state.location.pathname).toMatch(/^\/rules\/[0-9a-f-]{36}$/);
    } finally {
      restore();
    }
  });

  it('says on the card of a phone when a rule is off or cannot run', async () => {
    const restore = phoneWindow();
    try {
      const rules = mockDb().rules;
      const off = rules.find((rule) => rule.supported && rule.origin === 'centinela');
      const unsupported = rules.find((rule) => !rule.supported);
      if (!off || !unsupported) throw new Error('fixture missing');
      off.enabled = false;
      renderApp({ path: `/rules?q=${encodeURIComponent(off.title)}`, language: 'en' });
      expect(await screen.findByRole('button', { name: new RegExp(off.title) })).toHaveTextContent(
        'Disabled, Ámbar',
      );
      renderApp({ path: '/rules?supported=false', language: 'es' });
      const cards = within(
        await screen.findByRole('list', { name: 'Reglas de detección' }),
      ).getAllByRole('button');
      for (const card of cards) expect(card).toHaveTextContent('No soportada, SigmaHQ');
    } finally {
      restore();
    }
  });

  it('folds every filter but the search under one button on a phone, and clears them', async () => {
    const restore = phoneWindow();
    try {
      const user = userEvent.setup();
      const { router } = renderApp({ path: '/rules?origin=centinela', language: 'en' });
      await screen.findByRole('list', { name: 'Detection rules' });
      expect(screen.getByRole('searchbox')).toBeInTheDocument();
      expect(screen.queryByLabelText('ATT&CK technique')).not.toBeInTheDocument();
      await user.click(screen.getByRole('button', { name: 'Filters (1)' }));
      expect(screen.getByLabelText('Origin')).toHaveValue('centinela');
      await user.type(screen.getByLabelText('ATT&CK technique'), 't1110.001{Enter}');
      expect(currentSearch(router).get('technique')).toBe('T1110.001');
      expect(await screen.findByRole('button', { name: 'Filters (2)' })).toBeInTheDocument();
      await user.click(screen.getByRole('button', { name: 'Reset' }));
      expect(currentSearch(router).toString()).toBe('');
      expect(await screen.findByRole('button', { name: 'Filters' })).toBeInTheDocument();
      expect(screen.queryByRole('button', { name: 'Reset' })).not.toBeInTheDocument();
    } finally {
      restore();
    }
  });

  it("says what a rule detects in the page's language, and then in its author's words", async () => {
    const rule = mockDb().rules.find(
      (r) =>
        r.origin === 'sigmahq' && r.description !== null && r.path !== MOCK_RULE_WITHOUT_PLAYBOOK,
    );
    if (!rule) throw new Error('fixture missing');
    renderApp({ path: `/rules/${rule.id}`, language: 'es' });
    // The page itself, not its loading state, which has a panel of the same name.
    await screen.findByRole('heading', { level: 1, name: rule.title });
    const panel = screen.getByRole('region', { name: 'Qué detecta' });
    expect(await within(panel).findByText(/^Eventos/)).toBeInTheDocument();
    expect(within(panel).getByText(/escrito con IA/)).toBeInTheDocument();
    const author = within(panel).getByText('Según su autor').nextElementSibling;
    // The author may have broken the lines, and the matcher sees them as one.
    expect(author).toHaveTextContent((rule.description ?? 'missing').replace(/\s+/g, ' '));
    // The guide beside it does not say it again.
    const guide = screen.getByRole('region', { name: 'Guía de respuesta' });
    expect(within(guide).queryByRole('heading', { name: 'Qué detecta' })).not.toBeInTheDocument();
    expect(within(guide).getByRole('heading', { name: 'Por qué importa' })).toBeInTheDocument();
  });

  it("says it once, in the author's words, for a rule without a playbook", async () => {
    const rule = mockDb().rules.find((r) => r.path === MOCK_RULE_WITHOUT_PLAYBOOK);
    if (!rule?.description) throw new Error('fixture missing');
    renderApp({ path: `/rules/${rule.id}`, language: 'es' });
    // The page itself, not its loading state, which has a panel of the same name.
    await screen.findByRole('heading', { level: 1, name: rule.title });
    const panel = screen.getByRole('region', { name: 'Qué detecta' });
    expect(await within(panel).findAllByText(rule.description)).toHaveLength(1);
    expect(within(panel).queryByText('Según su autor')).not.toBeInTheDocument();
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

  it('says which rules have no logs to look at, and finds them (S29)', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/rules', language: 'en' });
    await ruleRows();
    const only = screen.getByRole('checkbox', { name: 'Only those without logs' });
    await user.click(only);
    expect(currentSearch(router).get('waiting')).toBe('true');
    await waitFor(async () => {
      const rows = await ruleRows();
      expect(rows.length).toBeLessThan(10);
      for (const row of rows) expect(row).toHaveTextContent('EnabledNo logs');
    });
    await user.click(only);
    expect(currentSearch(router).has('waiting')).toBe(false);
    await waitFor(async () => expect(await ruleRows()).toHaveLength(50));
    await user.click(only);
    await waitFor(async () => expect((await ruleRows()).length).toBeLessThan(10));
    const [row] = await ruleRows();
    await user.click(row as HTMLElement);
    const state = await screen.findByRole('region', { name: 'State' });
    const header = screen.getByRole('heading', { level: 1 }).closest('header') as HTMLElement;
    expect(within(header).getByText('No logs')).toBeInTheDocument();
    expect(state).toHaveTextContent('It has nothing to look at today: no logs of its kind arrive.');
    expect(within(state).getByRole('link', { name: 'See what to connect' })).toHaveAttribute(
      'href',
      '/attack?view=coverage',
    );
  });

  it('says nothing of the logs of a rule that is off, nor of one that has them', async () => {
    const rules = mockDb().rules;
    const off = rules.find(({ logsource }) => logsource?.service === 'clamav');
    const ready = rules.find(({ logsource }) => logsource?.service === 'cron');
    if (!off || !ready) throw new Error('fixture missing');
    off.enabled = false;
    for (const { id, title } of [off, ready]) {
      const { unmount } = renderApp({ path: `/rules/${id}`, language: 'es' });
      await screen.findByRole('heading', { level: 1, name: title });
      expect(screen.getByRole('region', { name: 'Estado' })).not.toHaveTextContent(
        'nada que mirar',
      );
      unmount();
    }
    const restore = phoneWindow();
    try {
      renderApp({ path: '/rules?waiting=true&enabled=true', language: 'es' });
      const list = await screen.findByRole('list', { name: 'Reglas de detección' });
      for (const card of within(list).getAllByRole('button')) {
        expect(card).toHaveTextContent('Sin logs, SigmaHQ');
      }
    } finally {
      restore();
    }
  });
});
