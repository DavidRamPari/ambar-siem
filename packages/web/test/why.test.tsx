/** "Why it was triggered" (S21b): what the rule looks for, next to what the event says. */
import type { AlertWhy, MatchReason } from '@centinela/shared';
import { render, screen, within } from '@testing-library/react';
import { I18nextProvider } from 'react-i18next';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import { WhyPanel } from '../src/features/alerts/WhyPanel';
import { createI18n, type Language } from '../src/i18n';
import { HOSTILE } from '../src/mocks/fixtures/build';
import { mockDb } from '../src/mocks/handlers';
import { renderApp } from './render';
import { wideWindow } from './viewport';

const EVENT = '01930f6e-8a4b-7c2d-9e1f-000000000001';

function show(why: AlertWhy, language: Language = 'en') {
  return render(
    <I18nextProvider i18n={createI18n(language)}>
      <MemoryRouter>
        <WhyPanel why={why} />
      </MemoryRouter>
    </I18nextProvider>,
  );
}

const sigma = (...reasons: MatchReason[]): AlertWhy => ({
  type: 'sigma',
  eventId: EVENT,
  exceptions: false,
  reasons,
});

const GIT = sigma({
  field: 'ParentCommandLine',
  kind: 'contains',
  wanted: [' -p ', 'help'],
  encoding: null,
  said: [
    { text: 'git', hit: false },
    { text: ' -p help', hit: true },
  ],
});

const marks = (container: HTMLElement) =>
  [...container.querySelectorAll('mark')].map((mark) => mark.textContent);

async function panelOf(ruleTitle: string, language: Language = 'en') {
  const alert = mockDb().alerts.find((a) => a.ruleTitle === ruleTitle);
  if (!alert) throw new Error(`no fixture alert ${ruleTitle}`);
  const view = renderApp({ path: `/alerts/${alert.id}`, language });
  const heading = await screen.findByRole('heading', {
    name: language === 'es' ? 'Por qué se disparó' : 'Why it was triggered',
  });
  const panel = heading.closest('section');
  if (!panel) throw new Error('heading outside a panel');
  return { ...view, alert, panel };
}

describe('why an alert was triggered', () => {
  it('puts what the rule looks for next to what the event says, with the match marked', () => {
    const { container } = show(GIT);
    const item = screen.getByRole('listitem');
    expect(item).toHaveTextContent('ParentCommandLine contains -p and help');
    // The spaces at the ends of a value are part of it.
    expect([...item.querySelectorAll('code')].map((code) => code.textContent)).toEqual([
      ' -p ',
      'help',
    ]);
    expect(marks(container)).toEqual([' -p help']);
  });

  it('says it in Spanish', () => {
    show(GIT, 'es');
    expect(screen.getByRole('heading', { name: 'Por qué se disparó' })).toBeInTheDocument();
    expect(screen.getByRole('listitem')).toHaveTextContent('ParentCommandLine contiene -p y help');
  });

  it('says how much of a long value it leaves out', () => {
    show(
      sigma({
        field: 'CommandLine',
        kind: 'contains',
        wanted: ['IEX'],
        encoding: 'base64',
        said: [
          { text: 'powershell -e ', hit: false },
          { cut: 1_840 },
          { text: 'SUVY', hit: true },
          { cut: 1 },
        ],
      }),
    );
    const item = screen.getByRole('listitem');
    expect(item).toHaveTextContent('CommandLine contains IEX in base64');
    expect(screen.getByTitle('1,840 characters left out')).toBeInTheDocument();
    expect(screen.getByTitle('1 character left out')).toBeInTheDocument();
  });

  it('shows a line break as a sign, so that nothing is pushed out of sight', () => {
    show(
      sigma({
        field: null,
        kind: 'contains',
        wanted: ['curl'],
        encoding: null,
        said: [
          { text: 'sh -c true\n\r\n', hit: false },
          { text: 'curl', hit: true },
        ],
      }),
    );
    expect(screen.getByRole('listitem')).toHaveTextContent(
      'The log line contains curlsh -c true↵↵curl',
    );
  });

  it('says that a field is not there, with nothing to show for it', () => {
    const { container } = show(
      sigma({ field: 'Company', kind: 'absent', wanted: [], encoding: null, said: null }),
    );
    expect(screen.getByRole('listitem').textContent.trim()).toBe(
      'Company is not in the event, or is empty',
    );
    expect(container.querySelector('mark')).toBeNull();
  });

  it('says when the rule only names what it leaves out', () => {
    show({ type: 'sigma', eventId: EVENT, reasons: [], exceptions: true });
    expect(screen.getByText(/takes every event of this kind but a few exceptions/)).toBeVisible();
    expect(screen.queryByRole('list')).not.toBeInTheDocument();
  });

  it('is on the page of an alert, and mentions the exceptions of the rule', async () => {
    const { panel } = await panelOf('Suspicious Encoded PowerShell Command Line');
    expect(marks(panel)).toEqual(['\\powershell.exe', ' -e', ' SQBFAFgA']);
    expect(within(panel).getByText(/The rule also has exceptions/)).toBeInTheDocument();
    // One event, which is right below: no need to say which.
    expect(within(panel).queryByRole('link')).not.toBeInTheDocument();
  });

  it('says which event it is about when the alert has several', async () => {
    const { alert, panel } = await panelOf('Suspicious User-Agents Related To Recon Tools');
    const last = mockDb().alertEvents.get(alert.id)?.at(-1);
    expect(within(panel).getByRole('link', { name: /^Event of / })).toHaveAttribute(
      'href',
      `/events?event=${last}`,
    );
  });

  it('says what a correlation counts, of which rule and what is the same in all', async () => {
    const { panel } = await panelOf('SSH password spraying from a single source', 'es');
    expect(panel).toHaveTextContent(
      'Se dispara con 10 o más valores distintos de user.name en 10 min.',
    );
    expect(within(panel).getByRole('link', { name: 'SSH authentication failure' })).toHaveAttribute(
      'href',
      expect.stringMatching(/^\/rules\/[0-9a-f-]{36}$/),
    );
    expect(within(panel).getByText('source.ip', { exact: false })).toHaveTextContent(
      'source.ip = 198.51.100.23',
    );
  });

  it('numbers the rules that have to come in order', async () => {
    const { panel } = await panelOf('SSH brute force followed by a successful login');
    expect(panel).toHaveTextContent('in this order, within 30m.');
    const [rules] = within(panel).getAllByRole('list');
    expect(rules?.tagName).toBe('OL');
    expect(
      within(rules ?? panel)
        .getAllByRole('listitem')
        .map((item) => item.textContent),
    ).toEqual(['SSH brute force from a single source', 'SSH authentication success']);
  });

  it('is not there for a monitor, which no event triggers', async () => {
    const alert = mockDb().alerts.find((a) => a.ruleType === 'system');
    if (!alert) throw new Error('fixture missing');
    renderApp({ path: `/alerts/${alert.id}`, language: 'en' });
    await screen.findByRole('heading', { name: 'What happened' });
    expect(screen.queryByRole('heading', { name: 'Why it was triggered' })).toBeNull();
  });

  it('is in the panel beside the list too, where most alerts are decided', async () => {
    const restore = wideWindow();
    try {
      const alert = mockDb().alerts.find((a) => a.ruleTitle === 'New User Created Via Net.EXE');
      if (!alert) throw new Error('fixture missing');
      renderApp({ path: `/alerts?alert=${alert.id}`, language: 'en' });
      const heading = await screen.findByRole('heading', { name: 'Why it was triggered' });
      const panel = heading.closest('aside');
      if (!panel) throw new Error('heading outside the panel');
      expect(marks(panel)).toEqual(['\\net.exe', 'user', 'add']);
    } finally {
      restore();
    }
  });

  it('writes what an attacker sent as text', async () => {
    const { container, panel } = await panelOf('Cross Site Scripting Strings');
    expect(marks(panel)).toEqual(['GET', '=<script>', 'document.cookie', ' onerror=']);
    expect(panel).toHaveTextContent(HOSTILE.script);
    expect(container.querySelector('script, img, [onerror]')).toBeNull();
  });
});
