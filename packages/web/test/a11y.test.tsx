/**
 * Automated accessibility checks on every page (S50 acceptance): axe-core's WCAG 2.x A and
 * AA rules, in both languages, at desktop width and with the phone layout (cards instead of
 * tables). Colour contrast is left to test/theme.test.ts, which measures every token pair in
 * both themes: jsdom does not lay out or paint, so axe cannot compute it here.
 */
import { screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { mockCaseOf } from '../src/features/cases/mocks';
import { mockDb } from '../src/mocks/handlers';
import { violations } from './axe';
import { renderApp } from './render';
import { phoneWindow } from './viewport';

function pages(): Array<{ name: string; path: string; auth?: 'signed-out' }> {
  const db = mockDb();
  const alert = db.alerts[0];
  const rule = db.rules[0];
  const cases = new Map(
    db.alerts.flatMap(({ id }) => {
      const found = mockCaseOf(db, id);
      return found ? [[found.state, found.id] as const] : [];
    }),
  );
  if (!alert || !rule || cases.size < 2) throw new Error('fixtures are empty');
  return [
    { name: 'sign-in', path: '/login', auth: 'signed-out' },
    { name: 'overview', path: '/' },
    { name: 'risk', path: '/risk' },
    { name: 'addresses at risk', path: '/risk?kind=address' },
    { name: 'one host', path: '/risk/host/db-01' },
    { name: 'alerts', path: '/alerts?range=30d' },
    { name: 'alert', path: `/alerts/${alert.id}` },
    { name: 'cases', path: '/cases?state=all' },
    { name: 'a case', path: `/cases/${cases.get('open')}` },
    { name: 'a case that ended', path: `/cases/${cases.get('closed')}` },
    { name: 'the report of a case', path: `/cases/${cases.get('open')}/report` },
    { name: 'the summary of a week', path: '/reports' },
    { name: 'events', path: '/events' },
    { name: 'attack', path: '/attack' },
    { name: 'rules', path: '/rules' },
    { name: 'rule', path: `/rules/${encodeURIComponent(rule.id)}` },
    { name: 'new rule', path: '/rules/new' },
    { name: 'exceptions', path: '/exceptions' },
    { name: 'hosts', path: '/hosts' },
    { name: 'connectors', path: '/connectors' },
    { name: 'threat lists', path: '/threats' },
    { name: 'notifications', path: '/notifications' },
    { name: 'actions', path: '/actions' },
    { name: 'ingest', path: '/ingest' },
    { name: 'accounts', path: '/accounts' },
    { name: 'security', path: '/security' },
    { name: 'health', path: '/health' },
    { name: 'your account', path: '/account' },
    { name: 'more', path: '/more' },
  ];
}

describe('accessibility (axe-core, WCAG 2.2 A and AA)', () => {
  for (const layout of ['desktop', 'phone'] as const) {
    for (const language of ['en', 'es'] as const) {
      it(`has no violations on any page, ${layout}, ${language}`, async () => {
        const restore = layout === 'phone' ? phoneWindow() : () => undefined;
        try {
          for (const page of pages()) {
            const { unmount } = renderApp({ path: page.path, language, auth: page.auth });
            await screen.findByRole('heading', { level: 1 });
            // Let the page's data arrive, so the checked DOM is the loaded page.
            await new Promise((resolve) => setTimeout(resolve, 150));
            expect(await violations(), `${page.name} (${layout}, ${language})`).toEqual([]);
            unmount();
          }
        } finally {
          restore();
        }
      }, 60_000);
    }
  }
});
