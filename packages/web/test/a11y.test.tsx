/**
 * Automated accessibility checks on every page (S50 acceptance): axe-core's WCAG 2.x A and
 * AA rules, in both languages, at desktop width and with the phone layout (cards instead of
 * tables). Colour contrast is left to test/theme.test.ts, which measures every token pair in
 * both themes: jsdom does not lay out or paint, so axe cannot compute it here.
 */
import { screen } from '@testing-library/react';
import axe from 'axe-core';
import { describe, expect, it } from 'vitest';
import { mockDb } from '../src/mocks/handlers';
import { renderApp } from './render';

const RULES = {
  runOnly: {
    type: 'tag' as const,
    values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'],
  },
  rules: { 'color-contrast': { enabled: false } },
};

function pages(): Array<{ name: string; path: string; auth?: 'signed-out' }> {
  const db = mockDb();
  const alert = db.alerts[0];
  const rule = db.rules[0];
  if (!alert || !rule) throw new Error('fixtures are empty');
  return [
    { name: 'sign-in', path: '/login', auth: 'signed-out' },
    { name: 'overview', path: '/' },
    { name: 'alerts', path: '/alerts?range=30d' },
    { name: 'alert', path: `/alerts/${alert.id}` },
    { name: 'events', path: '/events' },
    { name: 'attack', path: '/attack' },
    { name: 'rules', path: '/rules' },
    { name: 'rule', path: `/rules/${encodeURIComponent(rule.id)}` },
    { name: 'hosts', path: '/hosts' },
    { name: 'connectors', path: '/connectors' },
    { name: 'ingest', path: '/ingest' },
    { name: 'security', path: '/security' },
    { name: 'more', path: '/more' },
  ];
}

function phone(on: boolean): void {
  if (!on) {
    Reflect.deleteProperty(window, 'matchMedia');
    return;
  }
  Object.defineProperty(window, 'matchMedia', {
    configurable: true,
    value: (query: string) => ({
      matches: query === '(max-width: 639.98px)',
      media: query,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
    }),
  });
}

async function violations(): Promise<string[]> {
  const result = await axe.run(document.body, RULES);
  return result.violations.map(
    (violation) =>
      `${violation.id}: ${violation.help} (${violation.nodes
        .slice(0, 3)
        .map((node) => node.target.join(' '))
        .join(' | ')})`,
  );
}

describe('accessibility (axe-core, WCAG 2.2 A and AA)', () => {
  for (const layout of ['desktop', 'phone'] as const) {
    for (const language of ['en', 'es'] as const) {
      it(`has no violations on any page, ${layout}, ${language}`, async () => {
        phone(layout === 'phone');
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
          phone(false);
        }
      }, 60_000);
    }
  }
});
