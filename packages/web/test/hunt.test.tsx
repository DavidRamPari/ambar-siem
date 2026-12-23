/** A rule over the stored events (S21): asking for it, following it and reading what it found. */
import type { Hunt, RuleMeta } from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import { huntRefreshMs } from '../src/features/rules/hunt';
import { mockHunts, newHunt, reach } from '../src/features/rules/hunt-mocks';
import { HOSTILE } from '../src/mocks/fixtures/build';
import { mockDb } from '../src/mocks/handlers';
import { renderApp } from './render';
import { server } from './setup';

const DAY_MS = 24 * 60 * 60 * 1000;
const PERIOD = {
  from: new Date(Date.now() - 400 * DAY_MS).toISOString(),
  to: new Date(Date.now() + DAY_MS).toISOString(),
  utcOffset: 0,
};

const matchesOf = (rule: RuleMeta) =>
  reach(mockDb(), rule, newHunt(PERIOD), Date.parse(PERIOD.to)).matches;
/** A rule with more matches than the panel shows at first, and one with none. */
function ruleWith(matches: (count: number) => boolean): RuleMeta {
  const rule = mockDb().rules.find((one) => one.supported && matches(matchesOf(one)));
  if (!rule) throw new Error('fixture missing');
  return rule;
}
/** Leaves a hunt of a rule in the mock: over, or as `changes` say, and then it stays there. */
function leaveHunt(rule: RuleMeta, changes: Partial<Hunt> = {}): Hunt {
  const hunt = {
    ...reach(mockDb(), rule, newHunt(PERIOD), Date.parse(PERIOD.to)),
    ...changes,
  };
  mockHunts().set(rule.id, hunt);
  server.use(http.get(`/api/rules/${rule.id}/hunt`, () => HttpResponse.json({ hunt })));
  return hunt;
}
const panel = async (language: 'en' | 'es' = 'en') =>
  within(
    await screen.findByRole('region', {
      name: language === 'en' ? 'In the stored events' : 'En los eventos guardados',
    }),
  );
const open = (rule: RuleMeta, language: 'en' | 'es' = 'en') =>
  renderApp({ path: `/rules/${rule.id}`, language });

describe('a rule over the stored events', () => {
  it('is looked at less often the longer it takes', () => {
    const now = Date.parse('2026-12-22T12:00:00Z');
    const after = (seconds: number) =>
      huntRefreshMs(new Date(now - seconds * 1000).toISOString(), now);
    // The last one is a server whose clock is ahead.
    expect([1, 10, 60, 3600, -30].map(after)).toEqual([1000, 1000, 6000, 10_000, 1000]);
  });

  it('is looked for, says how far it is, and shows what it found', async () => {
    const user = userEvent.setup();
    const rule = ruleWith((count) => count > 5);
    const { router } = open(rule);
    const history = await panel();
    const start = await history.findByRole('button', { name: 'Look for it' });
    await waitFor(() => expect(start).toBeEnabled());
    expect(history.queryByRole('list')).toBeNull();
    await user.selectOptions(history.getByLabelText('Time range'), 'Everything stored');
    await user.click(start);

    const progress = await history.findByRole('progressbar', { name: 'In the stored events' });
    expect(progress).toHaveAttribute('aria-valuetext', expect.stringMatching(/^Looking at .+…$/));
    expect(history.getByRole('button', { name: 'Stop' })).toBeEnabled();
    expect(history.getByLabelText('Time range')).toBeDisabled();
    // The mock ends it the next time it is asked.
    const running = mockHunts().get(rule.id);
    if (!running) throw new Error('it did not start');
    expect(Date.parse(running.to) - Date.parse(running.from)).toBe(400 * DAY_MS);
    mockHunts().set(rule.id, { ...running, doneTo: running.to });

    const count = matchesOf(rule);
    await waitFor(() => expect(history.getByRole('status')).toHaveTextContent(`${count} matches.`));
    expect(history.getByRole('status')).toHaveTextContent(/The first one was at .+, and the last/);
    expect(history.queryByRole('progressbar')).toBeNull();
    expect(history.getByRole('button', { name: 'Look again' })).toBeEnabled();
    expect(history.getByText(/^Looked for by admin, .+ events could match\.$/)).toBeInTheDocument();

    const list = history.getByRole('list');
    expect(within(list).getAllByRole('listitem')).toHaveLength(5);
    const shown = Math.min(count, 50);
    await user.click(history.getByRole('button', { name: `Show the ${shown}` }));
    expect(within(list).getAllByRole('listitem')).toHaveLength(shown);
    const [newest] = mockHunts().get(rule.id)?.found ?? [];
    const [first] = within(list).getAllByRole('link', { name: 'View event' });
    expect(first).toHaveAttribute('href', `/events?event=${newest?.event?.id}`);
    if (first) await user.click(first);
    expect(router.state.location.pathname).toBe('/events');
  });

  it('that another person asked for is there for whoever opens the page', async () => {
    const rule = ruleWith((count) => count === 0);
    leaveHunt(rule);
    open(rule, 'es');
    const history = await panel('es');
    expect(
      await history.findByText(/^No habría encontrado nada entre el .+ y el .+\.$/),
    ).toBeVisible();
    expect(history.queryByRole('list')).toBeNull();
    expect(history.getByRole('button', { name: 'Buscar de nuevo' })).toBeEnabled();
  });

  it('can be stopped, and keeps what it found until then', async () => {
    const user = userEvent.setup();
    const rule = ruleWith((count) => count > 5);
    const found = leaveHunt(rule, { state: 'running', doneTo: PERIOD.from, endedAt: null });
    open(rule);
    const history = await panel();
    await user.click(await history.findByRole('button', { name: 'Stop' }));
    expect(await history.findByText(/^It was stopped on reaching .+ is counted\.$/)).toBeVisible();
    expect(history.getByRole('status')).toHaveTextContent(`${found.matches} matches.`);
    expect(mockHunts().get(rule.id)?.state).toBe('stopped');
    expect(history.getByRole('button', { name: 'Look again' })).toBeEnabled();
  });

  it('waits for the one of another rule', async () => {
    const user = userEvent.setup();
    const [rule, other] = [ruleWith((count) => count > 5), ruleWith((count) => count === 0)];
    leaveHunt(other, { state: 'running', endedAt: null });
    open(rule, 'es');
    const history = await panel('es');
    await user.click(await history.findByRole('button', { name: 'Buscar' }));
    expect(await screen.findByText('No se pudo empezar.')).toBeInTheDocument();
    expect(screen.getByText(/^Se está buscando otra regla\. Espera/)).toBeInTheDocument();
    expect(history.getByRole('button', { name: 'Buscar' })).toBeEnabled();
  });

  it('says when it failed, and which events are no longer there', async () => {
    const rule = ruleWith((count) => count > 5);
    const { found } = leaveHunt(rule);
    leaveHunt(rule, {
      state: 'failed',
      matches: 2,
      alerts: 1,
      found: found
        .slice(0, 2)
        .map((match, index) => (index === 0 ? match : { ...match, event: null })),
    });
    open(rule);
    const history = await panel();
    expect(await history.findByText(/^It failed on reaching .+; try again\.$/)).toBeVisible();
    expect(history.getByRole('status')).toHaveTextContent('2 matches. That makes one alert.');
    const items = within(history.getByRole('list')).getAllByRole('listitem');
    expect(items[1]).toHaveTextContent('Its event is no longer stored.');
    expect(within(items[1] ?? document.body).queryByRole('link')).toBeNull();
  });

  it('speaks of no alerts for a rule that only feeds others', async () => {
    const rule = mockDb().rules.find((one) => one.supported && one.buildingBlock);
    const found = leaveHunt(ruleWith((count) => count > 5));
    if (!rule) throw new Error('fixture missing');
    mockHunts().set(rule.id, found);
    open(rule);
    const history = await panel();
    expect(await history.findByRole('status')).toHaveTextContent(
      `${found.matches} matches. It raises no alerts of its own: other rules count them.`,
    );
  });

  it('is not offered for a rule that the engine cannot run', async () => {
    const rule = mockDb().rules.find((one) => !one.supported);
    if (!rule) throw new Error('fixture missing');
    open(rule);
    await screen.findByLabelText('YAML source', { selector: 'pre' });
    expect(screen.queryByRole('region', { name: 'In the stored events' })).toBeNull();
  });

  it('says since when there is nothing, for a rule that waits for a silence', async () => {
    const rule = ruleWith((count) => count > 5);
    const event = mockDb().events.find((one) => one.srcIp !== undefined);
    if (!event) throw new Error('fixture missing');
    const t = new Date(Date.parse(event.ts) + 3_600_000).toISOString();
    leaveHunt(rule, {
      matches: 1,
      alerts: 1,
      found: [{ t, silentSince: event.ts, events: 1, event }],
    });
    for (const [language, since] of [
      ['en', /nothing since /],
      ['es', /nada desde /],
    ] as const) {
      const { unmount } = open(rule, language);
      const item = await (await panel(language)).findByRole('listitem');
      expect(item).toHaveTextContent(since);
      expect(item.querySelector('time')).toHaveAttribute('datetime', t);
      unmount();
    }
  });

  it('shows what a log says as text, and has nothing axe complains of', async () => {
    const event = mockDb().events.find((one) => one.message.includes(HOSTILE.script));
    if (!event) throw new Error('fixture missing');
    const rule = ruleWith((count) => count > 5);
    const found = [{ t: event.ts, silentSince: event.ts, events: 3, event }];
    const states = [{}, { state: 'running', endedAt: null }, { state: 'failed' }] as const;
    for (const language of ['en', 'es'] as const) {
      for (const changes of states) {
        leaveHunt(rule, { matches: 1, alerts: 1, found, ...changes });
        const { container, unmount } = open(rule, language);
        const history = await panel(language);
        const item = await history.findByRole('listitem');
        expect(item).toHaveTextContent(HOSTILE.script);
        expect(container.querySelector('script, img, [onerror]')).toBeNull();
        const { violations } = await axe.run(container, {
          rules: { 'color-contrast': { enabled: false } },
        });
        expect(violations.map(({ id, help }) => `${id}: ${help}`)).toEqual([]);
        unmount();
      }
    }
  });
});
