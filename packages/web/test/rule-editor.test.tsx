/** Rules written in the dashboard (S30): beginning one, writing it, trying it and keeping it. */
import {
  RULE_ERRORS,
  RULE_REFUSALS,
  RULE_WARNINGS,
  type RuleProblem,
  type RuleTry,
} from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { delay, http, HttpResponse } from 'msw';
import { beforeEach, describe, expect, it } from 'vitest';
import { targetLink } from '../src/features/auth/audit-format';
import { addMockOwnRule, mockOwnInfo } from '../src/features/rules/editor/mocks';
import { rulePlace } from '../src/features/rules/rule-path';
import type { Language } from '../src/i18n';
import { HOSTILE } from '../src/mocks/fixtures/build';
import { mockDb } from '../src/mocks/handlers';
import { problem } from '../src/mocks/respond';
import { currentSearch, renderApp } from './render';
import { server } from './setup';
import { phoneWindow } from './viewport';

const ID = '5f2b1c3d-8a4e-4b6f-9c0d-1e2f3a4b5c6d';
const OTHER = '5f2b1c3d-8a4e-4b6f-9c0d-1e2f3a4b5c6e';

const ruleText = ({ id = ID, title = 'Failed logins', level = 'low', outcome = 'failure' } = {}) =>
  `title: ${title}
id: ${id}
description: Somebody insists
logsource:
    product: linux
    service: sshd
detection:
    selection:
        event.outcome: '${outcome}'
    condition: selection
falsepositives:
    - A forgotten password
level: ${level}
`;

/** One that looks at another, by its id. */
const correlationText = (of = ID) => `title: Many failed logins
id: ${OTHER}
correlation:
    type: event_count
    rules:
        - ${of}
    group-by:
        - source.ip
    timespan: 5m
    condition:
        gte: 10
level: high
`;

const textOf = async (language: Language = 'en') =>
  screen.findByRole<HTMLTextAreaElement>('textbox', {
    name: language === 'en' ? 'Text of the rule' : 'Texto de la regla',
  });

/** Puts a text in the place of the one that there is, as somebody who pastes it. */
async function write(user: ReturnType<typeof userEvent.setup>, area: HTMLElement, text: string) {
  await user.clear(area);
  await user.click(area);
  await user.paste(text);
}

const problemOf = (about: Partial<RuleProblem>): RuleProblem => ({
  severity: 'error',
  code: 'yaml',
  detail: null,
  suggestion: null,
  line: null,
  ...about,
});

/** The server finds this in any text. */
const findProblems = (...problems: RuleProblem[]) =>
  server.use(
    http.post('/api/rules/check', () =>
      HttpResponse.json({ problems, rule: null, logs: null, silences: [], fields: [] }),
    ),
  );

const save = () => screen.getByRole('button', { name: 'Save the rule' });

beforeEach(() => window.sessionStorage.clear());

describe('a new rule', () => {
  it('begins with an example that lacks a title, and is saved disabled once it has one', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/rules', language: 'en' });
    await user.click(await screen.findByRole('link', { name: 'New rule' }));
    expect(router.state.location.pathname).toBe('/rules/new');

    const text = await textOf();
    expect(text.value).toContain('# Say in a few words what it detects\ntitle: \n');
    expect(await screen.findByText('One thing to fix')).toBeInTheDocument();
    const list = screen.getByRole('list', { name: 'What to fix' });
    expect(within(list).getByRole('listitem')).toHaveTextContent(
      /The title is missing\. .+“title:”/,
    );
    expect(text).toHaveAttribute('aria-invalid', 'true');
    expect(save()).toBeDisabled();
    expect(save()).toHaveAccessibleDescription('One thing to fix');

    // It takes to the end of the line, so that what is typed goes after what is there.
    await user.click(within(list).getByRole('button', { name: 'Line 2' }));
    await user.keyboard('Failed logins');
    expect(text.value).toContain('\ntitle: Failed logins\n');
    expect(await screen.findByText('No errors')).toBeInTheDocument();
    expect(screen.queryByRole('list', { name: 'What to fix' })).toBeNull();
    const does = within(screen.getByRole('region', { name: 'What it will do' }));
    expect(does.getByText('Medium')).toBeInTheDocument();
    expect(does.getByText('The logs it looks at already arrive.')).toBeInTheDocument();
    expect(does.getByText(/^It is saved disabled/)).toBeInTheDocument();

    await user.click(save());
    expect(await screen.findByRole('heading', { level: 1, name: 'Failed logins' })).toBeVisible();
    expect(router.state.location.pathname).toMatch(/^\/rules\/[0-9a-f-]{36}$/);
    expect(screen.getByText('Rule saved')).toBeInTheDocument();
    expect(screen.getByText(/^It is disabled: enable it when/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Enable rule' })).toBeEnabled();
    expect(screen.getByText('Custom rule')).toBeInTheDocument();
    expect(screen.getByText(/^Version 1, by admin, /)).toBeInTheDocument();
  });

  it('begins with an event, from its detail', async () => {
    const user = userEvent.setup();
    const event = mockDb().events.find(({ fields }) => fields['event.outcome'] === 'failure');
    if (!event) throw new Error('fixture missing');
    const { router } = renderApp({ path: `/events?event=${event.id}`, language: 'en' });
    await user.click(await screen.findByRole('link', { name: 'New rule from this event' }));
    expect(router.state.location.pathname).toBe('/rules/new');
    expect(currentSearch(router).get('event')).toBe(event.id);
    expect((await textOf()).value).toContain('event.action:');

    // It can be tried before it has a title.
    const trial = within(await screen.findByRole('region', { name: 'Try it' }));
    expect(trial.getByRole('button', { name: 'The event that you began with' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    await waitFor(() => expect(trial.getByRole('button', { name: 'Try it' })).toBeEnabled());
    expect(save()).toBeDisabled();
    await user.click(trial.getByRole('button', { name: 'Try it' }));
    expect(await trial.findByText('It matches')).toBeInTheDocument();
    expect(trial.getByRole('link', { name: 'See the event' })).toHaveAttribute(
      'href',
      `/events?event=${event.id}`,
    );
  });

  it('begins with another rule, and keeps where it comes from', async () => {
    const user = userEvent.setup();
    const rule = mockDb().rules.find((r) => r.origin === 'sigmahq' && r.references.length > 0);
    if (!rule) throw new Error('fixture missing');
    const { router } = renderApp({ path: `/rules/${rule.id}`, language: 'en' });
    await user.click(await screen.findByRole('link', { name: 'Copy it to change it' }));
    expect(currentSearch(router).get('from')).toBe(rule.id);
    const text = await textOf();
    expect(text.value).toContain(`title: ${rule.title} (copy)`);
    expect(text.value).toContain(`- id: ${rule.id}`);
    await waitFor(() => expect(save()).toBeEnabled());
    await user.click(save());
    // What the licence of SigmaHQ asks to say: the author, the rule and the licence.
    expect(
      await screen.findByRole('link', { name: /^View the original on SigmaHQ/ }),
    ).toHaveAttribute('href', rule.url);
    expect(screen.getByRole('link', { name: /Detection Rule License/ })).toBeInTheDocument();
  });

  it.each([
    ['?from=nothing', 'an id that is none'],
    [`?from=${ID}&event=01930f6e-8a4b-7c2d-9e1f-0000000000e1`, 'both'],
  ])('begins with the example when the address has %s (%s)', async (search) => {
    renderApp({ path: `/rules/new${search}`, language: 'es' });
    expect((await textOf('es')).value).toContain('# Di en pocas palabras qué detecta');
  });

  it('says so when what it begins with is not there', async () => {
    renderApp({ path: `/rules/new?from=${ID}`, language: 'en' });
    expect(await screen.findByText('Not found')).toBeInTheDocument();
    expect(screen.queryByRole('textbox', { name: 'Text of the rule' })).toBeNull();
  });

  it('is still there after leaving the page, until somebody starts over', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/rules/new', language: 'en' });
    const before = (await textOf()).value;
    await write(user, await textOf(), ruleText({ title: 'Half done' }));
    await user.click(screen.getByRole('link', { name: 'Cancel' }));
    expect(router.state.location.pathname).toBe('/rules');
    await user.click(await screen.findByRole('link', { name: 'New rule' }));
    expect((await textOf()).value).toBe(ruleText({ title: 'Half done' }));
    expect(screen.getByText(/^You are going on with what you left half done\./)).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Start over' }));
    // The example again, which is another one: its id is new.
    expect((await textOf()).value.replace(/^id: .*$/m, '')).toBe(before.replace(/^id: .*$/m, ''));
    expect(screen.queryByText(/half done/)).toBeNull();
    expect(window.sessionStorage).toHaveLength(0);
  });
});

describe('what is wrong with the text', () => {
  it.each(['en', 'es'] as const)('is said in words, whatever it is (%s)', async (language) => {
    const errors = RULE_ERRORS.map((code) => problemOf({ code, detail: 'thing', line: 1 }));
    const warnings = RULE_WARNINGS.map((code) =>
      problemOf({ code, detail: 'thing', severity: 'warning' }),
    );
    const parts = ['title', 'id', 'level', 'logsource', 'detection', 'selection', 'condition'];
    const missing = parts.map((detail) => problemOf({ code: 'missing', detail }));
    findProblems(...errors, ...warnings, ...missing);
    renderApp({ path: '/rules/new', language });
    const name = language === 'en' ? 'What to fix' : 'Qué corregir';
    const items = within(await screen.findByRole('list', { name })).getAllByRole('listitem');
    expect(items).toHaveLength(errors.length + warnings.length + missing.length);
    const said = items.map((item) => item.querySelector('p')?.textContent ?? '');
    for (const text of said) {
      expect(text).toMatch(language === 'en' ? /^(Error|Warning): ./ : /^(Error|Aviso): ./);
      expect(text).not.toMatch(/\{\{|ruleEditor/);
      expect(text.trimEnd()).toMatch(/[.:)]$|thing$/);
    }
    // No two of them say the same.
    expect(new Set(said).size).toBe(said.length);
    expect(
      await screen.findByText(
        language === 'en'
          ? `${errors.length + missing.length} things to fix, ${warnings.length} warnings`
          : `${errors.length + missing.length} cosas por corregir, ${warnings.length} avisos`,
      ),
    ).toBeInTheDocument();
  });

  it('is changed for what was probably meant, in its line', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/rules/new', language: 'en' });
    const text = await textOf();
    await write(user, text, ruleText({ level: 'hihg' }));
    const change = await screen.findByRole('button', { name: 'Change to “high”' });
    expect(document.querySelector('[data-mark="error"]')).toHaveTextContent('13');
    await user.click(change);
    expect(text.value).toBe(ruleText({ level: 'high' }));
    expect(await screen.findByText('No errors')).toBeInTheDocument();
  });

  it('gives a new id to a rule that has none, or that of another', async () => {
    const user = userEvent.setup();
    addMockOwnRule(mockDb(), ruleText());
    renderApp({ path: '/rules/new', language: 'en' });
    const text = await textOf();
    await write(user, text, ruleText({ title: 'Another' }));
    expect(
      await screen.findByText(/That id is already taken by “Failed logins”/),
    ).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Give it a new id' }));
    const id = /^id: ([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/m;
    expect(text.value).toMatch(id);
    expect(text.value).not.toContain(ID);
    expect(await screen.findByText('No errors')).toBeInTheDocument();

    // Where there is no line to change, it goes under the title.
    await write(user, text, ruleText().replace(/^id: .*\n/m, ''));
    await user.click(await screen.findByRole('button', { name: 'Give it a new id' }));
    expect(text.value.split('\n')[1]).toMatch(id);
  });

  it('is not asked at every letter, and says while it is not known', async () => {
    const user = userEvent.setup();
    const asked: string[] = [];
    server.events.on('request:start', ({ request }) => {
      if (request.url.endsWith('/api/rules/check')) asked.push(request.method);
    });
    renderApp({ path: '/rules/new', language: 'en' });
    const text = await textOf();
    await screen.findByText('One thing to fix');
    const before = asked.length;
    await user.click(text);
    await user.keyboard('# a comment');
    expect(screen.getByText('Checking…')).toBeInTheDocument();
    expect(save()).toBeDisabled();
    await screen.findByText('One thing to fix');
    expect(asked.length - before).toBe(1);
  });

  it('is asked about nothing when there is no text, or too much', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/rules/new', language: 'en' });
    const text = await textOf();
    await user.clear(text);
    expect(screen.getByText('Write the rule and Ámbar will check it.')).toBeInTheDocument();
    expect(save()).toBeDisabled();
    await write(user, text, `title: ${'x'.repeat(60_000)}`);
    expect(
      screen.getByText('The text is too long: 60,000 characters at most.'),
    ).toBeInTheDocument();
    expect(save()).toBeDisabled();
  });

  it('says that it could not look at it', async () => {
    server.use(http.post('/api/rules/check', () => problem(500, 'Internal Server Error')));
    renderApp({ path: '/rules/new', language: 'en' });
    expect(await screen.findByText('The text could not be checked.')).toBeInTheDocument();
    expect(save()).toBeDisabled();
  });
});

describe('the text of a rule with the keyboard', () => {
  it('goes on where the line before began, and in or out a step with Tab', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/rules/new', language: 'en' });
    const text = await textOf();
    await user.clear(text);
    await user.click(text);
    await user.keyboard('detection:{Enter}selection:{Enter}Image: x{Enter}User: y');
    expect(text.value).toBe('detection:\n    selection:\n        Image: x\n        User: y');
    await user.keyboard('{Shift>}{Tab}{/Shift}');
    expect(text.value).toBe('detection:\n    selection:\n        Image: x\n    User: y');
    text.setSelectionRange(0, text.value.length);
    await user.keyboard('{Tab}');
    expect(text.value).toBe(
      '    detection:\n        selection:\n            Image: x\n        User: y',
    );
    await user.keyboard('{Shift>}{Tab}{/Shift}');
    expect(text.value).toBe('detection:\n    selection:\n        Image: x\n    User: y');
    expect(text).toHaveFocus();
  });

  it('can be left: Tab goes on to what follows after Esc', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/rules/new', language: 'en' });
    const text = await textOf();
    expect(text).toHaveAccessibleDescription(/^To leave the text with the keyboard: Esc/);
    await user.click(text);
    const before = text.value;
    await user.keyboard('{Escape}{Tab}');
    expect(text).not.toHaveFocus();
    expect(text.value).toBe(before);
    await user.click(text);
    await user.keyboard('{Escape}{Shift>}{Tab}{/Shift}');
    expect(text).not.toHaveFocus();
    expect(text.value).toBe(before);
  });

  it('writes a field of its logs where the cursor is', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/rules/new', language: 'en' });
    const text = await textOf();
    const fields = within(await screen.findByRole('region', { name: 'Fields of its logs' }));
    await write(user, text, ruleText());
    text.setSelectionRange(text.value.indexOf('event.outcome'), text.value.indexOf(": 'failure"));
    await user.click(fields.getByRole('button', { name: 'Write event.action in the text' }));
    expect(text.value).toContain("        event.action: 'failure'");
    expect(text).toHaveFocus();
  });
});

describe('trying a rule', () => {
  const trial = async () => within(await screen.findByRole('region', { name: 'Try it' }));
  const answer = (tried: Partial<RuleTry>) =>
    server.use(
      http.post('/api/rules/try', () =>
        HttpResponse.json({ hours: 168, matched: 0, times: [], examples: [], ...tried }),
      ),
    );
  async function open(text = ruleText()) {
    const user = userEvent.setup();
    renderApp({ path: '/rules/new', language: 'en' });
    await write(user, await textOf(), text);
    const panel = await trial();
    const run = panel.getByRole('button', { name: 'Try it' });
    await waitFor(() => expect(run).toBeEnabled());
    return { user, panel, run };
  }

  it('shows what it would have found, and says when the text is not that one any more', async () => {
    const { user, panel, run } = await open();
    await user.click(run);
    expect(
      await panel.findByText(/^In the last 7 days it would have found [\d,]+ events\.$/),
    ).toBeInTheDocument();
    expect(panel.getAllByRole('link', { name: 'See the event' })).toHaveLength(5);
    expect(panel.queryByText(/The text has changed/)).toBeNull();
    await user.type(await textOf(), '# more');
    expect(panel.getByText(/^The text has changed since this trial\./)).toBeInTheDocument();
  });

  it('shows the event that comes closest when it would have found nothing', async () => {
    const { user, panel, run } = await open(ruleText({ outcome: 'never' }));
    await user.click(run);
    expect(
      await panel.findByText('In the last 7 days it would have found nothing.'),
    ).toBeInTheDocument();
    expect(panel.getByText('It does not match')).toBeInTheDocument();
    const [part] = panel.getAllByRole('listitem');
    expect(part).toHaveTextContent(/^selection is not metevent\.outcome\. The event says: \w+$/);
  });

  it.each([
    [{ hours: null }, /^There are too many events to look at them now\./],
    [{ hours: 24 as const }, /^There is no event of the logs it looks at either\.$/],
    [
      { hours: 1 as const, matched: 1, times: ['2026-12-23T10:00:00.000Z'] },
      /^In the last hour it would have raised one alert\.$/,
    ],
  ])('says it when it is something else: %o', async (tried, said) => {
    answer(tried);
    const { user, panel, run } = await open();
    await user.click(run);
    expect(await panel.findByText(said)).toBeInTheDocument();
  });

  it('goes over a line, once there is one', async () => {
    const { user, panel, run } = await open();
    await user.click(panel.getByRole('button', { name: 'A log line' }));
    await user.click(run);
    expect(panel.getByRole('alert')).toHaveTextContent('Paste the line.');
    await user.type(panel.getByLabelText('The line, as the system writes it'), 'hello');
    await user.click(run);
    expect(
      await panel.findByText(
        'That line cannot be read as “Linux auth.log”. It is not a line of syslog.',
      ),
    ).toBeInTheDocument();
    // What was said of the line is not of the last days.
    await user.click(panel.getByRole('button', { name: 'The events of the last days' }));
    expect(panel.queryByText(/cannot be read/)).toBeNull();
  });

  it('writes what the event says as text', async () => {
    const event = mockDb().events.find(({ message }) => message.includes(HOSTILE.script));
    if (!event) throw new Error('fixture missing');
    const items = [{ key: HOSTILE.img, matched: false, said: HOSTILE.script }];
    const parts = [{ name: HOSTILE.img, matched: false, leavesOut: false, items }];
    answer({ examples: [{ event, matched: false, otherLogs: false, parts }] });
    const { user, panel, run } = await open();
    await user.click(run);
    expect(await panel.findAllByText(HOSTILE.img)).toHaveLength(2);
    expect(panel.getByText(HOSTILE.script)).toBeInTheDocument();
    expect(document.querySelector('img, script, [onerror]')).toBeNull();
  });

  it('says that the event is gone, or what else went wrong', async () => {
    const { user, panel, run } = await open();
    server.use(http.post('/api/rules/try', () => problem(404, 'Not Found')));
    await user.click(run);
    expect(await panel.findByText('That event is not stored any more.')).toBeInTheDocument();
    server.use(http.post('/api/rules/try', () => problem(500, 'Internal Server Error')));
    await user.click(run);
    expect(await panel.findByText('The server ran into a problem')).toBeInTheDocument();
  });

  it('says what a correlation silences, and that one event is not enough for it', async () => {
    addMockOwnRule(mockDb(), ruleText());
    const event = mockDb().events[0];
    if (!event) throw new Error('fixture missing');
    const { user, panel, run } = await open(correlationText());
    const does = within(screen.getByRole('region', { name: 'What it will do' }));
    expect(does.getByText(/^While you have it enabled, this other rule will/)).toBeInTheDocument();
    expect(does.getByRole('link', { name: 'Failed logins' })).toHaveAttribute(
      'href',
      `/rules/${ID}`,
    );
    answer({ examples: [{ event, matched: false, otherLogs: false, parts: [] }] });
    await user.click(panel.getByRole('button', { name: 'A log line' }));
    await user.type(panel.getByLabelText('The line, as the system writes it'), 'hello');
    await user.click(run);
    expect(await panel.findByText(/^A correlation rule looks at several/)).toBeInTheDocument();
  });
});

describe('changing a rule that was written here', () => {
  const edit = (language: Language = 'en') => renderApp({ path: `/rules/${ID}/edit`, language });

  it('goes from its page to the text and back, and says what changed', async () => {
    const user = userEvent.setup();
    addMockOwnRule(mockDb(), ruleText(), { by: 'ana' }).enabled = true;
    const { router } = renderApp({ path: `/rules/${ID}`, language: 'en' });
    await user.click(await screen.findByRole('link', { name: 'Change the rule' }));
    expect(router.state.location.pathname).toBe(`/rules/${ID}/edit`);
    const text = await textOf();
    expect(text.value).toBe(ruleText());
    const trail = within(screen.getByRole('navigation', { name: 'Breadcrumb' }));
    expect(trail.getByRole('link', { name: 'Failed logins' })).toHaveAttribute(
      'href',
      `/rules/${ID}`,
    );
    expect(screen.queryByText(/^It is saved disabled/)).toBeNull();
    await write(user, text, ruleText({ level: 'critical' }));
    await waitFor(() => expect(save()).toBeEnabled());
    await user.click(save());
    expect(await screen.findByRole('heading', { level: 1, name: 'Failed logins' })).toBeVisible();
    expect(screen.getByText('Rule changed')).toBeInTheDocument();
    expect(screen.getByText('It counts from the next event on.')).toBeInTheDocument();
    expect(screen.getByText(/^Version 2, by admin, /)).toBeInTheDocument();
    const about = screen.getByRole('region', { name: 'The rule' });
    expect(about).toHaveTextContent(/Writtenana, .+Changedadmin, /);
    expect(mockOwnInfo(ID)?.version).toBe(2);
    expect(window.sessionStorage).toHaveLength(0);
  });

  it('goes back to a text that it had, which has to be saved', async () => {
    const user = userEvent.setup();
    addMockOwnRule(mockDb(), ruleText());
    addMockOwnRule(mockDb(), ruleText({ level: 'high' }), { by: 'ana' });
    edit();
    const versions = within(await screen.findByRole('region', { name: 'Versions' }));
    const [last, first] = await versions.findAllByRole('listitem');
    expect(last).toHaveTextContent(/^Version 2, the one it has nowana, /);
    expect(first).toHaveTextContent(/^Version 1admin, /);
    await user.click(versions.getByRole('button', { name: 'Use this text: Version 1' }));
    const text = await textOf();
    expect(text.value).toBe(ruleText());
    expect(screen.getByText(/^The text is that of version 1\./)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Start over' }));
    expect(text.value).toBe(ruleText({ level: 'high' }));
    expect(screen.queryByText(/that of version/)).toBeNull();
  });

  it('does not write over what somebody else saved without saying so', async () => {
    const user = userEvent.setup();
    const db = mockDb();
    addMockOwnRule(db, ruleText());
    edit();
    await write(user, await textOf(), ruleText({ level: 'high' }));
    await waitFor(() => expect(save()).toBeEnabled());
    addMockOwnRule(db, ruleText({ title: 'Theirs' }), { by: 'ana' });
    await user.click(save());
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Somebody else changed it while you were editing it.',
    );
    expect(await screen.findByText(/^ana changed it .+, after you began\./)).toBeInTheDocument();
    expect(mockOwnInfo(ID)?.changedBy).toBe('ana');
    // Knowing it, saving is writing over it.
    await user.click(save());
    expect(await screen.findByRole('heading', { level: 1, name: 'Failed logins' })).toBeVisible();
    expect(mockOwnInfo(ID)).toMatchObject({ version: 3, changedBy: 'admin' });
  });

  it('says that the text was begun from another version when it is taken up again', async () => {
    const user = userEvent.setup();
    const db = mockDb();
    addMockOwnRule(db, ruleText());
    const first = edit();
    await write(user, await textOf(), ruleText({ level: 'high' }));
    first.unmount();
    addMockOwnRule(db, ruleText({ title: 'Theirs' }), { by: 'ana' });
    edit();
    expect((await textOf()).value).toBe(ruleText({ level: 'high' }));
    expect(screen.getByText(/^You are going on with what you left half done\./)).toBeVisible();
    expect(screen.getByText(/^ana changed it .+, after you began\./)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Start over' }));
    expect((await textOf()).value).toBe(ruleText({ title: 'Theirs' }));
    expect(screen.queryByText(/after you began/)).toBeNull();
  });

  it.each(['en', 'es'] as const)('says why it was refused (%s)', async (language) => {
    const user = userEvent.setup();
    addMockOwnRule(mockDb(), ruleText());
    edit(language);
    await write(user, await textOf(language), ruleText({ level: 'high' }));
    const button = screen.getByRole('button', {
      name: language === 'en' ? 'Save the rule' : 'Guardar la regla',
    });
    const said = new Set<string>();
    const answers = [
      ...RULE_REFUSALS.map((path) => () => problem(409, 'Conflict', '', [{ path, message: 'x' }])),
      () => problem(404, 'Not Found'),
      () => problem(400, 'Bad Request'),
      () => problem(500, 'Internal Server Error'),
    ];
    for (const answer of answers) {
      server.use(http.put(`/api/rules/${ID}`, answer));
      await waitFor(() => expect(button).toBeEnabled());
      await user.click(button);
      await waitFor(() => {
        const text = screen.getByRole('alert').textContent;
        expect(said.has(text)).toBe(false);
        expect(text).not.toMatch(/\{\{|ruleEditor/);
        said.add(text);
      });
    }
    expect(said.size).toBe(answers.length);
    // What was written is still there.
    expect((await textOf(language)).value).toBe(ruleText({ level: 'high' }));
  });

  it('names the rules that would stop working', async () => {
    const user = userEvent.setup();
    addMockOwnRule(mockDb(), ruleText());
    const about = ['One', 'Two'].map((message) => ({ path: 'breaks', message }));
    server.use(http.put(`/api/rules/${ID}`, () => problem(409, 'Conflict', '', about)));
    edit();
    await write(user, await textOf(), ruleText({ level: 'high' }));
    await waitFor(() => expect(save()).toBeEnabled());
    await user.click(save());
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Other rules look at this one and would stop working: One, Two.',
    );
  });

  it('is saved once, however many times the button is pressed', async () => {
    const user = userEvent.setup();
    addMockOwnRule(mockDb(), ruleText());
    let times = 0;
    server.use(
      http.put(`/api/rules/${ID}`, async () => {
        times += 1;
        await delay(50);
        return problem(500, 'Internal Server Error');
      }),
    );
    edit();
    await write(user, await textOf(), ruleText({ level: 'high' }));
    await waitFor(() => expect(save()).toBeEnabled());
    await user.dblClick(save());
    await screen.findByRole('alert');
    expect(times).toBe(1);
  });

  it('is only for those: one of the repository is copied', async () => {
    const rule = mockDb().rules.find(({ origin }) => origin === 'centinela');
    if (!rule) throw new Error('fixture missing');
    const { unmount } = renderApp({ path: `/rules/${rule.id}/edit`, language: 'en' });
    expect(await screen.findByText(/^This rule comes with Ámbar/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Copy it to change it' })).toHaveAttribute(
      'href',
      `/rules/new?from=${rule.id}`,
    );
    unmount();
    for (const id of [OTHER, 'nothing']) {
      const view = renderApp({ path: `/rules/${id}/edit`, language: 'en' });
      expect(await screen.findByText('Rule not found')).toBeInTheDocument();
      view.unmount();
    }
  });
});

describe('deleting a rule that was written here', () => {
  it('asks first, and leaves its page', async () => {
    const user = userEvent.setup();
    addMockOwnRule(mockDb(), ruleText());
    const { router } = renderApp({ path: `/rules/${ID}`, language: 'en' });
    const ask = await screen.findByRole('button', { name: 'Delete the rule' });
    await user.click(ask);
    expect(ask).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByText(/^It will stop looking from the next event on/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('button', { name: 'Yes, delete it' })).toBeNull();
    expect(mockOwnInfo(ID)).not.toBeNull();

    await user.click(ask);
    await user.click(screen.getByRole('button', { name: 'Yes, delete it' }));
    expect(await screen.findByText('Rule deleted')).toBeInTheDocument();
    expect(router.state.location.pathname).toBe('/rules');
    expect(mockOwnInfo(ID)).toBeNull();
  });

  it('is refused while another rule looks at it', async () => {
    const user = userEvent.setup();
    addMockOwnRule(mockDb(), ruleText());
    addMockOwnRule(mockDb(), correlationText());
    renderApp({ path: `/rules/${ID}`, language: 'es' });
    await user.click(await screen.findByRole('button', { name: 'Borrar la regla' }));
    await user.click(screen.getByRole('button', { name: 'Sí, borrarla' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'No se pudo borrar la regla.Esta regla la mira otra, que dejaría de funcionar: Many failed logins.',
    );
    expect(mockOwnInfo(ID)).not.toBeNull();
  });

  it('is not offered for one of the repository', async () => {
    const rule = mockDb().rules.find(({ origin }) => origin === 'sigmahq');
    if (!rule) throw new Error('fixture missing');
    renderApp({ path: `/rules/${rule.id}`, language: 'en' });
    await screen.findByRole('heading', { level: 1, name: rule.title });
    expect(screen.queryByRole('button', { name: 'Delete the rule' })).toBeNull();
    expect(screen.queryByRole('link', { name: 'Change the rule' })).toBeNull();
  });
});

describe('the rules that were written here, among the others', () => {
  it('are found by their origin, with the logs that they look at', async () => {
    const user = userEvent.setup();
    const none = renderApp({ path: '/rules?origin=own', language: 'en' });
    expect(await screen.findByText('There are no custom rules yet.')).toBeInTheDocument();
    none.unmount();
    // With another filter there could be some that it leaves out.
    const others = renderApp({ path: '/rules?origin=own&level=high', language: 'en' });
    expect(await screen.findByText('No rule matches these filters.')).toBeInTheDocument();
    others.unmount();

    addMockOwnRule(mockDb(), ruleText());
    addMockOwnRule(mockDb(), correlationText());
    const { router } = renderApp({ path: '/rules', language: 'en' });
    await screen.findByRole('table', { name: 'Detection rules' });
    await user.selectOptions(screen.getByLabelText('Origin'), 'Origin: Custom');
    expect(currentSearch(router).get('origin')).toBe('own');
    await waitFor(() => {
      const rows = within(screen.getByRole('table', { name: 'Detection rules' })).getAllByRole(
        'row',
      );
      expect(rows.slice(1).map((row) => row.textContent)).toEqual([
        expect.stringMatching(/^Many failed loginscorrelation.*Custom.*Disabled/),
        expect.stringMatching(/^Failed loginslinux\/sshd.*Custom.*Disabled/),
      ]);
    });
  });

  it('say on a phone that they are off and whose they are', async () => {
    const restore = phoneWindow();
    try {
      addMockOwnRule(mockDb(), ruleText());
      renderApp({ path: '/rules?origin=own', language: 'es' });
      expect(await screen.findByRole('button', { name: /Failed logins/ })).toHaveTextContent(
        'Deshabilitada, propia',
      );
    } finally {
      restore();
    }
  });

  it('have no path of the repository', () => {
    const [rule] = mockDb().rules;
    if (!rule) throw new Error('fixture missing');
    const own = { ...rule, origin: 'own' as const, path: `rules/own/${ID}.yml` };
    expect(rulePlace({ ...own, logsource: { product: 'windows', category: 'dns_query' } })).toBe(
      'windows/dns_query',
    );
    expect(rulePlace({ ...own, logsource: { category: 'proxy' } })).toBe('proxy');
    expect(rulePlace({ ...own, logsource: null })).toBe('correlation');
  });

  it('are linked from the audit log until they are deleted', () => {
    const entry = { id: ID, at: '', actor: null, ip: null, details: {}, target: ID };
    const linkOf = (action: Parameters<typeof targetLink>[0]['action']) =>
      targetLink({ ...entry, action });
    expect(linkOf('rule.create')).toBe(`/rules/${ID}`);
    expect(linkOf('rule.edit')).toBe(`/rules/${ID}`);
    expect(linkOf('rule.delete')).toBeUndefined();
  });

  it.each(['en', 'es'] as const)('have pages without accessibility faults (%s)', async (lang) => {
    addMockOwnRule(mockDb(), ruleText());
    addMockOwnRule(mockDb(), ruleText({ level: 'hihg' }));
    for (const path of ['/rules/new', `/rules/${ID}/edit`, `/rules/${ID}`]) {
      const { unmount } = renderApp({ path, language: lang });
      await screen.findByRole('heading', { level: 1 });
      await new Promise((resolve) => setTimeout(resolve, 700));
      const { violations } = await axe.run(document.body, {
        rules: { 'color-contrast': { enabled: false } },
      });
      expect(violations.map(({ id, nodes }) => [path, id, nodes[0]?.html])).toEqual([]);
      unmount();
    }
  });
});
