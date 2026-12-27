import {
  alertsPageSchema,
  caseDetailSchema,
  casePageSchema,
  playbookResponseSchema,
  sessionInfoSchema,
} from '@centinela/shared';
import { render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Providers } from '../src/app/providers';
import { createQueryClient } from '../src/app/query-client';
import { DemoNotice } from '../src/demo/DemoNotice';
import { startDemo } from '../src/demo/start';
import { SAID } from '../src/demo/words';
import { createI18n, type Language } from '../src/i18n';
import { mockDb } from '../src/mocks/handlers';
import { contentSecurityPolicy, policyInPage } from '../security/headers';

const PLAYBOOK = {
  summary: 'Someone guessed the password.',
  whatItDetects: 'Many failures and then a success.',
  whyItMatters: 'They are in.',
  triageSteps: ['Look at the address.'],
  falsePositives: ['Somebody who forgot it.'],
  responseSteps: ['Block it.'],
  severityRationale: 'It worked.',
};
const GUIDE = {
  ruleId: 'any',
  playbooks: { en: PLAYBOOK, es: { ...PLAYBOOK, summary: 'Alguien adivinó la clave.' } },
  generated: {
    tool: 'content-pack/1',
    model: 'a-model',
    at: '2026-10-26T02:47:30+00:00',
    review: 'unreviewed',
    notice: 'AI-generated content. Review it before relying on it.',
  },
};

describe('the demo on the web', () => {
  /** What the host of files has. */
  const host = vi.fn<typeof fetch>();
  beforeEach(() => {
    host.mockReset();
    host.mockResolvedValue(new Response('not here', { status: 404 }));
    vi.stubGlobal('fetch', host);
    startDemo();
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  });

  const ask = (path: string, init?: RequestInit) =>
    window.fetch(new URL(path, window.location.origin), init);

  it('answers what the page asks of the API without any server', async () => {
    const res = await ask('/api/alerts?limit=5');
    expect(alertsPageSchema.parse(await res.json()).items).toHaveLength(5);
    expect((await ask('/api/nothing/like/this')).status).toBe(404);
    expect(host).not.toHaveBeenCalled();
  });

  it('leaves the rest to the host of files', async () => {
    await ask('/favicon.ico');
    expect(host).toHaveBeenCalledOnce();
  });

  it('has as many events today as on any other day', () => {
    const day = 24 * 60 * 60 * 1000;
    const { events } = mockDb();
    const between = (from: number, to: number) =>
      events.filter(({ ts }) => {
        const age = (Date.now() - Date.parse(ts)) / day;
        return age >= from && age < to;
      }).length;
    expect(between(0, 1) / between(2, 3)).toBeGreaterThan(0.8);
    expect(between(0, 1) / between(2, 3)).toBeLessThan(1.4);
  });

  it('does not go over all its events once for each of them', async () => {
    // The risk page did, and the browser stopped for ten seconds.
    const goesOver = vi.spyOn(mockDb().events, 'filter');
    expect((await ask('/api/entities?kind=user')).status).toBe(200);
    expect(goesOver.mock.calls.length).toBeLessThan(100);
  });

  it('shows the real guide of a rule, which is a file next to the page', async () => {
    const rule = mockDb().rules.find(({ name }) => name === 'centinela-ssh-bruteforce-success');
    host.mockResolvedValue(Response.json(GUIDE));
    const res = await ask(`/api/rules/${rule?.id}/playbook?lang=es`);
    const guide = playbookResponseSchema.parse(await res.json());
    expect(guide.playbook.summary).toBe('Alguien adivinó la clave.');
    expect(guide.rule).toMatchObject({ title: rule?.title, author: rule?.author });
    expect(host.mock.lastCall?.[0]).toBe(`/playbooks/${rule?.id}.json`);
  });

  it('says that a rule has no guide when there is no such file, or no such rule', async () => {
    const [rule] = mockDb().rules;
    expect((await ask(`/api/rules/${rule?.id}/playbook?lang=en`)).status).toBe(404);
    host.mockClear();
    const nobody = '00000000-0000-4000-8000-000000000000';
    expect((await ask(`/api/rules/${nobody}/playbook?lang=en`)).status).toBe(404);
    expect(host).not.toHaveBeenCalled();
  });

  it('has no markup in what people wrote, which the tests put there', async () => {
    vi.stubEnv('VITE_ONLINE_DEMO', 'true');
    vi.resetModules();
    (await import('../src/demo/start')).startDemo();
    const written = [
      'hosts',
      'connectors',
      'inventory',
      'exceptions?state=past',
      'entities/address/203.0.113.77',
    ];
    for (const path of written) {
      const res = await ask(`/api/${path}`);
      expect(res.status, path).toBe(200);
      expect(await res.text(), path).not.toMatch(/<\w/);
    }
  });

  it('says what people wrote in the language of the page, and in no other', async () => {
    // As in the demo, without the markup that the tests put after some of them.
    vi.stubEnv('VITE_ONLINE_DEMO', 'true');
    vi.resetModules();
    (await import('../src/demo/start')).startDemo();
    const texts: string[] = [];
    const read = async (path: string): Promise<unknown> => {
      const text = await (await ask(`/api/${path}`)).text();
      texts.push(text);
      return JSON.parse(text);
    };
    for (const [language, own, other] of [
      ['en', 0, 1],
      ['es', 1, 0],
    ] as const) {
      document.documentElement.lang = language;
      texts.length = 0;
      const { items } = casePageSchema.parse(await read('cases?state=open,closed'));
      for (const { id } of items) await read(`cases/${id}`);
      for (const path of [
        'actions',
        'destinations',
        'accounts',
        'auth/passkeys',
        'hosts',
        'searches',
        'indicators/lists',
        'exceptions?state=active',
        'exceptions?state=past',
        'entities/host/db-01',
        'entities/user/deploy',
        'entities/address/198.51.100.77',
        'alerts?limit=200&status=closed',
        'alerts?limit=200&status=acknowledged',
      ]) {
        await read(path);
      }
      const all = texts.join('\n');
      // Each one is somewhere: one that nobody says any more does not stay in the list.
      for (const pair of SAID) {
        expect(all, pair[own]).toContain(JSON.stringify(pair[own]));
        expect(all).not.toContain(JSON.stringify(pair[other]));
      }
    }
  });

  it('leaves what a visitor writes as they wrote it', async () => {
    document.documentElement.lang = 'es';
    const res = await ask('/api/cases', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'Somebody is asking for keys' }),
    });
    expect(res.status).toBe(201);
    expect(caseDetailSchema.parse(await res.json()).case.title).toBe('Somebody is asking for keys');
  });

  it('offers the files that a link asks the server for, which here nobody answers', async () => {
    const offered: { name: string; url: string }[] = [];
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: () => 'blob:it' }));
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      offered.push({ name: this.download, url: this.href });
    });
    const follow = (href: string) => {
      const link = document.createElement('a');
      link.setAttribute('download', '');
      link.href = href;
      const inside = link.appendChild(document.createElement('span'));
      document.body.append(link);
      const event = new MouseEvent('click', { bubbles: true, cancelable: true });
      inside.dispatchEvent(event);
      link.remove();
      return event.defaultPrevented;
    };
    expect(follow('/api/events/export?format=ndjson')).toBe(true);
    await vi.waitFor(
      () => expect(offered[0]).toEqual({ name: 'events.ndjson', url: 'blob:it' }),
      20_000,
    );
    // A file next to the page is the business of the browser.
    expect(follow('/logo.svg')).toBe(false);
  });

  it('lets anybody in again, as one of the accounts to see what it sees (S32)', async () => {
    const send = (path: string, body: unknown) =>
      ask(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
    const signIn = async (username: string) => {
      const res = await send('/api/auth/login', { username, password: 'whatever it is' });
      expect(res.status, username).toBe(200);
      return sessionInfoSchema.parse(await res.json());
    };
    expect(await signIn('whoever')).toMatchObject({ username: 'admin', role: 'admin' });
    // One that somebody adds there works too, and begins by choosing its password.
    const added = await send('/api/accounts', { username: 'pedro.soto', role: 'viewer' });
    expect(added.status).toBe(201);
    expect(await signIn('pedro.soto')).toMatchObject({ role: 'viewer', pending: 'password' });
    expect(await signIn('ana.torres')).toMatchObject({ role: 'analyst', secondFactor: true });
    expect(await signIn('luis.vega')).toMatchObject({ role: 'viewer', pending: null });
    expect((await ask('/api/audit')).status).toBe(403);
  });
});

it.each<[Language, RegExp]>([
  ['en', /This is a demo\. The company, the people and the attacks are invented/],
  ['es', /Esto es una demo\. La empresa, las personas y los ataques son inventados/],
])('says in each page that it is a demo (%s)', (language, text) => {
  render(
    <Providers i18n={createI18n(language)} queryClient={createQueryClient()}>
      <DemoNotice />
    </Providers>,
  );
  expect(screen.getByRole('complementary')).toHaveTextContent(text);
  expect(screen.getByRole('link')).toHaveAttribute(
    'href',
    'https://github.com/DavidRamPari/ambar-siem',
  );
});

it('has the policy of the server in the page, but for what only a header can say', () => {
  expect(`${policyInPage}; frame-ancestors 'none'`).toBe(contentSecurityPolicy());
});
