/** Accounts, roles and the second factor in the dashboard (S32). */
import { CSRF_COOKIE, ROLES, accountListSchema, hasRole, type Role } from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import decodeQR from 'qr/decode.js';
import { afterEach, describe, expect, it } from 'vitest';
import {
  MOCK_ACCOUNT_OF,
  MOCK_PASSWORD,
  MOCK_USERNAME,
  MOCK_WRONG_CODE,
  askSecondFactorOf,
  mockSignIn,
} from '../src/features/auth/account-mocks';
import { mockCaseOf } from '../src/features/cases/mocks';
import { addMockOwnRule } from '../src/features/rules/editor/mocks';
import { mockDb } from '../src/mocks/handlers';
import { problem } from '../src/mocks/respond';
import { violations } from './axe';
import { renderApp } from './render';
import { server } from './setup';
import { phoneWindow, wideWindow } from './viewport';

type User = ReturnType<typeof userEvent.setup>;

/** The requests that the server would refuse because of the role, while a test runs. */
const refused: string[] = [];
server.events.on('response:mocked', ({ request, response }) => {
  if (response.status !== 403) return;
  refused.push(`${request.method} ${new URL(request.url).pathname}`);
});

afterEach(() => {
  refused.length = 0;
  document.cookie = `${CSRF_COOKIE}=; Path=/; Secure; Max-Age=0`;
});

const OWN_RULE = `title: Somebody signs in as backup
id: 5f2b1c3d-8a4e-4b6f-9c0d-1e2f3a4b5c6d
description: The backup account is for a program.
logsource:
    product: linux
    service: sshd
detection:
    selection:
        user.name: backup
    condition: selection
level: medium
`;

describe('what each role can do', () => {
  /** Each page with what is on it for the role that it says and for those that can do more. */
  function pages(): Array<{ path: string; for: Array<[role: Role, name: RegExp, as?: 'link']> }> {
    const db = mockDb();
    const own = addMockOwnRule(db, OWN_RULE);
    const alert = db.alerts.find(({ status }) => status === 'new');
    const event = db.events[0];
    const inCase = db.alerts
      .map(({ id }) => mockCaseOf(db, id))
      .find((one) => one?.state === 'open');
    if (!alert || !event || !inCase) throw new Error('fixtures are empty');
    return [
      { path: '/', for: [] },
      { path: '/risk', for: [['analyst', /^Inventory$/]] },
      { path: '/risk/host/db-01', for: [['analyst', /^Save$/]] },
      { path: '/alerts?range=30d&status=new', for: [] },
      {
        path: `/alerts/${alert.id}`,
        for: [
          ['analyst', /^Acknowledge$/],
          ['analyst', /^Close alert$/],
          ['analyst', /^Open a case$/],
          ['analyst', /^Add an exception$/],
        ],
      },
      { path: '/cases', for: [['analyst', /^Open a case$/]] },
      {
        path: `/cases/${inCase.id}`,
        for: [
          ['analyst', /^Change the title$/],
          ['analyst', /^Add to the case$/],
          ['analyst', /^Bring them$/],
          ['analyst', /^Close the case$/],
        ],
      },
      {
        path: `/cases/${inCase.id}/report`,
        for: [['analyst', /^Download the evidence$/, 'link']],
      },
      { path: '/reports', for: [] },
      {
        path: '/events?q=outcome%3Afailure&range=7d',
        for: [
          ['analyst', /^Save search$/],
          ['analyst', /^Download these events as CSV/, 'link'],
        ],
      },
      { path: '/attack', for: [] },
      { path: '/rules', for: [['analyst', /^New rule$/, 'link']] },
      {
        path: `/rules/${own.id}`,
        for: [
          ['analyst', /^Change the rule$/, 'link'],
          ['analyst', /^(Enable|Disable) rule$/],
          ['analyst', /^Delete the rule$/],
          ['analyst', /^Look for it$/],
          ['analyst', /^Add an exception$/],
        ],
      },
      { path: '/exceptions', for: [['analyst', /^Add an exception/]] },
      { path: '/hosts', for: [['admin', /^Add a host$/]] },
      { path: '/connectors', for: [['admin', /^Add a connector$/]] },
      { path: '/threats', for: [['analyst', /^Add a list$/]] },
      { path: '/notifications', for: [['admin', /^Add a destination$/]] },
      { path: '/actions', for: [['admin', /^Add an action$/]] },
      { path: '/account', for: [['viewer', /^(Turn it on|Use another phone)$/]] },
      { path: '/more', for: [] },
    ];
  }

  it.each(ROLES)(
    'is all that %s is offered, and nothing that it opens is refused',
    async (role) => {
      for (const page of pages()) {
        const { unmount } = renderApp({ path: page.path, language: 'en', role });
        await screen.findByRole('heading', { level: 1 });
        const main = screen.getByRole('main');
        for (const [least, name, as = 'button'] of page.for) {
          const where = `${page.path} as ${role}: ${name.source}`;
          if (hasRole(role, least)) {
            expect((await within(main).findAllByRole(as, { name })).length, where).toBeGreaterThan(
              0,
            );
          }
        }
        // What the page brings is here before looking for what it must not have.
        await waitFor(() => expect(main.querySelector('[aria-busy="true"]')).toBeNull());
        await new Promise((resolve) => setTimeout(resolve, 100));
        for (const [least, name, as = 'button'] of page.for) {
          if (hasRole(role, least)) continue;
          expect(within(main).queryByRole(as, { name }), `${page.path} as ${role}`).toBeNull();
        }
        expect(refused, `${page.path} as ${role}`).toEqual([]);
        // What Ámbar says of itself above the alerts, with a link to its page, is no error of this one.
        const errors = within(main)
          .queryAllByRole('alert')
          .filter(
            (alert) => within(alert).queryByRole('link', { name: 'See what it is' }) === null,
          );
        expect(errors, `${page.path} as ${role}`).toEqual([]);
        unmount();
      }
    },
    60_000,
  );

  it('is what the menu has', async () => {
    const adds = { viewer: [], analyst: ['Ingest'], admin: ['Ingest', 'Accounts', 'Security'] };
    for (const role of ROLES) {
      const { unmount } = renderApp({ path: '/rules', language: 'en', role });
      const nav = await screen.findByRole('navigation', { name: 'Main navigation' });
      const has = ['Ingest', 'Accounts', 'Security'].filter(
        (name) => within(nav).queryByRole('link', { name }) !== null,
      );
      expect(has, role).toEqual(adds[role]);
      expect(within(nav).getByRole('link', { name: 'Rules' })).toBeInTheDocument();
      unmount();
    }
  });

  it('is what "More" has on a phone', async () => {
    const restore = phoneWindow();
    try {
      renderApp({ path: '/more', language: 'es', role: 'viewer' });
      const main = screen.getByRole('main');
      expect(await within(main).findByRole('link', { name: 'Reglas' })).toBeInTheDocument();
      expect(within(main).queryByRole('link', { name: 'Cuentas' })).toBeNull();
      expect(within(main).queryByRole('link', { name: 'Seguridad' })).toBeNull();
    } finally {
      restore();
    }
  });

  it.each([
    ['viewer', '/rules/new', 'Your account can only look.'],
    ['viewer', '/ingest', 'Your account can only look.'],
    ['analyst', '/accounts', 'Only an administrator can do this.'],
    ['analyst', '/security', 'Only an administrator can do this.'],
  ] as const)('is said to %s who comes to %s', async (role, path, text) => {
    renderApp({ path, language: 'en', role });
    expect(
      await screen.findByRole('heading', {
        level: 1,
        name: 'Your account does not open this page',
      }),
    ).toBeInTheDocument();
    expect(screen.getByText(new RegExp(text))).toBeInTheDocument();
    expect(refused).toEqual([]);
  });

  it('leaves the alerts to look at, without boxes to tick, for whoever only looks', async () => {
    const restore = wideWindow();
    try {
      const { unmount } = renderApp({ path: '/alerts?range=30d', language: 'en', role: 'viewer' });
      const table = await screen.findByRole('table', { name: 'Alerts, newest first' });
      await waitFor(() => expect(within(table).getAllByRole('row').length).toBeGreaterThan(2));
      expect(within(table).queryByRole('checkbox')).toBeNull();
      expect(screen.queryByRole('button', { name: 'Acknowledge' })).toBeNull();
      unmount();
      renderApp({ path: '/alerts?range=30d', language: 'en', role: 'analyst' });
      expect((await screen.findAllByRole('checkbox')).length).toBeGreaterThan(2);
    } finally {
      restore();
    }
  });

  it('is asked again when the server refuses something, since it may have changed', async () => {
    const user = userEvent.setup();
    const rule = mockDb().rules[0];
    renderApp({ path: `/rules/${rule?.id}`, language: 'en', role: 'analyst' });
    const disable = await screen.findByRole('button', { name: 'Disable rule' });
    // An administrator changed the role of this account while the page was open.
    server.use(
      http.patch('/api/rules/:id', () =>
        problem(403, 'Forbidden', undefined, [{ path: 'role', message: 'needs analyst' }]),
      ),
      http.get('/api/auth/me', () =>
        HttpResponse.json({ ...mockSignIn(MOCK_ACCOUNT_OF.analyst), role: 'viewer' }),
      ),
    );
    await user.click(disable);
    expect(await screen.findByText(/Its role may have changed/)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Disable rule' })).toBeNull());
  });
});

async function signIn(user: User, username: string, password = MOCK_PASSWORD) {
  await user.type(await screen.findByLabelText('User name'), username);
  await user.type(screen.getByLabelText('Password'), password);
  await user.click(screen.getByRole('button', { name: 'Sign in' }));
}

describe('signing in with a second factor', () => {
  it('asks for the code in a second step, and opens the page that was asked for', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/rules', language: 'en', auth: 'signed-out' });
    await signIn(user, MOCK_ACCOUNT_OF.analyst);
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Write the code' }),
    ).toBeInTheDocument();
    const code = screen.getByLabelText('Code');
    expect(code).toHaveFocus();
    expect(code).toHaveAttribute('autocomplete', 'one-time-code');
    expect(code).toHaveAttribute('inputmode', 'numeric');

    await user.click(screen.getByRole('button', { name: 'Continue' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Write the code.');
    await user.type(code, MOCK_WRONG_CODE);
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('That code is not right.');
    // Another one is on its way: the field is empty for it.
    expect(code).toHaveValue('');

    await user.type(code, '123 456{Enter}');
    expect(await screen.findByRole('heading', { level: 1, name: 'Rules' })).toBeInTheDocument();
    expect(router.state.location.pathname).toBe('/rules');
    expect(screen.getByRole('link', { name: MOCK_ACCOUNT_OF.analyst })).toBeInTheDocument();
  });

  it('takes a recovery code from whoever does not have the phone', async () => {
    const user = userEvent.setup();
    mockSignIn(MOCK_ACCOUNT_OF.analyst);
    const { codes } = (await (
      await fetch('/api/auth/recovery-codes', {
        method: 'POST',
        body: JSON.stringify({ password: MOCK_PASSWORD, code: '123456' }),
      })
    ).json()) as { codes: string[] };
    renderApp({ path: '/login', language: 'en', auth: 'signed-out' });
    await signIn(user, MOCK_ACCOUNT_OF.analyst);
    await user.click(await screen.findByRole('button', { name: 'I don’t have my phone' }));
    const field = screen.getByLabelText('Recovery code');
    expect(field).toHaveFocus();
    await user.type(field, 'aaaa-bbbb-cccc-dddd{Enter}');
    expect(await screen.findByRole('alert')).toHaveTextContent('or it was already used');
    await user.type(field, `${codes[0]}{Enter}`);
    expect(await screen.findByRole('heading', { level: 1, name: 'Overview' })).toBeInTheDocument();
  });

  it('goes back to the first step, with nothing of whoever was there', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/login', language: 'es', auth: 'signed-out' });
    await user.type(await screen.findByLabelText('Usuario'), MOCK_ACCOUNT_OF.analyst);
    await user.type(screen.getByLabelText('Contraseña'), MOCK_PASSWORD);
    await user.click(screen.getByRole('button', { name: 'Iniciar sesión' }));
    await user.click(await screen.findByRole('button', { name: 'Entrar con otra cuenta' }));
    expect(screen.getByLabelText('Usuario')).toHaveValue('');
    expect(screen.getByLabelText('Contraseña')).toHaveValue('');
  });

  it.each([
    [429, 'code-locked', 'Too many wrong codes. Try again in 2 min, or use a recovery code.'],
    [401, 'code-unreadable', 'This server can no longer read the codes of this account.'],
  ])('says in words a %i for %s', async (status, reason, text) => {
    const user = userEvent.setup();
    renderApp({ path: '/login', language: 'en', auth: 'signed-out' });
    await signIn(user, MOCK_ACCOUNT_OF.analyst);
    await screen.findByLabelText('Code');
    server.use(
      http.post('/api/auth/login', () => {
        const answer = problem(status, 'No', undefined, [{ path: reason, message: reason }]);
        answer.headers.set('Retry-After', '120');
        return answer;
      }),
    );
    await user.type(screen.getByLabelText('Code'), '123456{Enter}');
    expect(await screen.findByRole('alert')).toHaveTextContent(text);
  });
});

describe('what comes before anything else', () => {
  it('a password in the place of the temporary one, and then the page that was asked for', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/rules', language: 'en', auth: 'signed-out' });
    await signIn(user, 'marta.rios');
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Choose your password' }),
    ).toBeInTheDocument();
    expect(screen.queryByRole('navigation')).toBeNull();

    const write = async (next: string, again = next) => {
      for (const [label, text] of [
        ['The password that you were given', MOCK_PASSWORD],
        ['New password', next],
        ['New password, once more', again],
      ] as const) {
        const field = screen.getByLabelText(label);
        await user.clear(field);
        await user.type(field, text);
      }
      await user.click(screen.getByRole('button', { name: 'Change password' }));
    };
    await user.click(screen.getByRole('button', { name: 'Change password' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Fill in the three fields.');
    for (const [next, again, text] of [
      ['a long enough one', 'a long enough two', 'not the same in both fields'],
      ['short', 'short', 'too short'],
      [MOCK_PASSWORD, MOCK_PASSWORD, 'the one that you already have'],
      ['i am marta.rios here', 'i am marta.rios here', 'has your user name in it'],
      ['abababababababab', 'abababababababab', 'repeats the same few characters'],
    ] as const) {
      await write(next, again);
      await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(text));
      expect(screen.getByLabelText('New password')).toHaveAttribute('aria-invalid', 'true');
    }
    await write('correct horse battery');
    expect(await screen.findByRole('heading', { level: 1, name: 'Rules' })).toBeInTheDocument();
    expect(router.state.location.pathname).toBe('/rules');
    // Nothing else was asked of the server until then.
    expect(refused).toEqual([]);
  }, 20_000);

  it('the second factor, where the server asks for it, with its codes kept', async () => {
    const user = userEvent.setup();
    askSecondFactorOf(['admin']);
    renderApp({ path: '/', language: 'en', auth: 'fetch' });
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Turn on the second factor' }),
    ).toBeInTheDocument();
    await user.type(screen.getByLabelText('Your password'), `${MOCK_PASSWORD}{Enter}`);
    await user.type(await screen.findByLabelText('Code that the app shows'), '123456{Enter}');
    // It is on, but the codes are seen only now: the dashboard waits.
    const codes = await screen.findByRole('list', { name: 'Keep these recovery codes' });
    expect(within(codes).getAllByRole('listitem')).toHaveLength(10);
    expect(screen.queryByRole('heading', { name: 'Overview' })).toBeNull();
    await user.click(screen.getByRole('button', { name: 'I kept them' }));
    expect(await screen.findByRole('heading', { level: 1, name: 'Overview' })).toBeInTheDocument();
  });

  it('both, one after the other', async () => {
    const user = userEvent.setup();
    askSecondFactorOf(['analyst', 'admin']);
    renderApp({ path: '/login', language: 'es', auth: 'signed-out' });
    await user.type(await screen.findByLabelText('Usuario'), 'marta.rios');
    await user.type(screen.getByLabelText('Contraseña'), `${MOCK_PASSWORD}{Enter}`);
    await user.type(await screen.findByLabelText('La contraseña que te dieron'), MOCK_PASSWORD);
    await user.type(screen.getByLabelText('Contraseña nueva'), 'caballo pila grapa');
    await user.type(
      screen.getByLabelText('Contraseña nueva, otra vez'),
      'caballo pila grapa{Enter}',
    );
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Activa el segundo factor' }),
    ).toBeInTheDocument();
  });
});

/** What a camera would read in the picture on the screen. */
function readPicture(svg: Element): string {
  const size = Number(svg.getAttribute('viewBox')?.split(' ')[2]);
  const scale = 4;
  const side = size * scale;
  const data = new Uint8ClampedArray(side * side * 4).fill(255);
  const path = svg.querySelector('path')?.getAttribute('d') ?? '';
  for (const [, x, y, length] of path.matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+z/g)) {
    for (let row = Number(y) * scale; row < (Number(y) + 1) * scale; row += 1) {
      const from = row * side + Number(x) * scale;
      for (let i = from; i < from + Number(length) * scale; i += 1) data.fill(0, i * 4, i * 4 + 3);
    }
  }
  return decodeQR({ width: side, height: side, data }, { timeLimit: 5_000 });
}

describe('one’s own account', () => {
  it('opens from the name at the foot of the menu, for every role', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/', language: 'en', role: 'viewer' });
    await user.click(await screen.findByRole('link', { name: MOCK_ACCOUNT_OF.viewer }));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Your account' }),
    ).toBeInTheDocument();
    const main = screen.getByRole('main');
    expect(within(main).getByText('Luis Vega')).toBeInTheDocument();
    expect(within(main).getByText('Read only')).toBeInTheDocument();
    expect(
      within(main).getByText('You see alerts, events and rules, and change nothing.'),
    ).toBeVisible();
  });

  it('turns on the second factor with the picture, and off with a code', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/account', language: 'en', role: 'viewer' });
    await user.click(await screen.findByRole('button', { name: 'Turn it on' }));
    const password = screen.getByLabelText('Your password');
    await user.type(password, 'not this one{Enter}');
    expect(await screen.findByRole('alert')).toHaveTextContent('That is not your password.');
    await user.clear(password);
    await user.type(password, `${MOCK_PASSWORD}{Enter}`);

    const picture = await screen.findByRole('img', { name: 'QR code for your authenticator app' });
    expect(screen.getByRole('heading', { name: 'Scan this with your phone' })).toHaveFocus();
    const uri = new URL(readPicture(picture));
    expect(uri.protocol).toBe('otpauth:');
    expect(decodeURIComponent(uri.pathname)).toContain(MOCK_ACCOUNT_OF.viewer);
    const typed = screen.getByText(/^[A-Z2-7]{4}( [A-Z2-7]{4})+$/).textContent;
    expect(uri.searchParams.get('secret')).toBe(typed.replaceAll(' ', ''));

    const code = screen.getByLabelText('Code that the app shows');
    await user.type(code, `${MOCK_WRONG_CODE}{Enter}`);
    expect(await screen.findByRole('alert')).toHaveTextContent('Check that the clock');
    await user.clear(code);
    await user.type(code, '123456{Enter}');
    await screen.findByRole('list', { name: 'Keep these recovery codes' });
    await user.click(screen.getByRole('button', { name: 'I kept them' }));
    expect(await screen.findByText('The second factor is on.')).toBeInTheDocument();
    expect(screen.getByText(/You have 10 recovery codes left/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Turn it off' }));
    await user.type(screen.getByLabelText('Your password'), MOCK_PASSWORD);
    await user.type(screen.getByLabelText('Code from the app, or a recovery code'), '654321');
    await user.click(screen.getByRole('button', { name: 'Turn it off' }));
    expect(await screen.findByText('The second factor is off.')).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: 'Turn it on' })).toBeInTheDocument();
  });

  it('gives other recovery codes, which are copied or downloaded', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/account', language: 'es', role: 'analyst' });
    expect(await screen.findByText(/Te quedan 3 códigos/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Nuevos códigos de recuperación' }));
    // The password alone would be a way around the second factor in a browser left open.
    await user.type(screen.getByLabelText('Tu contraseña'), `${MOCK_PASSWORD}{Enter}`);
    expect(screen.getByRole('button', { name: 'Nuevos códigos de recuperación' })).toBeDisabled();
    const code = screen.getByLabelText('Código de la app o de recuperación');
    await user.type(code, `${MOCK_WRONG_CODE}{Enter}`);
    expect(await screen.findByRole('alert')).toHaveTextContent('Revisa que la hora');
    expect(code).toHaveValue('');
    await user.type(code, '123456{Enter}');
    const codes = await screen.findByRole('list', { name: 'Guarda estos códigos de recuperación' });
    const first = within(codes).getAllByRole('listitem')[0]?.textContent ?? '';
    expect(first).toMatch(/^\w{4}(-\w{4}){3}$/);
    await user.click(screen.getByRole('button', { name: 'Copiarlos' }));
    await waitFor(async () => {
      const copied = await navigator.clipboard.readText();
      expect(copied).toContain(first);
      expect(copied).toContain(MOCK_ACCOUNT_OF.analyst);
    });
    await user.click(screen.getByRole('button', { name: 'Ya los guardé' }));
    expect(await screen.findByText(/Te quedan 10 códigos/)).toBeInTheDocument();
  });

  it('asks for a code of the phone that there is before it goes to another', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/account', language: 'en', role: 'analyst' });
    await user.click(await screen.findByRole('button', { name: 'Use another phone' }));
    expect(screen.getByText(/Write your password and a code to go on/)).toBeInTheDocument();
    const next = screen.getByRole('button', { name: 'Next' });
    await user.type(screen.getByLabelText('Your password'), MOCK_PASSWORD);
    expect(next).toBeDisabled();
    const code = screen.getByLabelText('Code from the app, or a recovery code');
    await user.type(code, `${MOCK_WRONG_CODE}{Enter}`);
    expect(await screen.findByRole('alert')).toHaveTextContent('Check that the clock');
    await user.type(code, '123456{Enter}');
    expect(
      await screen.findByRole('img', { name: 'QR code for your authenticator app' }),
    ).toBeInTheDocument();
  });

  it('does not offer to turn it off where the server asks for it', async () => {
    askSecondFactorOf(['analyst', 'admin']);
    renderApp({ path: '/account', language: 'en', role: 'analyst' });
    expect(await screen.findByText(/This server asks for it/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Turn it off' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Use another phone' })).toBeInTheDocument();
  });

  it('changes its password, but for the one of the configuration', async () => {
    const user = userEvent.setup();
    const { unmount } = renderApp({ path: '/account', language: 'en', role: 'admin' });
    expect(await screen.findByText(/in ADMIN_PASSWORD_HASH/)).toBeInTheDocument();
    expect(screen.queryByLabelText('New password')).toBeNull();
    unmount();
    renderApp({ path: '/account', language: 'en', role: 'viewer' });
    await user.type(await screen.findByLabelText('Current password'), MOCK_PASSWORD);
    await user.type(screen.getByLabelText('New password'), 'correct horse battery');
    await user.type(screen.getByLabelText('New password, once more'), 'correct horse battery');
    await user.click(screen.getByRole('button', { name: 'Change password' }));
    expect(await screen.findByText(/Password changed/)).toBeInTheDocument();
    expect(screen.getByLabelText('New password')).toHaveValue('');
  });
});

describe('the accounts of the others', () => {
  /** The row of an account, as it is now. */
  const rowOf = (username: string) => screen.findByRole('row', { name: username });
  const stored = async (username: string) =>
    accountListSchema
      .parse(await (await fetch('/api/accounts')).json())
      .items.find((account) => account.username === username);

  it('are listed with what each one can do, and names stay text', async () => {
    const { container } = renderApp({ path: '/accounts', language: 'en' });
    const ana = await rowOf(MOCK_ACCOUNT_OF.analyst);
    expect(within(ana).getByText('Ana Torres')).toBeInTheDocument();
    expect(within(ana).getByText('Analyst')).toBeInTheDocument();
    expect(within(ana).getByText('On')).toBeInTheDocument();
    expect(within(await rowOf('marta.rios')).getByText('Temporary password')).toBeInTheDocument();
    expect(within(await rowOf('marta.rios')).getByText('Never')).toBeInTheDocument();
    expect(within(await rowOf('night.shift')).getByText('Disabled')).toBeInTheDocument();
    const own = screen.getByRole('row', { name: MOCK_USERNAME });
    expect(within(own).getByText('You')).toBeInTheDocument();
    expect(container.querySelector('script')).toBeNull();
  });

  it('adds one, whose password is shown once and has to be changed', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/accounts', language: 'en' });
    await user.click(await screen.findByRole('button', { name: 'Add account' }));
    const drawer = screen.getByRole('dialog', { name: 'Add an account' });
    const add = within(drawer).getByRole('button', { name: 'Add account' });
    await user.click(add);
    expect(await within(drawer).findByRole('alert')).toHaveTextContent('needs 1 to 64 letters');
    const username = within(drawer).getByLabelText('User name');
    expect(username).toHaveAttribute('aria-invalid', 'true');
    await user.type(username, 'ANA.torres');
    await user.click(add);
    await waitFor(() =>
      expect(within(drawer).getByRole('alert')).toHaveTextContent('Another account has that'),
    );
    await user.clear(username);
    await user.type(username, 'pedro.soto');
    await user.type(within(drawer).getByLabelText('Name of the person'), 'Pedro Soto');
    expect(within(drawer).getByRole('radio', { name: 'Analyst' })).toBeChecked();
    await user.click(within(drawer).getByRole('radio', { name: 'Read only' }));
    await user.click(add);

    const box = (await within(drawer).findByText('pedro.soto has an account')).closest(
      '[role="status"]',
    ) as HTMLElement;
    expect(box).toHaveFocus();
    const password = within(box).getByLabelText('Temporary password').textContent;
    expect(password).toMatch(/^\w{4}(-\w{4}){3}$/);
    await user.click(within(box).getByRole('button', { name: 'Done' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.queryByText(password)).toBeNull();
    const row = await rowOf('pedro.soto');
    expect(within(row).getByText('Read only')).toBeInTheDocument();
    expect(await stored('pedro.soto')).toMatchObject({ role: 'viewer', createdBy: MOCK_USERNAME });
  });

  it('changes what one can do, at once', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/accounts', language: 'en' });
    await user.click(await rowOf(MOCK_ACCOUNT_OF.viewer));
    const drawer = screen.getByRole('dialog', { name: 'Luis Vega (luis.vega)' });
    expect(within(drawer).getByRole('radio', { name: 'Read only' })).toBeChecked();
    await user.click(within(drawer).getByRole('radio', { name: 'Analyst' }));
    await waitFor(() =>
      expect(within(drawer).getByRole('radio', { name: 'Analyst' })).toBeChecked(),
    );
    expect(await stored(MOCK_ACCOUNT_OF.viewer)).toMatchObject({ role: 'analyst' });
  });

  it('gives a password, turns off a second factor and closes the door, asking first', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/accounts', language: 'en' });
    const name = MOCK_ACCOUNT_OF.analyst;
    await user.click(await rowOf(name));
    const drawer = screen.getByRole('dialog', { name: 'Ana Torres (ana.torres)' });
    const press = async (label: string) => {
      await user.click(within(drawer).getByRole('button', { name: label }));
      await user.click(within(drawer).getByRole('button', { name: `Yes, do it: ${label}` }));
    };

    await user.click(within(drawer).getByRole('button', { name: 'Give a new password' }));
    await user.click(within(drawer).getByRole('button', { name: 'Cancel' }));
    expect(await stored(name)).toMatchObject({ temporaryUntil: null });
    await press('Give a new password');
    expect(await within(drawer).findByLabelText('Temporary password')).toBeInTheDocument();

    await press('Turn off the second factor');
    await waitFor(() =>
      expect(
        within(drawer).queryByRole('button', { name: 'Turn off the second factor' }),
      ).toBeNull(),
    );
    await press('Disable the account');
    expect(
      await within(drawer).findByRole('button', { name: 'Enable the account' }),
    ).toBeInTheDocument();
    expect(within(drawer).getByRole('radio', { name: 'Analyst' })).toBeDisabled();
    const account = await stored(name);
    expect(account).toMatchObject({ secondFactor: false });
    expect(account?.temporaryUntil).not.toBeNull();
    expect(account?.disabledAt).not.toBeNull();
  });

  it('leaves alone one’s own and the one of the configuration', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/accounts', language: 'en' });
    await user.click(await screen.findByRole('row', { name: MOCK_USERNAME }));
    const drawer = screen.getByRole('dialog', { name: MOCK_USERNAME });
    expect(within(drawer).getByText(/This is the account of ADMIN_USERNAME/)).toBeInTheDocument();
    for (const radio of within(drawer).getAllByRole('radio')) expect(radio).toBeDisabled();
    expect(within(drawer).queryByRole('button', { name: /Disable|password/ })).toBeNull();
  });
});

describe('accessibility of what opens (axe-core, WCAG 2.2 A and AA)', () => {
  it('has no violations while signing in for the first time, in any step', async () => {
    const user = userEvent.setup();
    askSecondFactorOf(['analyst', 'admin']);
    renderApp({ path: '/login', language: 'es', auth: 'signed-out' });
    await user.type(await screen.findByLabelText('Usuario'), 'marta.rios');
    await user.type(screen.getByLabelText('Contraseña'), `${MOCK_PASSWORD}{Enter}`);
    const given = await screen.findByLabelText('La contraseña que te dieron');
    await user.click(screen.getByRole('button', { name: 'Cambiar contraseña' }));
    expect(await violations(), 'password').toEqual([]);
    await user.type(given, MOCK_PASSWORD);
    await user.type(screen.getByLabelText('Contraseña nueva'), 'caballo pila grapa');
    const again = screen.getByLabelText('Contraseña nueva, otra vez');
    await user.type(again, 'caballo pila grapa{Enter}');
    await user.type(await screen.findByLabelText('Tu contraseña'), 'caballo pila grapa{Enter}');
    const code = await screen.findByLabelText('Código que muestra la app');
    expect(await violations(), 'picture').toEqual([]);
    await user.type(code, '123456{Enter}');
    await screen.findByRole('list', { name: 'Guarda estos códigos de recuperación' });
    expect(await violations(), 'recovery codes').toEqual([]);
  }, 20_000);

  it('has none in the step of the code, nor in the drawers of the accounts', async () => {
    const user = userEvent.setup();
    const { unmount } = renderApp({ path: '/login', language: 'en', auth: 'signed-out' });
    await signIn(user, MOCK_ACCOUNT_OF.analyst);
    await screen.findByLabelText('Code');
    expect(await violations(), 'code').toEqual([]);
    unmount();

    renderApp({ path: '/accounts', language: 'en' });
    await user.click(await screen.findByRole('row', { name: MOCK_ACCOUNT_OF.analyst }));
    await user.click(screen.getByRole('button', { name: 'Give a new password' }));
    expect(await violations(), 'one account').toEqual([]);
    await user.click(screen.getByRole('button', { name: /^Yes, do it/ }));
    await screen.findByLabelText('Temporary password');
    expect(await violations(), 'its password').toEqual([]);
    await user.keyboard('{Escape}');
    await user.click(screen.getByRole('button', { name: 'Add account' }));
    expect(await violations(), 'another account').toEqual([]);
  }, 20_000);
});
