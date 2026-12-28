/** Passkeys, and where one's own account is open (S40), with a browser that answers as told. */
import type { PasskeyCreateBody } from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { HttpResponse, http } from 'msw';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  MOCK_PASSWORD,
  MOCK_WRONG_CODE,
  mockSignIn,
  offerPasskeys,
} from '../src/features/auth/account-mocks';
import { MOCK_CHALLENGE } from '../src/features/auth/passkey-mocks';
import { browserName } from '../src/lib/browser-name';
import { violations } from './axe';
import { renderApp } from './render';
import { server } from './setup';

const bytes = (text: string) => new TextEncoder().encode(text).buffer;
const plain = (data: BufferSource) =>
  new TextDecoder().decode(data instanceof ArrayBuffer ? data : data.buffer);
/** What the mock knows as the "Office laptop" of the administrator. */
const OFFICE_LAPTOP = 'office-laptop';

/** What a browser gives a page, as far as the page reads it. */
class FakeCredential {
  readonly rawId: ArrayBuffer;
  readonly response: object;

  constructor(id: string, response: object) {
    this.rawId = bytes(id);
    this.response = response;
  }
}
const made = (id = 'a-new-one') =>
  new FakeCredential(id, {
    clientDataJSON: bytes('client'),
    getAuthenticatorData: () => bytes('data'),
    getPublicKey: () => bytes('key'),
    getPublicKeyAlgorithm: () => -7,
  });
const signed = (id: string) =>
  new FakeCredential(id, {
    clientDataJSON: bytes('client'),
    authenticatorData: bytes('data'),
    signature: bytes('signature'),
  });

const create = vi.fn<(asked: CredentialCreationOptions) => Promise<FakeCredential | null>>();
const get = vi.fn<(asked: CredentialRequestOptions) => Promise<FakeCredential | null>>();
const noPasskeys = Object.getOwnPropertyDescriptor(navigator, 'credentials');

beforeEach(() => {
  create.mockReset().mockResolvedValue(made());
  get.mockReset().mockResolvedValue(signed(OFFICE_LAPTOP));
  vi.stubGlobal('PublicKeyCredential', FakeCredential);
  vi.stubGlobal('isSecureContext', true);
  Object.defineProperty(navigator, 'credentials', { configurable: true, value: { create, get } });
});
afterEach(() => {
  vi.unstubAllGlobals();
  if (noPasskeys) Object.defineProperty(navigator, 'credentials', noPasskeys);
  else Reflect.deleteProperty(navigator, 'credentials');
});

const panel = async (name: string) => within(await screen.findByRole('region', { name }));
const refused = (name: string) => new DOMException('no', name);

describe('signing in with a passkey', () => {
  const open = async () => {
    offerPasskeys();
    renderApp({ path: '/login?next=%2Frules', auth: 'signed-out', language: 'en' });
    return screen.findByRole('button', { name: 'Sign in with a passkey' });
  };

  it('is not offered until somebody has one, nor where the browser has none', async () => {
    const first = renderApp({ path: '/login', auth: 'signed-out', language: 'en' });
    expect(await screen.findByLabelText('User name')).toBeVisible();
    await waitFor(() => expect(first.queryClient.isFetching()).toBe(0));
    expect(screen.queryByRole('button', { name: /passkey/ })).not.toBeInTheDocument();
    first.unmount();

    offerPasskeys();
    vi.stubGlobal('PublicKeyCredential', undefined);
    const second = renderApp({ path: '/login', auth: 'signed-out', language: 'en' });
    expect(await screen.findByLabelText('User name')).toBeVisible();
    await waitFor(() => expect(second.queryClient.isFetching()).toBe(0));
    expect(screen.queryByRole('button', { name: /passkey/ })).not.toBeInTheDocument();
  });

  it('asks the browser for one of this page, and goes on to the page that was asked for', async () => {
    const user = userEvent.setup();
    const button = await open();
    expect(await violations()).toEqual([]);
    await user.click(button);
    expect(await screen.findByRole('heading', { level: 1, name: 'Rules' })).toBeVisible();
    const asked = get.mock.calls[0]?.[0].publicKey;
    expect(asked?.userVerification).toBe('required');
    // Without a list of them the browser shows those that it has, and nobody writes a name.
    expect(asked?.allowCredentials).toBeUndefined();
    expect(btoa(plain(asked?.challenge ?? new ArrayBuffer(0))).replace(/=+$/, '')).toBe(
      MOCK_CHALLENGE,
    );
  });

  it('says what happened when it does not', async () => {
    const user = userEvent.setup();
    const button = await open();
    const says = async (text: RegExp) => {
      await user.click(button);
      expect(await screen.findByText(text)).toBeVisible();
      await waitFor(() => expect(button).toBeEnabled());
    };
    get.mockRejectedValueOnce(refused('NotAllowedError'));
    await says(/^Nothing was signed\./);
    get.mockRejectedValueOnce(refused('SecurityError'));
    await says(/^This browser could not use a passkey here\./);
    get.mockResolvedValueOnce(signed('of-nobody'));
    await says(/^That passkey opens no account here\./);
    for (const [reason, text] of [
      ['passkey-late', /^That took too long\./],
      ['passkey-wrong', /^That passkey could not be checked\./],
      ['passkey-copied', /^That passkey has been used in another device/],
    ] as const) {
      server.use(
        http.post(
          '/api/auth/login/passkey',
          () =>
            HttpResponse.json(
              {
                type: 'about:blank',
                title: 'Unauthorized',
                status: 401,
                errors: [{ path: reason, message: reason }],
              },
              { status: 401, headers: { 'Content-Type': 'application/problem+json' } },
            ),
          { once: true },
        ),
      );
      await says(text);
    }
    expect(screen.getByLabelText('User name')).toBeVisible();
  });
});

describe('one’s own passkeys', () => {
  const open = async (options: Parameters<typeof renderApp>[0] = {}) => {
    renderApp({ path: '/account', language: 'en', ...options });
    return panel('Passkeys');
  };

  it('are made with the password again, and then the browser asks', async () => {
    const user = userEvent.setup();
    const kept: PasskeyCreateBody[] = [];
    server.events.on('request:start', ({ request }) => {
      if (request.method === 'POST' && request.url.endsWith('/api/auth/passkeys')) {
        void request
          .clone()
          .json()
          .then((body) => kept.push(body as PasskeyCreateBody));
      }
    });
    const own = await open();
    expect(await own.findByText('Office laptop')).toBeVisible();
    await user.click(own.getByRole('button', { name: 'Add a passkey' }));
    const name = own.getByLabelText('What to call it');
    await user.clear(name);
    await user.click(own.getByRole('button', { name: 'Make it' }));
    expect(own.getByRole('alert')).toHaveTextContent('Fill in everything first.');
    await user.type(name, '<b>My phone</b>');
    await user.type(own.getByLabelText('Your password'), 'not this one');
    await user.click(own.getByRole('button', { name: 'Make it' }));
    expect(await own.findByText('That is not your password.')).toBeVisible();
    expect(create).not.toHaveBeenCalled();

    await user.clear(own.getByLabelText('Your password'));
    await user.type(own.getByLabelText('Your password'), MOCK_PASSWORD);
    expect(await violations()).toEqual([]);
    await user.click(own.getByRole('button', { name: 'Make it' }));
    expect(await screen.findByText('The passkey is ready. You can sign in with it.')).toBeVisible();
    expect(await own.findByText('<b>My phone</b>')).toBeVisible();
    expect(own.getByText('It is in all your devices.')).toBeVisible();

    const asked = create.mock.calls[0]?.[0].publicKey;
    expect(asked).toMatchObject({
      attestation: 'none',
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      user: { name: 'admin', displayName: 'admin' },
    });
    expect(asked?.pubKeyCredParams.map(({ alg }) => alg)).toEqual([-7, -8, -257]);
    expect(asked?.excludeCredentials?.map(({ id }) => plain(id))).toEqual([OFFICE_LAPTOP]);
    expect(kept).toEqual([
      {
        name: '<b>My phone</b>',
        credentialId: btoa('a-new-one'),
        clientData: 'Y2xpZW50',
        authenticatorData: 'ZGF0YQ',
        publicKey: 'a2V5',
        algorithm: -7,
      },
    ]);
  });

  it('ask for a code too when the account has the second factor', async () => {
    const user = userEvent.setup();
    const own = await open({ role: 'analyst' });
    await user.click(await own.findByRole('button', { name: 'Add a passkey' }));
    await user.type(own.getByLabelText('Your password'), MOCK_PASSWORD);
    const code = own.getByLabelText('Code from the app, or a recovery code');
    await user.type(code, MOCK_WRONG_CODE);
    await user.click(own.getByRole('button', { name: 'Make it' }));
    expect(await own.findByText(/^That code is not right\./)).toBeVisible();
    await user.type(code, '123456');
    await user.click(own.getByRole('button', { name: 'Make it' }));
    expect(await screen.findByText('The passkey is ready. You can sign in with it.')).toBeVisible();
  });

  it('say why none was made', async () => {
    const user = userEvent.setup();
    const own = await open();
    await user.click(await own.findByRole('button', { name: 'Add a passkey' }));
    for (const [name, text] of [
      ['NotAllowedError', /^No passkey was made\./],
      ['InvalidStateError', /^This device has a passkey of your account already\./],
      ['NotSupportedError', /^This browser could not make a passkey here\./],
    ] as const) {
      create.mockRejectedValueOnce(refused(name));
      await user.type(own.getByLabelText('Your password'), MOCK_PASSWORD);
      await user.click(own.getByRole('button', { name: 'Make it' }));
      expect(await own.findByText(text)).toBeVisible();
      await user.clear(own.getByLabelText('Your password'));
    }
  });

  it('are removed with a second click', async () => {
    const user = userEvent.setup();
    const own = await open();
    await user.click(
      await own.findByRole('button', { name: 'Remove the passkey "Office laptop"' }),
    );
    await user.click(
      own.getByRole('button', { name: 'Yes, remove it: the passkey "Office laptop"' }),
    );
    await waitFor(() => expect(own.queryByText('Office laptop')).not.toBeInTheDocument());
  });

  it('say why there cannot be any here', async () => {
    vi.stubGlobal('PublicKeyCredential', undefined);
    const own = await open();
    expect(await own.findByText(/^There are none in this browser/)).toBeVisible();
    expect(own.queryByRole('button', { name: 'Add a passkey' })).not.toBeInTheDocument();
    // Those that there are can go anyway.
    expect(await own.findByRole('button', { name: /^Remove the passkey/ })).toBeEnabled();
  });

  it('end with another password, and the page says so before', async () => {
    renderApp({ path: '/account', language: 'en', role: 'viewer' });
    const password = await panel('Password');
    expect(password.queryByText(/your passkeys stop working too/)).not.toBeInTheDocument();
    const user = userEvent.setup();
    const own = await panel('Passkeys');
    await user.click(await own.findByRole('button', { name: 'Add a passkey' }));
    await user.type(own.getByLabelText('Your password'), MOCK_PASSWORD);
    await user.click(own.getByRole('button', { name: 'Make it' }));
    expect(await password.findByText(/your passkeys stop working too/)).toBeVisible();

    const next = 'a phrase of several words';
    await user.type(password.getByLabelText('Current password'), MOCK_PASSWORD);
    await user.type(password.getByLabelText('New password'), next);
    await user.type(password.getByLabelText('New password, once more'), next);
    await user.click(password.getByRole('button', { name: 'Change password' }));
    await waitFor(() =>
      expect(own.queryByRole('button', { name: /^Remove the passkey/ })).not.toBeInTheDocument(),
    );
    expect(password.queryByText(/your passkeys stop working too/)).not.toBeInTheDocument();
  });
});

describe('where one’s own account is open', () => {
  it('says which browser and from where, and closes them', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/account', language: 'en' });
    const open = await panel('Where your account is open');
    expect(await open.findByText('This one')).toBeVisible();
    expect(open.getByText('Safari on iPhone')).toBeVisible();
    expect(open.getByText(/from 198\.51\.100\.44\. With a passkey\.$/)).toBeVisible();
    await user.click(
      open.getByRole('button', { name: /^Close it: Safari on iPhone, open since / }),
    );
    await waitFor(() => expect(open.queryByText('Safari on iPhone')).not.toBeInTheDocument());
    // With one alone its own button is enough.
    expect(open.queryByRole('button', { name: 'Close all but this one' })).not.toBeInTheDocument();
    expect(open.getByText('Firefox on Windows')).toBeVisible();
  });

  it('closes all but this one at once', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/account', language: 'en' });
    const open = await panel('Where your account is open');
    await user.click(await open.findByRole('button', { name: 'Close all but this one' }));
    await waitFor(() => expect(open.getAllByRole('listitem')).toHaveLength(1));
    expect(open.getByText('This one')).toBeVisible();
    expect(mockSignIn('admin')?.username).toBe('admin');
  });

  it('says so when it could not', async () => {
    const user = userEvent.setup();
    server.use(
      http.post('/api/auth/sessions/end-others', () => new HttpResponse(null, { status: 500 })),
    );
    renderApp({ path: '/account', language: 'en' });
    const open = await panel('Where your account is open');
    await user.click(await open.findByRole('button', { name: 'Close all but this one' }));
    expect(await screen.findByRole('alert')).toBeVisible();
    expect(open.getAllByRole('listitem')).toHaveLength(3);
  });
});

describe('the name of a browser', () => {
  it.each([
    [
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0',
      'Edge',
      'Windows',
    ],
    [
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36',
      'Chrome',
      'macOS',
    ],
    [
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15',
      'Safari',
      'macOS',
    ],
    [
      'Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/142.0.0.0 Mobile/15E148 Safari/604.1',
      'Chrome',
      'iPhone',
    ],
    [
      'Mozilla/5.0 (Linux; Android 16; SM-S938B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/29.0 Chrome/136.0.0.0 Mobile Safari/537.36',
      'Samsung Internet',
      'Android',
    ],
    ['Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0', 'Firefox', 'Linux'],
    ['curl/8.14.1', null, null],
    ['', null, null],
    [null, null, null],
  ])('is read from %s', (userAgent, browser, system) => {
    expect(browserName(userAgent)).toEqual({ browser, system });
  });
});
