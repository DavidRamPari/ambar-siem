/** The first account of an installation, in the dashboard (S43). */
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { beforeEach, describe, expect, it } from 'vitest';
import { MOCK_SETUP_CODE, mockNewInstallation } from '../src/features/auth/account-mocks';
import { violations } from './axe';
import { renderApp } from './render';
import { server } from './setup';

const LINK = `/setup#code=${MOCK_SETUP_CODE}`;
const PASSWORD = 'a cat on the roof';

describe('the first account', () => {
  const open = (path = LINK, language: 'en' | 'es' = 'en') => {
    mockNewInstallation();
    return renderApp({ path, language, auth: 'signed-out' });
  };
  let user: ReturnType<typeof userEvent.setup>;
  beforeEach(() => {
    user = userEvent.setup();
  });

  async function fill(
    entered: { username?: string; password?: string; again?: string } = {},
    submit = true,
  ) {
    const { username = 'ana', password = PASSWORD } = entered;
    const write = async (label: string, text: string) => {
      const field = await screen.findByLabelText(label);
      await user.clear(field);
      if (text !== '') await user.type(field, text);
    };
    await write('User name', username);
    await write('Password', password);
    await write('Password, again', entered.again ?? password);
    if (submit) await user.click(screen.getByRole('button', { name: 'Create account' }));
  }

  it('is created with the link of the installer, whose code does not stay in the address', async () => {
    const { router } = open();
    expect(await screen.findByRole('heading', { name: 'Create your account' })).toBeVisible();
    await waitFor(() => expect(router.state.location.hash).toBe(''));
    expect(router.state.location.pathname).toBe('/setup');
    // It came in the link, so nobody is asked for it.
    expect(screen.queryByLabelText('Installation code')).toBeNull();
    await user.type(await screen.findByLabelText('Your name'), 'Ana Torres');
    await fill();
    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeVisible();
    expect(router.state.location.pathname).toBe('/');
    expect(await screen.findByRole('link', { name: 'ana' })).toBeVisible();
  });

  it('is asked for by the sign-in page, which has nobody to let in', async () => {
    const { router } = open('/login');
    expect(await screen.findByRole('heading', { name: 'Create your account' })).toBeVisible();
    expect(router.state.location.pathname).toBe('/setup');
    // Without the link the code is written by hand.
    await fill({}, false);
    await user.click(screen.getByRole('button', { name: 'Create account' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Something is missing');
    const code = screen.getByLabelText('Installation code');
    expect(code).toBeInvalid();
    await user.type(code, 'another');
    await user.click(screen.getByRole('button', { name: 'Create account' }));
    await waitFor(() =>
      expect(screen.getByRole('alert')).toHaveTextContent('not the code of this installation'),
    );
    await user.clear(code);
    await user.type(code, MOCK_SETUP_CODE);
    await user.click(screen.getByRole('button', { name: 'Create account' }));
    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeVisible();
  });

  it('shows the code of the link when it is not the right one', async () => {
    open('/setup#code=from-another-installation');
    await fill();
    expect(await screen.findByLabelText('Installation code')).toHaveValue(
      'from-another-installation',
    );
  });

  it.each([
    ['the user name', { username: '' }, 'Something is missing'],
    ['a user name that can be one', { username: 'ana torres' }, 'needs 1 to 64 letters'],
    ['the same password twice', { again: 'a dog on the roof' }, 'not the same in the two fields'],
    ['a long one', { password: 'short' }, 'it needs at least 12 characters'],
    ['one without the user name', { password: 'my name is ana' }, 'has your user name in it'],
    ['one that is not a key held down', { password: 'aaaaaaaaaaaaaa' }, 'the same few characters'],
  ])('asks for %s', async (_what, entered, says) => {
    open();
    await fill(entered);
    expect(await screen.findByRole('alert')).toHaveTextContent(says);
  });

  it('has nothing that axe complains of, with an error too, in both languages', async () => {
    const { unmount } = open('/setup', 'es');
    await user.click(await screen.findByRole('button', { name: 'Crear cuenta' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Falta algo');
    expect(await violations()).toEqual([]);
    unmount();
    open();
    await screen.findByRole('button', { name: 'Create account' });
    expect(await violations()).toEqual([]);
  });

  it('becomes the sign-in page when somebody else was first', async () => {
    const { router } = open();
    server.use(
      http.post('/api/auth/setup', () =>
        HttpResponse.json(
          {
            type: 'about:blank',
            title: 'Conflict',
            status: 409,
            errors: [{ path: 'setup-done', message: 'sign in, or ask them' }],
          },
          { status: 409 },
        ),
      ),
    );
    await fill();
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeVisible();
    expect(router.state.location.pathname).toBe('/login');
  });

  it('is not created where there is an account already, whatever the link', async () => {
    const { router } = renderApp({ path: LINK, language: 'es', auth: 'signed-out' });
    expect(await screen.findByRole('heading', { name: 'Iniciar sesión' })).toBeVisible();
    expect(router.state.location.pathname).toBe('/login');
    // And whoever is inside stays there.
    const inside = renderApp({ path: LINK, language: 'es' });
    await waitFor(() => expect(inside.router.state.location.pathname).toBe('/'));
  });
});
