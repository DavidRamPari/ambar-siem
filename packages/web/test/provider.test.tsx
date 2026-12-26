/** Signing in with the provider of the organization (S40): the sign-in page and one's account. */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  MOCK_ACCOUNT_OF,
  MOCK_PASSWORD,
  MOCK_USERNAME,
  MOCK_WRONG_CODE,
  offerPasskeys,
  offerProvider,
} from '../src/features/auth/account-mocks';
import { MOCK_PROVIDER_URL } from '../src/features/auth/passkey-mocks';
import { leaveFor } from '../src/lib/leave';
import { violations } from './axe';
import { renderApp } from './render';

vi.mock('../src/lib/leave', () => ({ leaveFor: vi.fn() }));
beforeEach(() => vi.mocked(leaveFor).mockReset());

const signIn = (path: string) => renderApp({ path, auth: 'signed-out', language: 'en' });
const panel = async (name: string) => within(await screen.findByRole('region', { name }));

describe('the sign-in page', () => {
  it('offers the provider when there is one, and remembers where to go', async () => {
    const without = signIn('/login');
    expect(await screen.findByLabelText('User name')).toBeVisible();
    await waitFor(() => expect(without.queryClient.isFetching()).toBe(0));
    expect(screen.queryByRole('link', { name: /^Sign in with/ })).not.toBeInTheDocument();
    without.unmount();

    offerProvider('Acme');
    offerPasskeys();
    signIn('/login?next=%2Falerts%3Fstatus%3Dnew');
    const link = await screen.findByRole('link', { name: 'Sign in with Acme' });
    expect(link).toHaveAttribute('href', '/api/auth/login/provider?next=%2Falerts%3Fstatus%3Dnew');
    expect(await violations()).toEqual([]);
  });

  it.each([
    ['cancelled', /^Nothing was done in Acme\./],
    ['failed', /^Acme could not say who you are\./],
    ['late', /^That took too long, or it began in another browser\./],
    ['unlinked', /^That account of Acme opens no account here\./],
    ['wait', /^Too many failed attempts\./],
  ])('says why it did not help (%s)', async (problem, text) => {
    offerProvider('Acme');
    signIn(`/login?problem=${problem}`);
    expect(await screen.findByText(text)).toBeVisible();
    expect(screen.getByLabelText('User name')).toBeVisible();
  });

  it('says nothing of a reason that it does not know', async () => {
    offerProvider('Acme');
    signIn('/login?problem=%3Cb%3Ehello%3C%2Fb%3E');
    expect(await screen.findByRole('link', { name: 'Sign in with Acme' })).toBeVisible();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('asks for the code of whoever came back, and goes on', async () => {
    const user = userEvent.setup();
    offerProvider('Acme', { [MOCK_ACCOUNT_OF.analyst]: 'ana@acme.example' });
    signIn('/login?step=code&next=%2Frules');
    expect(await screen.findByRole('heading', { level: 1, name: 'Write the code' })).toBeVisible();
    await user.type(await screen.findByLabelText('Code'), MOCK_WRONG_CODE);
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    expect(await screen.findByText(/^That code is not right\./)).toBeVisible();
    await user.type(screen.getByLabelText('Code'), '123456');
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    expect(await screen.findByRole('heading', { level: 1, name: 'Rules' })).toBeVisible();
    expect(screen.getByRole('link', { name: MOCK_ACCOUNT_OF.analyst })).toBeVisible();
  });

  it('says when it was too long ago, and goes back to the beginning', async () => {
    const user = userEvent.setup();
    offerProvider('Acme');
    const { router } = signIn('/login?step=code&next=%2Frules');
    await user.type(await screen.findByLabelText('Code'), '123456');
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    expect(await screen.findByText('That took too long. Go back and begin again.')).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Sign in as somebody else' }));
    expect(await screen.findByRole('link', { name: 'Sign in with Acme' })).toBeVisible();
    expect(router.state.location.search).toBe('?next=%2Frules');
  });
});

describe('one’s own account and the provider', () => {
  it('is connected with the password again, in the page of the provider', async () => {
    const user = userEvent.setup();
    offerProvider('Acme');
    renderApp({ path: '/account?problem=taken', language: 'en', role: 'analyst' });
    const own = await panel('Sign in with Acme');
    expect(own.getByText('That account of Acme opens another account here already.')).toBeVisible();
    await user.click(own.getByRole('button', { name: 'Connect it' }));
    const go = own.getByRole('button', { name: 'Go to Acme' });
    expect(go).toBeDisabled();
    await user.type(own.getByLabelText('Your password'), 'not this one');
    await user.type(own.getByLabelText('Code from the app, or a recovery code'), '123456');
    expect(await violations()).toEqual([]);
    await user.click(go);
    expect(await own.findByText('That is not your password.')).toBeVisible();
    expect(leaveFor).not.toHaveBeenCalled();

    await user.clear(own.getByLabelText('Your password'));
    await user.type(own.getByLabelText('Your password'), MOCK_PASSWORD);
    await user.type(own.getByLabelText('Code from the app, or a recovery code'), '123456');
    await user.click(go);
    await waitFor(() => expect(leaveFor).toHaveBeenCalledWith(MOCK_PROVIDER_URL));
  });

  it('says with whom it opens, and is disconnected with a second click', async () => {
    const user = userEvent.setup();
    offerProvider('Acme', { [MOCK_USERNAME]: '<b>admin</b>@acme.example' });
    renderApp({ path: '/account', language: 'en' });
    const own = await panel('Sign in with Acme');
    expect(own.getByText(/^It opens with <b>admin<\/b>@acme\.example\./)).toBeVisible();
    await user.click(own.getByRole('button', { name: 'Disconnect' }));
    await user.click(own.getByRole('button', { name: 'Yes, disconnect it' }));
    expect(await own.findByRole('button', { name: 'Connect it' })).toBeVisible();
    expect(own.queryByRole('button', { name: 'Disconnect' })).not.toBeInTheDocument();
  });

  it('is not there without a provider', async () => {
    const { queryClient } = renderApp({ path: '/account', language: 'en' });
    expect(await screen.findByRole('region', { name: 'Passkeys' })).toBeVisible();
    await waitFor(() => expect(queryClient.isFetching()).toBe(0));
    expect(screen.queryByRole('region', { name: /^Sign in with/ })).not.toBeInTheDocument();
  });
});
