/** What the environment says of the provider (S40): all of it or nothing, and never anybody's. */
import { describe, expect, it } from 'vitest';
import { readProvider, type ProviderEnv } from '../../src/auth/provider-settings.js';

const TENANT = '11111111-2222-4333-8444-555555555555';
const env: ProviderEnv = {
  DASHBOARD_URL: 'https://siem.company.example',
  SIGN_IN_ISSUER: `https://login.microsoftonline.com/${TENANT}/v2.0`,
  SIGN_IN_CLIENT_ID: 'client',
  SIGN_IN_CLIENT_SECRET: 'secret',
  SIGN_IN_SECOND_FACTOR: 'ambar',
};
const wrong = (odd: Partial<ProviderEnv>, isProduction = true) =>
  readProvider({ ...env, ...odd }, isProduction).problems.map(([name]) => name);

describe('the provider of the organization', () => {
  it('is none when nothing of it is said, also with the address of the dashboard', () => {
    expect(readProvider({ SIGN_IN_SECOND_FACTOR: 'ambar' }, true)).toEqual({
      settings: null,
      problems: [],
    });
    const alone = { DASHBOARD_URL: env.DASHBOARD_URL, SIGN_IN_SECOND_FACTOR: 'ambar' as const };
    expect(readProvider(alone, true)).toEqual({ settings: null, problems: [] });
  });

  it('knows how to call Google and Microsoft, and takes another name', () => {
    const { settings } = readProvider(env, true);
    expect(settings).toMatchObject({
      name: 'Microsoft',
      asksSecondFactor: false,
      asksWhichAccount: true,
      returnUrl: 'https://siem.company.example/api/auth/login/provider/return',
    });
    const google = {
      ...env,
      SIGN_IN_ISSUER: 'https://accounts.google.com',
      SIGN_IN_DOMAIN: 'company.example',
      SIGN_IN_SECOND_FACTOR: 'provider' as const,
      // As the installer writes it.
      DASHBOARD_URL: 'https://siem.company.example:443',
    };
    expect(readProvider(google, true).settings).toMatchObject({
      name: 'Google',
      domain: 'company.example',
      asksSecondFactor: true,
      asksWhichAccount: true,
      returnUrl: 'https://siem.company.example/api/auth/login/provider/return',
    });
    const own = { ...env, SIGN_IN_ISSUER: 'https://id.company.example/realms/it' };
    expect(readProvider(own, true).settings).toMatchObject({
      name: 'id.company.example',
      asksWhichAccount: false,
    });
    expect(readProvider({ ...own, SIGN_IN_NAME: 'Keycloak' }, true).settings?.name).toBe(
      'Keycloak',
    );
  });

  it('says which part is missing', () => {
    expect(wrong({ SIGN_IN_CLIENT_ID: undefined, SIGN_IN_CLIENT_SECRET: undefined })).toEqual([
      'SIGN_IN_CLIENT_ID',
      'SIGN_IN_CLIENT_SECRET',
    ]);
    expect(wrong({ DASHBOARD_URL: undefined })).toEqual(['DASHBOARD_URL']);
    expect(wrong({ SIGN_IN_ISSUER: undefined })).toEqual(['SIGN_IN_ISSUER']);
  });

  it.each(['common', 'organizations', 'consumers', `${TENANT}/oauth2`, ''])(
    'does not take the Microsoft of anybody (%s)',
    (tenant) => {
      expect(wrong({ SIGN_IN_ISSUER: `https://login.microsoftonline.com/${tenant}/v2.0` })).toEqual(
        ['SIGN_IN_ISSUER'],
      );
    },
  );

  it.each([
    'http://id.company.example',
    'https://id.company.example/?tenant=1',
    'https://user:password@id.company.example',
    'ftp://id.company.example',
    'id.company.example',
  ])('does not take %s as the issuer', (issuer) => {
    expect(wrong({ SIGN_IN_ISSUER: issuer })).toEqual(['SIGN_IN_ISSUER']);
  });

  it('takes one without HTTPS only of this machine, and never in production', () => {
    const local = { SIGN_IN_ISSUER: 'http://localhost:9000/realm' };
    expect(wrong(local, false)).toEqual([]);
    expect(wrong(local, true)).toEqual(['SIGN_IN_ISSUER']);
    expect(wrong({ DASHBOARD_URL: 'http://localhost:5173' }, true)).toEqual(['DASHBOARD_URL']);
    expect(wrong({ DASHBOARD_URL: 'https://siem.company.example/ambar' })).toEqual([
      'DASHBOARD_URL',
    ]);
  });

  it('takes the domain of a Workspace for Google alone', () => {
    expect(wrong({ SIGN_IN_DOMAIN: 'company.example' })).toEqual(['SIGN_IN_DOMAIN']);
    const google = { SIGN_IN_ISSUER: 'https://accounts.google.com' };
    expect(wrong({ ...google, SIGN_IN_DOMAIN: 'company.example' })).toEqual([]);
    expect(wrong({ ...google, SIGN_IN_DOMAIN: '@company.example' })).toEqual(['SIGN_IN_DOMAIN']);
  });
});
