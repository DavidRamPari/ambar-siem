/**
 * With whom people sign in besides a password (S40, ARCHITECTURE §12.4): one provider of OpenID
 * Connect, such as the Google or the Microsoft of the organization, as the environment says it.
 */
import { MAX_PROVIDER_NAME_LENGTH } from '@centinela/shared';
import { z } from 'zod';

export interface ProviderSettings {
  /** What the button says: Google, Microsoft, or SIGN_IN_NAME. */
  name: string;
  /** As the provider writes it, which is how its tokens say who made them. */
  issuer: string;
  clientId: string;
  clientSecret: string;
  /** Of a Google Workspace: only its accounts. */
  domain: string | null;
  /** The provider asks for a second factor of its own, and Ámbar does not after it. */
  asksSecondFactor: boolean;
  /**
   * It can be told to ask with which account, for whoever has several there. Others, such as Okta
   * and GitLab, answer with an error when they are told.
   */
  asksWhichAccount: boolean;
  /** Where the provider sends the browser back. */
  returnUrl: string;
}

export interface ProviderEnv {
  DASHBOARD_URL?: string | undefined;
  SIGN_IN_ISSUER?: string | undefined;
  SIGN_IN_CLIENT_ID?: string | undefined;
  SIGN_IN_CLIENT_SECRET?: string | undefined;
  SIGN_IN_NAME?: string | undefined;
  SIGN_IN_DOMAIN?: string | undefined;
  SIGN_IN_SECOND_FACTOR: 'ambar' | 'provider';
}

export const PROVIDER_RETURN_PATH = '/api/auth/login/provider/return';
const GOOGLE = 'accounts.google.com';
const MICROSOFT = 'login.microsoftonline.com';
const NAMES: Readonly<Record<string, string>> = { [GOOGLE]: 'Google', [MICROSOFT]: 'Microsoft' };
const DOMAIN = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/;

/** Over HTTPS, or of this same machine outside of production; undefined for anything else. */
export function safeUrl(text: string, isProduction: boolean): URL | undefined {
  if (!URL.canParse(text)) return undefined;
  const url = new URL(text);
  const local = !isProduction && url.protocol === 'http:' && url.hostname === 'localhost';
  const plain = url.username === '' && url.password === '' && url.hash === '';
  return plain && (local || url.protocol === 'https:') ? url : undefined;
}

type Problem = readonly [name: keyof ProviderEnv, message: string];

/** Null when nothing of it is there; what is wrong with it, by the name of the variable. */
export function readProvider(
  env: ProviderEnv,
  isProduction: boolean,
): { settings: ProviderSettings | null; problems: Problem[] } {
  const problems: Problem[] = [];
  const dashboard = env.DASHBOARD_URL && safeUrl(env.DASHBOARD_URL, isProduction);
  if (
    env.DASHBOARD_URL !== undefined &&
    (!dashboard || dashboard.href !== `${dashboard.origin}/`)
  ) {
    problems.push(['DASHBOARD_URL', 'must be as https://siem.company.lan, without a path']);
  }
  const { SIGN_IN_ISSUER: issuer, SIGN_IN_CLIENT_ID: clientId } = env;
  const { SIGN_IN_CLIENT_SECRET: clientSecret, SIGN_IN_DOMAIN: domain } = env;
  if ([issuer, clientId, clientSecret, domain].every((value) => value === undefined)) {
    return { settings: null, problems };
  }
  for (const name of [
    'SIGN_IN_ISSUER',
    'SIGN_IN_CLIENT_ID',
    'SIGN_IN_CLIENT_SECRET',
    'DASHBOARD_URL',
  ] as const) {
    if (env[name] === undefined) problems.push([name, 'is needed to sign in with a provider']);
  }
  const url = issuer === undefined ? undefined : safeUrl(issuer, isProduction);
  if (issuer !== undefined && (url === undefined || url.search !== '')) {
    problems.push(['SIGN_IN_ISSUER', 'must be an address with https and without parameters']);
  } else if (url?.host === MICROSOFT && !isOfOneTenant(url)) {
    problems.push([
      'SIGN_IN_ISSUER',
      `must be https://${MICROSOFT}/<the id of your tenant>/v2.0: with "common" or "organizations" it would be the account of anybody`,
    ]);
  }
  if (domain !== undefined && (url?.host !== GOOGLE || !DOMAIN.test(domain))) {
    problems.push(['SIGN_IN_DOMAIN', 'is the domain of a Google Workspace, for Google only']);
  }
  if (problems.length > 0 || !dashboard || !url || !issuer || !clientId || !clientSecret) {
    return { settings: null, problems };
  }
  return {
    problems,
    settings: {
      name: (env.SIGN_IN_NAME ?? NAMES[url.host] ?? url.hostname).slice(
        0,
        MAX_PROVIDER_NAME_LENGTH,
      ),
      issuer,
      clientId,
      clientSecret,
      domain: domain ?? null,
      asksSecondFactor: env.SIGN_IN_SECOND_FACTOR === 'provider',
      asksWhichAccount: url.host in NAMES,
      returnUrl: `${dashboard.origin}${PROVIDER_RETURN_PATH}`,
    },
  };
}

const isOfOneTenant = ({ pathname }: URL): boolean => {
  const [, tenant, version, ...rest] = pathname.split('/');
  return z.guid().safeParse(tenant).success && version === 'v2.0' && rest.length === 0;
};
