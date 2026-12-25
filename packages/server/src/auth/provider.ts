/**
 * Signing in with a provider of OpenID Connect (S40, ARCHITECTURE §12.4): the browser goes to the
 * provider and comes back with a code, which the server changes for a token that says who it was.
 * It is the authorization code flow with PKCE, and of all that the provider gives only that token
 * is read: Ámbar asks for nothing in the name of anybody.
 *
 * What the provider answers is untrusted like the answer of any source (S17-07): with a deadline
 * and a size, without redirects, and never written in a log.
 */
import { createHash, randomBytes } from 'node:crypto';
import { z } from 'zod';
import { SourceError, readText, send, type Fetch } from '../connectors/http.js';
import { jwkSchema, readIdToken, type Jwk } from './id-token.js';
import { safeUrl, type ProviderSettings } from './provider-settings.js';

const TIMEOUT_MS = 10_000;
const MAX_ANSWER_BYTES = 256 * 1024;
/** For how long what the provider says of itself is good. */
const CONFIGURATION_MS = 60 * 60_000;
/** With a token of a key that is not known, its keys are asked for again, but not each time. */
const KEYS_AGAIN_MS = 60_000;
const MAX_SHOWN_LENGTH = 200;

/** What has to be remembered of a browser that went to the provider. */
export const journeySchema = z.object({
  state: z.string().min(1),
  nonce: z.string().min(1),
  verifier: z.string().min(1),
});
export type Journey = z.infer<typeof journeySchema>;

export interface Identity {
  issuer: string;
  /** How the provider calls that person, for ever: an address can change and be of another one. */
  subject: string;
  /** Their address or their name, to be shown. */
  shownAs: string;
}

/** Why somebody could not sign in with the provider; the message is for the log of the server. */
export class ProviderError extends Error {
  override readonly name = 'ProviderError';
}

export interface Provider {
  readonly name: string;
  readonly asksSecondFactor: boolean;
  /** Where the browser has to go, and what to remember of it. */
  begin(): Promise<{ url: string; journey: Journey }>;
  /** Who came back with `code`. */
  finish(code: string, journey: Journey): Promise<Identity>;
}

const configurationSchema = z.object({
  issuer: z.string(),
  authorization_endpoint: z.string(),
  token_endpoint: z.string(),
  jwks_uri: z.string(),
  token_endpoint_auth_methods_supported: z.array(z.string()).optional(),
  prompt_values_supported: z.array(z.string()).optional(),
});
type Configuration = z.infer<typeof configurationSchema>;
const keysSchema = z.object({ keys: z.array(jwkSchema).max(100) });
const tokensSchema = z.object({ id_token: z.string().min(1) });

const random = () => randomBytes(32).toString('base64url');
/** One line of text that can be seen. */
const plain = (text: string) => text.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim();

export function createProvider({
  settings,
  isProduction,
  fetch = globalThis.fetch,
  now = () => new Date(),
}: {
  settings: ProviderSettings;
  isProduction: boolean;
  fetch?: Fetch;
  now?: () => Date;
}): Provider {
  const { issuer, clientId, clientSecret, domain, returnUrl } = settings;
  let known: { at: number; configuration: Configuration; keys: Jwk[]; keysAt: number } | undefined;

  async function ask<T extends z.ZodType>(
    what: string,
    schema: T,
    request: {
      url: string;
      method?: 'POST';
      headers?: Record<string, string>;
      body?: URLSearchParams;
    },
  ): Promise<z.output<T>> {
    const { url, method = 'GET', headers = {}, body } = request;
    let text: string;
    let status: number;
    try {
      const response = await send({
        fetch,
        what,
        method,
        url,
        headers: { Accept: 'application/json', ...headers },
        ...(body === undefined ? {} : { body: body.toString() }),
        timeoutMs: TIMEOUT_MS,
      });
      status = response.status;
      text = await readText(response, MAX_ANSWER_BYTES, what);
    } catch (error) {
      if (error instanceof SourceError) throw new ProviderError(error.message);
      throw error;
    }
    if (status !== 200) throw new ProviderError(`${what}: answered with ${status}`);
    let json: unknown;
    try {
      json = JSON.parse(text);
    } catch {
      throw new ProviderError(`${what}: the answer is not JSON`);
    }
    const parsed = schema.safeParse(json);
    if (!parsed.success) throw new ProviderError(`${what}: the answer is not as expected`);
    return parsed.data;
  }

  const askKeys = async (url: string): Promise<Jwk[]> =>
    (await ask('the keys of the provider', keysSchema, { url })).keys;

  async function read() {
    const at = now().getTime();
    if (known !== undefined && at - known.at < CONFIGURATION_MS && at >= known.at) return known;
    const what = 'the configuration of the provider';
    const configuration = await ask(what, configurationSchema, {
      url: `${issuer.replace(/\/$/, '')}/.well-known/openid-configuration`,
    });
    if (configuration.issuer !== issuer) {
      throw new ProviderError(`${what}: it calls itself something else than SIGN_IN_ISSUER`);
    }
    const { authorization_endpoint, token_endpoint, jwks_uri } = configuration;
    for (const url of [authorization_endpoint, token_endpoint, jwks_uri]) {
      if (safeUrl(url, isProduction) === undefined) {
        throw new ProviderError(`${what}: it has an address without https`);
      }
    }
    known = { at, configuration, keys: await askKeys(jwks_uri), keysAt: at };
    return known;
  }

  /** The way in which the provider wants to know that it is this server. */
  function exchange(code: string, verifier: string, configuration: Configuration) {
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: returnUrl,
      code_verifier: verifier,
    });
    const headers: Record<string, string> = { 'Content-Type': 'application/x-www-form-urlencoded' };
    const ways = configuration.token_endpoint_auth_methods_supported ?? ['client_secret_basic'];
    if (ways.includes('client_secret_post')) {
      body.set('client_id', clientId);
      body.set('client_secret', clientSecret);
    } else {
      const both = [clientId, clientSecret].map(encodeURIComponent).join(':');
      headers['Authorization'] = `Basic ${Buffer.from(both).toString('base64')}`;
    }
    const url = configuration.token_endpoint;
    return ask('the token of the provider', tokensSchema, { url, method: 'POST', headers, body });
  }

  return {
    name: settings.name,
    asksSecondFactor: settings.asksSecondFactor,

    async begin() {
      const { configuration } = await read();
      const journey = { state: random(), nonce: random(), verifier: random() };
      const url = new URL(configuration.authorization_endpoint);
      const asksWhich =
        settings.asksWhichAccount ||
        configuration.prompt_values_supported?.includes('select_account') === true;
      const asked = {
        response_type: 'code',
        client_id: clientId,
        redirect_uri: returnUrl,
        scope: 'openid email profile',
        state: journey.state,
        nonce: journey.nonce,
        code_challenge: createHash('sha256').update(journey.verifier).digest('base64url'),
        code_challenge_method: 'S256',
        ...(asksWhich ? { prompt: 'select_account' } : {}),
        ...(domain === null ? {} : { hd: domain }),
      };
      for (const [name, value] of Object.entries(asked)) url.searchParams.set(name, value);
      return { url: url.href, journey };
    },

    async finish(code, { nonce, verifier }) {
      const it = await read();
      const { id_token: token } = await exchange(code, verifier, it.configuration);
      const expected = { issuer, clientId, nonce, now: now() };
      let result = readIdToken(token, it.keys, expected);
      const at = now().getTime();
      if (
        'problem' in result &&
        result.problem === 'unknown-key' &&
        at - it.keysAt > KEYS_AGAIN_MS
      ) {
        // Providers change their keys now and then.
        it.keysAt = at;
        it.keys = await askKeys(it.configuration.jwks_uri);
        result = readIdToken(token, it.keys, expected);
      }
      if ('problem' in result) {
        throw new ProviderError(`the token of the provider is not good: ${result.problem}`);
      }
      const { claims } = result;
      if (domain !== null && claims.hd?.toLowerCase() !== domain) {
        throw new ProviderError('the account is not of SIGN_IN_DOMAIN');
      }
      const shown = [claims.email, claims.preferred_username, claims.name, claims.sub];
      const shownAs = shown.map((text) => plain(text ?? '')).find((text) => text !== '') ?? '';
      return { issuer, subject: claims.sub, shownAs: shownAs.slice(0, MAX_SHOWN_LENGTH) };
    },
  };
}
