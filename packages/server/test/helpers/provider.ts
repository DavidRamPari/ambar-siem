/**
 * A provider of OpenID Connect on this machine (S40), as Google and Microsoft are: it says what it
 * is, signs in whoever it is told to, and changes a code for a token once.
 */
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { jwkSchema, type Jwk } from '../../src/auth/id-token.js';

export type TokenAlgorithm = 'RS256' | 'ES256';
export interface SigningKey {
  kid: string;
  alg: TokenAlgorithm;
  privateKey: KeyObject;
  jwk: Jwk;
}

export function signingKey(alg: TokenAlgorithm = 'RS256', kid = 'key-1'): SigningKey {
  const { publicKey, privateKey } =
    alg === 'RS256'
      ? generateKeyPairSync('rsa', { modulusLength: 2048 })
      : generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const jwk = jwkSchema.parse({ ...publicKey.export({ format: 'jwk' }), kid, alg, use: 'sig' });
  return { kid, alg, privateKey, jwk };
}

const part = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');

/** A token of `claims`, with whatever a test wants its header to say. */
export function idToken(
  claims: object,
  { alg, kid, privateKey }: SigningKey,
  header: object = {},
): string {
  const signed = `${part({ typ: 'JWT', alg, kid, ...header })}.${part(claims)}`;
  const signature = sign('sha256', Buffer.from(signed), {
    key: privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  return `${signed}.${signature.toString('base64url')}`;
}

/** Somebody with an account in the provider. */
export interface Person {
  sub: string;
  email?: string;
  name?: string;
  hd?: string;
}

export interface FakeProvider {
  issuer: string;
  clientId: string;
  clientSecret: string;
  keys: SigningKey[];
  /** What a test changes of what it answers. */
  odd: {
    claims?: object;
    configuration?: object;
    /** Another key than the one that it publishes. */
    signWith?: SigningKey;
    /** What the token endpoint answers in place of a token. */
    token?: { status: number; body: string };
  };
  /** How many times each path was asked for. */
  asked: Map<string, number>;
  /** What a browser does with the address where Ámbar sends it: signs in there, and comes back. */
  signIn(url: string, person: Person): { code: string; state: string };
  close(): Promise<void>;
}

export async function startProvider(): Promise<FakeProvider> {
  const codes = new Map<string, { person: Person; nonce: string; challenge: string; to: string }>();
  const server = createServer((req, res) => void answer(req, res));
  await new Promise<void>((resolve) => server.listen(0, 'localhost', resolve));
  const issuer = `http://localhost:${(server.address() as AddressInfo).port}/tenant`;

  const provider: FakeProvider = {
    issuer,
    clientId: 'ambar-client',
    clientSecret: 'the secret: of the client & more',
    keys: [signingKey()],
    odd: {},
    asked: new Map(),
    signIn(url, person) {
      const asked = Object.fromEntries(new URL(url).searchParams);
      const code = randomBytes(16).toString('hex');
      codes.set(code, {
        person,
        nonce: asked['nonce'] ?? '',
        challenge: asked['code_challenge'] ?? '',
        to: asked['redirect_uri'] ?? '',
      });
      return { code, state: asked['state'] ?? '' };
    },
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };

  async function answer(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const path = new URL(req.url ?? '/', issuer).pathname.replace('/tenant', '');
    provider.asked.set(path, (provider.asked.get(path) ?? 0) + 1);
    const json = (body: object, status = 200) => {
      res.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(body));
    };
    if (path === '/.well-known/openid-configuration') {
      return json({
        issuer,
        authorization_endpoint: `${issuer}/authorize?p=1`,
        token_endpoint: `${issuer}/token`,
        jwks_uri: `${issuer}/keys`,
        token_endpoint_auth_methods_supported: ['client_secret_post'],
        ...provider.odd.configuration,
      });
    }
    if (path === '/keys') return json({ keys: provider.keys.map(({ jwk }) => jwk) });
    if (path !== '/token' || req.method !== 'POST') return json({ error: 'not_found' }, 404);

    if (provider.odd.token) {
      res.writeHead(provider.odd.token.status).end(provider.odd.token.body);
      return;
    }
    let text = '';
    for await (const chunk of req) text += String(chunk);
    const form = Object.fromEntries(new URLSearchParams(text));
    const [id, secret] = credentials(req.headers.authorization, form);
    const code = codes.get(form['code'] ?? '');
    codes.delete(form['code'] ?? '');
    const challenge = createHash('sha256')
      .update(form['code_verifier'] ?? '')
      .digest('base64url');
    const good =
      id === provider.clientId &&
      secret === provider.clientSecret &&
      form['grant_type'] === 'authorization_code' &&
      code?.challenge === challenge &&
      code.to === form['redirect_uri'];
    if (!good) return json({ error: 'invalid_grant' }, 400);
    const seconds = Math.floor(Date.now() / 1000);
    const claims = {
      iss: issuer,
      aud: provider.clientId,
      iat: seconds,
      exp: seconds + 3600,
      nonce: code.nonce,
      ...code.person,
      ...provider.odd.claims,
    };
    const [key = signingKey()] = provider.keys;
    json({
      access_token: 'nobody uses it',
      token_type: 'Bearer',
      id_token: idToken(claims, provider.odd.signWith ?? key),
    });
  }
  return provider;
}

/** The client and its secret, in the header or in the form. */
function credentials(header: string | undefined, form: Record<string, string>) {
  if (header === undefined) return [form['client_id'], form['client_secret']];
  return Buffer.from(header.replace('Basic ', ''), 'base64')
    .toString('utf8')
    .split(':')
    .map(decodeURIComponent);
}
