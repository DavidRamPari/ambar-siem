/**
 * What a provider says of whoever signed in, checked as OpenID Connect asks (S40, ARCHITECTURE
 * §12.4; https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation). It reads
 * neither the network nor the clock.
 */
import { createPublicKey, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { safeEqual } from '../security/compare.js';

/** The clock of the provider may not be this one. */
const CLOCK_SKEW_S = 120;
const MIN_RSA_BITS = 2048;

/** One of the public keys of the provider, as it publishes them. */
export const jwkSchema = z.looseObject({
  kty: z.string(),
  kid: z.string().optional(),
  use: z.string().optional(),
  alg: z.string().optional(),
});
export type Jwk = z.infer<typeof jwkSchema>;

const headerSchema = z.object({
  alg: z.enum(['RS256', 'ES256']),
  kid: z.string().optional(),
  /** What somebody has to understand to take it, and nobody here does. */
  crit: z.never().optional(),
});

const claimsSchema = z.object({
  iss: z.string(),
  sub: z.string().min(1).max(255),
  aud: z.union([z.string(), z.array(z.string())]),
  azp: z.string().optional(),
  exp: z.number(),
  iat: z.number(),
  nonce: z.string(),
  email: z.string().optional(),
  preferred_username: z.string().optional(),
  name: z.string().optional(),
  /** Google: the Workspace of the account. */
  hd: z.string().optional(),
});
export type IdTokenClaims = z.infer<typeof claimsSchema>;

export interface Expected {
  issuer: string;
  clientId: string;
  nonce: string;
  now: Date;
}

export type IdTokenProblem =
  /** It is not a token, or is signed in a way that is not taken. */
  | 'unreadable'
  /** None of the keys that were given is the one that it names. */
  | 'unknown-key'
  | 'signature'
  | 'issuer'
  | 'audience'
  | 'time'
  | 'nonce';

/**
 * Three parts of base64url and nothing else. Node reads base64 passing over what is not of it,
 * and writes any other letter as its low byte: a token with such letters said one thing to whoever
 * read it and another to whoever checked its signature.
 */
const TOKEN = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/;

function part(text: string | undefined): unknown {
  try {
    return JSON.parse(Buffer.from(text ?? '', 'base64url').toString('utf8'));
  } catch {
    return undefined;
  }
}

function keyFor({ alg, kid }: z.infer<typeof headerSchema>, keys: readonly Jwk[]) {
  const kty = alg === 'RS256' ? 'RSA' : 'EC';
  const able = keys.filter(
    (key) => key.kty === kty && (key.use ?? 'sig') === 'sig' && (key.alg ?? alg) === alg,
  );
  const named = kid === undefined ? able : able.filter((key) => key.kid === kid);
  return named.length === 1 ? named[0] : undefined;
}

function publicKey(jwk: Jwk, alg: 'RS256' | 'ES256'): KeyObject | undefined {
  let key: KeyObject;
  try {
    key = createPublicKey({ key: jwk, format: 'jwk' });
  } catch {
    return undefined;
  }
  const { modulusLength = 0, namedCurve } = key.asymmetricKeyDetails ?? {};
  const strong = alg === 'RS256' ? modulusLength >= MIN_RSA_BITS : namedCurve === 'prime256v1';
  return strong ? key : undefined;
}

/** What it says, or why it is not taken. */
export function readIdToken(
  token: string,
  keys: readonly Jwk[],
  { issuer, clientId, nonce, now }: Expected,
): { claims: IdTokenClaims } | { problem: IdTokenProblem } {
  if (!TOKEN.test(token)) return { problem: 'unreadable' };
  const parts = token.split('.');
  const { data: header } = headerSchema.safeParse(part(parts[0]));
  if (header === undefined) return { problem: 'unreadable' };
  const jwk = keyFor(header, keys);
  const key = jwk && publicKey(jwk, header.alg);
  if (key === undefined) return { problem: 'unknown-key' };
  const signed = Buffer.from(`${parts[0]}.${parts[1]}`, 'ascii');
  const signature = Buffer.from(parts[2] ?? '', 'base64url');
  if (!verify('sha256', signed, { key, dsaEncoding: 'ieee-p1363' }, signature)) {
    return { problem: 'signature' };
  }
  // Only now it is of the provider, and what it says is worth reading.
  const { data: claims } = claimsSchema.safeParse(part(parts[1]));
  if (claims === undefined) return { problem: 'unreadable' };
  if (claims.iss !== issuer) return { problem: 'issuer' };
  const audiences = [claims.aud].flat();
  const forUs = audiences.includes(clientId) && (claims.azp ?? clientId) === clientId;
  if (!forUs || (audiences.length > 1 && claims.azp === undefined)) return { problem: 'audience' };
  const seconds = now.getTime() / 1000;
  if (claims.exp <= seconds - CLOCK_SKEW_S || claims.iat > seconds + CLOCK_SKEW_S) {
    return { problem: 'time' };
  }
  return safeEqual(claims.nonce, nonce) ? { claims } : { problem: 'nonce' };
}
