/** What a provider says of whoever signed in (S40): only what it signed, for here and for now. */
import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { readIdToken, type Expected } from '../../src/auth/id-token.js';
import { idToken, signingKey, type TokenAlgorithm } from '../helpers/provider.js';

const now = new Date('2026-12-25T12:00:00Z');
const seconds = now.getTime() / 1000;
const expected: Expected = {
  issuer: 'https://accounts.example',
  clientId: 'ambar',
  nonce: 'once',
  now,
};
const claims = {
  iss: 'https://accounts.example',
  sub: '1234',
  aud: 'ambar',
  iat: seconds - 5,
  exp: seconds + 3600,
  nonce: 'once',
  email: 'ana@company.example',
};
const keys: Record<TokenAlgorithm, ReturnType<typeof signingKey>> = {
  RS256: signingKey('RS256', 'rsa'),
  ES256: signingKey('ES256', 'ec'),
};
const jwks = Object.values(keys).map(({ jwk }) => jwk);
const read = (token: string, given = jwks) => readIdToken(token, given, expected);

describe('the token of a provider', () => {
  it.each(['RS256', 'ES256'] as const)('is read when it is signed with %s', (alg) => {
    expect(read(idToken(claims, keys[alg]))).toEqual({ claims });
    // With one key alone, it does not have to say which one it is.
    const [own] = jwks.filter((jwk) => jwk.alg === alg);
    expect(read(idToken(claims, keys[alg], { kid: undefined }), own ? [own] : [])).toEqual({
      claims,
    });
  });

  it.each<[string, object, string]>([
    ['of another provider', { iss: 'https://accounts.example.evil' }, 'issuer'],
    ['for another program', { aud: 'another' }, 'audience'],
    ['for several, and it does not say which', { aud: ['ambar', 'another'] }, 'audience'],
    [
      'for several, and made for another',
      { aud: ['ambar', 'another'], azp: 'another' },
      'audience',
    ],
    ['made for another', { azp: 'another' }, 'audience'],
    ['that is over', { exp: seconds - 121 }, 'time'],
    ['of tomorrow', { iat: seconds + 121 }, 'time'],
    ['of another visit', { nonce: 'twice' }, 'nonce'],
    ['of nobody', { sub: '' }, 'unreadable'],
    ['without a nonce', { nonce: undefined }, 'unreadable'],
  ])('is not taken when it is one %s', (_what, odd, problem) => {
    expect(read(idToken({ ...claims, ...odd }, keys.RS256))).toEqual({ problem });
  });

  it('is taken with a clock that is a little wrong, and for several when it says for whom', () => {
    const late = { ...claims, exp: seconds - 60, iat: seconds + 60 };
    expect(read(idToken(late, keys.ES256))).toEqual({ claims: late });
    const several = { ...claims, aud: ['ambar', 'another'], azp: 'ambar' };
    expect(read(idToken(several, keys.RS256))).toEqual({ claims: several });
  });

  it('is not taken when nobody signed it, or somebody else did', () => {
    const good = idToken(claims, keys.RS256);
    const [head = '', body = '', signature = ''] = good.split('.');
    const none = Buffer.from(JSON.stringify({ alg: 'none' })).toString('base64url');
    expect(read(`${none}.${body}.`)).toEqual({ problem: 'unreadable' });
    expect(read(`${head}.${body}.`)).toEqual({ problem: 'signature' });
    expect(read(`${head}.${body}`)).toEqual({ problem: 'unreadable' });
    expect(read('')).toEqual({ problem: 'unreadable' });

    const another = Buffer.from(JSON.stringify({ ...claims, sub: 'admin' })).toString('base64url');
    expect(read(`${head}.${another}.${signature}`)).toEqual({ problem: 'signature' });
    // With the name of the key of the provider, and a key of their own.
    expect(read(idToken(claims, signingKey('RS256', 'rsa')))).toEqual({ problem: 'signature' });
    expect(read(idToken(claims, signingKey('RS256', 'mine')))).toEqual({ problem: 'unknown-key' });
    expect(read(good, [])).toEqual({ problem: 'unknown-key' });
  });

  it('is not taken when its text is not, letter by letter, what was signed', () => {
    const long = { ...claims, sub: '123456789012345678901' };
    const token = idToken(long, keys.RS256);
    const [head = '', body = '', signature = ''] = token.split('.');
    // Reading it, Node passes over what is not of base64; checking the signature, it takes the low
    // byte of each letter. With these four in the place of the four that they look like, the
    // signature was good and three digits of `sub` were gone: somebody else.
    const at = Math.ceil((JSON.stringify(long).indexOf(long.sub) + 3) / 3) * 4;
    const others = [...body.slice(at, at + 4)]
      .map((letter) => String.fromCharCode(0x100 + letter.charCodeAt(0)))
      .join('');
    const changed = `${head}.${body.slice(0, at)}${others}${body.slice(at + 4)}.${signature}`;
    expect(Buffer.from(changed, 'latin1').equals(Buffer.from(token, 'latin1'))).toBe(true);
    expect(read(changed)).toEqual({ problem: 'unreadable' });
    // And with what a program on the way could leave in it.
    for (const odd of [
      `${head}.${body.slice(0, 8)}\n${body.slice(8)}.${signature}`,
      `${head}.${body}=.${signature}`,
      `${head}.${body}.${signature}==`,
      ` ${token}`,
      `${token}.`,
    ]) {
      expect(read(odd)).toEqual({ problem: 'unreadable' });
    }
    expect(read(token)).toEqual({ claims: long });
  });

  it('is not taken when the public key was used as if it were a password', () => {
    // The oldest trick: HS256 with the text of the public key.
    const head = Buffer.from(JSON.stringify({ alg: 'HS256', kid: 'rsa' })).toString('base64url');
    const body = Buffer.from(JSON.stringify(claims)).toString('base64url');
    const secret = JSON.stringify(keys.RS256.jwk);
    const signature = createHmac('sha256', secret).update(`${head}.${body}`).digest('base64url');
    expect(read(`${head}.${body}.${signature}`)).toEqual({ problem: 'unreadable' });
  });

  it('is not taken with a key for something else, or with one of another kind', () => {
    const token = idToken(claims, keys.RS256);
    expect(read(token, [{ ...keys.RS256.jwk, use: 'enc' }])).toEqual({ problem: 'unknown-key' });
    expect(read(token, [{ ...keys.RS256.jwk, alg: 'PS256' }])).toEqual({ problem: 'unknown-key' });
    expect(read(token, [{ ...keys.ES256.jwk, kid: 'rsa' }])).toEqual({ problem: 'unknown-key' });
    expect(read(token, [{ kty: 'RSA', kid: 'rsa', n: 'AQAB', e: 'AQAB' }])).toEqual({
      problem: 'unknown-key',
    });
    // Two that call themselves the same: nobody knows which one it is.
    expect(read(token, [keys.RS256.jwk, signingKey('RS256', 'rsa').jwk])).toEqual({
      problem: 'unknown-key',
    });
    expect(read(idToken(claims, keys.RS256, { crit: ['b64'] }))).toEqual({ problem: 'unreadable' });
  });
});
