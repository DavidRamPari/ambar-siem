import { describe, expect, it } from 'vitest';
import { randomCode, readCode } from '../../src/auth/random-code.js';
import { codeAt, matchingStep, otpauthUri, stepAt, toBase32 } from '../../src/auth/totp.js';
import { fromBase32 } from '../helpers/authenticator.js';

/** The secret of the test vectors of RFC 6238, appendix B, for SHA-1. */
const SECRET = Buffer.from('12345678901234567890', 'ascii');

describe('codes of an authenticator app', () => {
  // The RFC gives eight digits; six are the last of them.
  it.each([
    [59, '94287082'],
    [1111111109, '07081804'],
    [1111111111, '14050471'],
    [1234567890, '89005924'],
    [2000000000, '69279037'],
    [20000000000, '65353130'],
  ])('at %i seconds are those of RFC 6238', (seconds, eight) => {
    expect(codeAt(SECRET, stepAt(seconds * 1000))).toBe(eight.slice(2));
  });

  it('are taken from the clock of a phone that is half a minute off, and no further', () => {
    const now = 1_798_000_010_000;
    const step = stepAt(now);
    for (const off of [-1, 0, 1]) {
      expect(matchingStep(SECRET, codeAt(SECRET, step + off), now)).toBe(step + off);
    }
    for (const off of [-3, -2, 2, 3]) {
      expect(matchingStep(SECRET, codeAt(SECRET, step + off), now)).toBeUndefined();
    }
    expect(matchingStep(SECRET, '', now)).toBeUndefined();
  });

  it.each([
    ['', ''],
    ['f', 'MY'],
    ['fo', 'MZXQ'],
    ['foo', 'MZXW6'],
    ['foob', 'MZXW6YQ'],
    ['fooba', 'MZXW6YTB'],
    ['foobar', 'MZXW6YTBOI'],
  ])('have their secret written as in RFC 4648: %j', (text, base32) => {
    expect(toBase32(Buffer.from(text))).toBe(base32);
    expect(fromBase32(base32).toString()).toBe(text);
  });

  it('go to the app with the name of the account, whatever it has in it', () => {
    const uri = new URL(otpauthUri(SECRET, 'ana@example.org?secret=X&issuer=Y'));
    expect(uri.protocol).toBe('otpauth:');
    expect(decodeURIComponent(uri.pathname)).toMatch(/Ambar:ana@example\.org\?secret=X&issuer=Y$/);
    expect(uri.searchParams.getAll('secret')).toEqual([toBase32(SECRET)]);
    expect(uri.searchParams.getAll('issuer')).toEqual(['Ambar']);
  });
});

describe('what a person copies by hand', () => {
  it('has sixteen letters and digits that are not taken for one another', () => {
    const codes = Array.from({ length: 200 }, randomCode);
    for (const code of codes)
      expect(code).toMatch(/^([0-9a-hjkmnp-tv-z]{4}-){3}[0-9a-hjkmnp-tv-z]{4}$/);
    expect(new Set(codes).size).toBe(codes.length);
  });

  it('is read however it was typed', () => {
    const code = '0k7m-q21v-xn8t-rd1w';
    for (const typed of [code, code.toUpperCase(), ' OK7M Q2LV XN8T RDIW ', 'ok7mq2ivxn8trdlw']) {
      expect(readCode(typed)).toBe('0k7mq21vxn8trd1w');
    }
  });
});
