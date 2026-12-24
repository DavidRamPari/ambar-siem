/**
 * What a person has to copy by hand once: recovery codes and temporary passwords. Sixteen
 * letters and digits that are not taken for one another (Crockford's base32), 80 random bits.
 */
import { randomBytes } from 'node:crypto';

const ALPHABET = '0123456789abcdefghjkmnpqrstvwxyz';
const LENGTH = 16;

/** Four groups of four: `k7mq-2vxn-8trd-wz4p`. */
export function randomCode(): string {
  // 256 is a multiple of 32, so each letter is as likely as any other.
  const letters = Array.from(randomBytes(LENGTH), (byte) => ALPHABET[byte % ALPHABET.length]);
  return letters.join('').replace(/(.{4})(?=.)/g, '$1-');
}

/** A code as it was made, from what somebody typed: capitals, spaces, `O` for `0`. */
export function readCode(typed: string): string {
  return typed.toLowerCase().replace(/[\s-]/g, '').replaceAll('o', '0').replace(/[il]/g, '1');
}
