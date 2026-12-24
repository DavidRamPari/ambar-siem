/** An authenticator app, for tests: it reads the secret as a person would type it. */
import { codeAt, stepAt } from '../../src/auth/totp.js';

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function fromBase32(text: string): Buffer {
  const bytes: number[] = [];
  let bits = 0;
  let value = 0;
  for (const letter of text.replaceAll(' ', '')) {
    value = (value << 5) | BASE32.indexOf(letter);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >> bits) & 0xff);
      value &= (1 << bits) - 1;
    }
  }
  return Buffer.from(bytes);
}

/** The code that the app shows `later` codes from now. */
export function appCode(secret: string, later = 0): string {
  return codeAt(fromBase32(secret), stepAt(Date.now()) + later);
}
