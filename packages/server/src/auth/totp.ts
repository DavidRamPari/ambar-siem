/**
 * The codes of an authenticator app: TOTP (RFC 6238) with SHA-1, six digits and thirty seconds,
 * which is what every app takes. SHA-1 is not a weakness here: HMAC does not need a hash without
 * collisions.
 */
import { createHmac } from 'node:crypto';
import { safeEqual } from '../security/compare.js';

const STEP_MS = 30_000;
/** The clock of a phone can be off by this many codes, before or after. */
const NEIGHBOURS = 1;
/** 160 bits, the length that RFC 4226 recommends. */
export const SECRET_BYTES = 20;
/** Shown by the apps. Without the accent, which some of them do not draw. */
const ISSUER = 'Ambar';

/** The number of the code that is good at `ms`. */
export function stepAt(ms: number): number {
  return Math.floor(ms / STEP_MS);
}

export function codeAt(secret: Buffer, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac('sha1', secret).update(counter).digest();
  const offset = (digest[digest.length - 1] ?? 0) & 0x0f;
  const number = digest.readUInt32BE(offset) & 0x7fffffff;
  return String(number % 1_000_000).padStart(6, '0');
}

/** Which of the codes that are good at `ms` is `code`. All are compared, whichever it is. */
export function matchingStep(secret: Buffer, code: string, ms: number): number | undefined {
  const now = stepAt(ms);
  let found: number | undefined;
  for (let step = now - NEIGHBOURS; step <= now + NEIGHBOURS; step += 1) {
    if (safeEqual(code, codeAt(secret, step))) found = step;
  }
  return found;
}

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** RFC 4648 base32 without padding, as the apps take a secret. */
export function toBase32(bytes: Buffer): string {
  let text = '';
  let bits = 0;
  let value = 0;
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      text += BASE32[(value >> bits) & 31];
    }
    value &= (1 << bits) - 1;
  }
  return bits === 0 ? text : text + BASE32[(value << (5 - bits)) & 31];
}

/** What the picture for the camera says. */
export function otpauthUri(secret: Buffer, username: string): string {
  const label = `${ISSUER}:${encodeURIComponent(username)}`;
  return `otpauth://totp/${label}?secret=${toBase32(secret)}&issuer=${ISSUER}`;
}
