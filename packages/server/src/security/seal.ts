/**
 * Short secrets at rest, sealed with AES-256-GCM, authenticated encryption from Node's own
 * crypto (S17-08): the credentials of the connectors and the second factor of the accounts.
 *
 * - A key of the configuration is not used directly: HKDF-SHA256 derives one for each purpose,
 *   so two uses never share a key.
 * - Each seal has a random 96-bit nonce and a 128-bit tag. The sealed bytes are
 *   `version (1) || nonce (12) || tag (16) || ciphertext`.
 * - The additional data says what the secret belongs to. Someone who can write the database
 *   cannot move it to another row without the tag failing.
 */
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';

const VERSION = 1;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const HEADER_BYTES = 1 + NONCE_BYTES + TAG_BYTES;

/** The AES-256 key for one purpose, derived from a secret of the configuration. */
export function deriveKey(secret: Buffer | string, purpose: string): Buffer {
  return Buffer.from(hkdfSync('sha256', secret, Buffer.alloc(0), purpose, 32));
}

export function seal(key: Buffer, plaintext: string, belongsTo: string): Buffer {
  const nonce = randomBytes(NONCE_BYTES);
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG_BYTES });
  cipher.setAAD(Buffer.from(belongsTo, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return Buffer.concat([Buffer.from([VERSION]), nonce, cipher.getAuthTag(), ciphertext]);
}

/**
 * Where the secrets of one purpose are kept: whoever changes the secret of the configuration has
 * to find all of them (`change-secrets.ts`).
 */
export interface SealedColumn {
  purpose: string;
  table: string;
  column: string;
  /** The columns of its row that `belongsTo` needs, `id` among them. */
  row: readonly string[];
  belongsTo: (row: Readonly<Record<string, string>>) => string;
}

/** What was sealed, or undefined with another key, for another row or when it was changed. */
export function unseal(key: Buffer, sealed: Buffer, belongsTo: string): string | undefined {
  if (sealed.length <= HEADER_BYTES || sealed[0] !== VERSION) return undefined;
  const nonce = sealed.subarray(1, 1 + NONCE_BYTES);
  const tag = sealed.subarray(1 + NONCE_BYTES, HEADER_BYTES);
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG_BYTES });
    decipher.setAAD(Buffer.from(belongsTo, 'utf8'));
    decipher.setAuthTag(tag);
    return Buffer.concat([
      decipher.update(sealed.subarray(HEADER_BYTES)),
      decipher.final(),
    ]).toString('utf8');
  } catch {
    return undefined;
  }
}
