/**
 * A passkey as a browser gives it to a page (S40): what `navigator.credentials` answers when one
 * is made and when somebody signs in with it, with a key of its own.
 */
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import type { PasskeyAlgorithm, PasskeyCreateBody, PasskeyLoginBody } from '@centinela/shared';

const FLAGS = { present: 0x01, verified: 0x04, synced: 0x08, copied: 0x10, made: 0x40 };

const sha256 = (data: Buffer | string) => createHash('sha256').update(data).digest();
const text = (data: Buffer) => data.toString('base64url');

/** What a test changes of what a good one says. */
export interface Odd {
  type?: string;
  origin?: string;
  host?: string;
  crossOrigin?: boolean;
  verified?: boolean;
  present?: boolean;
  /** It says that it is in a copy, which only one that is in several devices can be. */
  copied?: boolean;
  signCount?: number;
}

export interface SoftPasskey {
  credentialId: string;
  /** How many times it has signed. A test can take it back. */
  signCount: number;
  create(challenge: string, name?: string, odd?: Odd): PasskeyCreateBody;
  signIn(challenge: string, odd?: Odd): PasskeyLoginBody;
}

function keysOf(algorithm: PasskeyAlgorithm): { publicKey: KeyObject; privateKey: KeyObject } {
  if (algorithm === -8) return generateKeyPairSync('ed25519');
  if (algorithm === -257) return generateKeyPairSync('rsa', { modulusLength: 2048 });
  return generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
}

export function softPasskey({
  origin = 'https://siem.example',
  algorithm = -7,
  synced = false,
  counts = true,
}: {
  origin?: string;
  algorithm?: PasskeyAlgorithm;
  synced?: boolean;
  /** Those that are in several devices say 0 always. */
  counts?: boolean;
} = {}): SoftPasskey {
  const { publicKey, privateKey } = keysOf(algorithm);
  const id = randomBytes(32);

  const clientData = (challenge: string, type: string, odd: Odd) =>
    Buffer.from(
      JSON.stringify({
        type: odd.type ?? type,
        challenge,
        origin: odd.origin ?? origin,
        crossOrigin: odd.crossOrigin ?? false,
      }),
    );
  const authenticatorData = (odd: Odd, made?: Buffer) => {
    const flags =
      ((odd.present ?? true) ? FLAGS.present : 0) |
      ((odd.verified ?? true) ? FLAGS.verified : 0) |
      (synced ? FLAGS.synced | FLAGS.copied : 0) |
      (odd.copied ? FLAGS.copied : 0) |
      (made ? FLAGS.made : 0);
    const count = Buffer.alloc(4);
    count.writeUInt32BE(odd.signCount ?? passkey.signCount);
    return Buffer.concat([
      sha256(odd.host ?? new URL(odd.origin ?? origin).hostname),
      Buffer.from([flags]),
      count,
      made ?? Buffer.alloc(0),
    ]);
  };

  const passkey: SoftPasskey = {
    credentialId: text(id),
    signCount: 0,
    create(challenge, name = 'Laptop', odd = {}) {
      const length = Buffer.alloc(2);
      length.writeUInt16BE(id.length);
      // The model, the id, and the key as CBOR, which the server does not read.
      const made = Buffer.concat([Buffer.alloc(16), length, id, Buffer.from([0xa0])]);
      return {
        name,
        credentialId: text(id),
        clientData: text(clientData(challenge, 'webauthn.create', odd)),
        authenticatorData: text(authenticatorData(odd, made)),
        publicKey: text(publicKey.export({ format: 'der', type: 'spki' })),
        algorithm,
      };
    },
    signIn(challenge, odd = {}) {
      if (counts) passkey.signCount += 1;
      const client = clientData(challenge, 'webauthn.get', odd);
      const data = authenticatorData(odd);
      const signed = Buffer.concat([data, sha256(client)]);
      return {
        credentialId: text(id),
        clientData: text(client),
        authenticatorData: text(data),
        signature: text(sign(algorithm === -8 ? null : 'sha256', signed, privateKey)),
      };
    },
  };
  return passkey;
}
