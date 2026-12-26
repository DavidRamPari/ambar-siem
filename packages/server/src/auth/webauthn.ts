/**
 * What a passkey says, checked as the WebAuthn specification asks of a server (S40, ARCHITECTURE
 * §12.3; https://www.w3.org/TR/webauthn-3/#sctn-rp-operations). It reads neither the database nor
 * the clock.
 *
 * The attestation, with which a device says who made it, is neither asked for nor read: it is for
 * whoever allows only some models. Without it there is no CBOR to read either, since the browser
 * gives the public key as Node takes it.
 */
import { createHash, createPublicKey, verify, type KeyObject } from 'node:crypto';
import { isIP } from 'node:net';
import type { PasskeyAlgorithm } from '@centinela/shared';
import { z } from 'zod';

const MAX_CREDENTIAL_ID_BYTES = 1023;
const RSA_BITS = { least: 2048, most: 4096 };

const clientDataSchema = z.object({
  type: z.string(),
  challenge: z.string().min(1),
  origin: z.string(),
  crossOrigin: z.boolean().optional(),
});

/** What the browser says of the page that asked. The passkey signs it. */
export interface ClientData {
  challenge: string;
  /** Such as https://siem.company.lan */
  origin: string;
  /** Its name, for which the passkey is good. */
  host: string;
}

/**
 * The origin of a page that can use passkeys: HTTPS, or this same machine, and with a name, since
 * no browser makes one for an address.
 */
function pageOf(origin: string): Pick<ClientData, 'origin' | 'host'> | undefined {
  if (!URL.canParse(origin)) return undefined;
  const { protocol, hostname, origin: whole } = new URL(origin);
  const secure = protocol === 'https:' || (protocol === 'http:' && hostname === 'localhost');
  if (!secure || whole !== origin || hostname.startsWith('[') || isIP(hostname) !== 0) {
    return undefined;
  }
  return { origin, host: hostname };
}

/** Undefined when it is for something else, or of a page inside of another one. */
export function readClientData(
  bytes: Buffer,
  type: 'webauthn.create' | 'webauthn.get',
): ClientData | undefined {
  let json: unknown;
  try {
    json = JSON.parse(bytes.toString('utf8'));
  } catch {
    return undefined;
  }
  const { data } = clientDataSchema.safeParse(json);
  if (data?.type !== type || data.crossOrigin === true) return undefined;
  const page = pageOf(data.origin);
  return page && { ...page, challenge: data.challenge };
}

interface AuthenticatorData {
  /** SHA-256 of the name for which it is good. */
  hostHash: Buffer;
  /** Somebody touched it, and it knew who: by a finger, a face or a PIN. */
  verified: boolean;
  /** It can be in more devices than the one where it was made. */
  synced: boolean;
  /** How many times it has signed, or always 0. */
  signCount: number;
  /** Of the one that was just made. */
  credentialId: Buffer | null;
}

/** UP, UV, BE, BS and AT of https://www.w3.org/TR/webauthn-3/#authdata-flags */
const [PRESENT, VERIFIED, SYNCED, COPIED, HAS_CREDENTIAL] = [0x01, 0x04, 0x08, 0x10, 0x40];

/** https://www.w3.org/TR/webauthn-3/#sctn-authenticator-data */
function readAuthenticatorData(bytes: Buffer): AuthenticatorData | undefined {
  if (bytes.length < 37) return undefined;
  const has = (flag: number) => (bytes.readUInt8(32) & flag) !== 0;
  // One that cannot be in a copy does not say that it is in one: the specification has every
  // server check it, when a passkey is made and each time that it signs (§6.1.3, §7.1, §7.2).
  if (has(COPIED) && !has(SYNCED)) return undefined;
  let credentialId: Buffer | null = null;
  if (has(HAS_CREDENTIAL)) {
    // Sixteen bytes say which model it is.
    if (bytes.length < 55) return undefined;
    const length = bytes.readUInt16BE(53);
    if (length === 0 || length > MAX_CREDENTIAL_ID_BYTES || bytes.length <= 55 + length) {
      return undefined;
    }
    credentialId = bytes.subarray(55, 55 + length);
  }
  return {
    hostHash: bytes.subarray(0, 32),
    verified: has(PRESENT) && has(VERIFIED),
    synced: has(SYNCED),
    signCount: bytes.readUInt32BE(33),
    credentialId,
  };
}

const sha256 = (data: Buffer | string): Buffer => createHash('sha256').update(data).digest();

const isFor = (host: string, { hostHash }: AuthenticatorData): boolean =>
  sha256(host).equals(hostHash);

/** The public half, when it is of the algorithm that it says and strong enough. */
function readPublicKey(spki: Buffer, algorithm: PasskeyAlgorithm): KeyObject | undefined {
  let key: KeyObject;
  try {
    key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  } catch {
    return undefined;
  }
  const { asymmetricKeyType: type, asymmetricKeyDetails: details = {} } = key;
  const bits = details.modulusLength ?? 0;
  const right = {
    [-7]: type === 'ec' && details.namedCurve === 'prime256v1',
    [-8]: type === 'ed25519',
    [-257]:
      type === 'rsa' &&
      bits >= RSA_BITS.least &&
      bits <= RSA_BITS.most &&
      details.publicExponent === 65_537n,
  }[algorithm];
  return right ? key : undefined;
}

export interface NewPasskey {
  credentialId: Buffer;
  publicKey: Buffer;
  algorithm: PasskeyAlgorithm;
  origin: string;
  signCount: number;
  synced: boolean;
}

/**
 * What to keep of the one that a browser just made, or undefined when it does not fit. Whoever
 * makes it is signed in and wrote their password, so there is nobody to prove anything to: with
 * another public half it would only not open the account later.
 */
export function readNewPasskey(
  { host, origin }: ClientData,
  said: Pick<NewPasskey, 'credentialId' | 'publicKey' | 'algorithm'> & {
    authenticatorData: Buffer;
  },
): NewPasskey | undefined {
  const data = readAuthenticatorData(said.authenticatorData);
  const { credentialId, publicKey, algorithm } = said;
  if (data?.verified !== true || !isFor(host, data)) return undefined;
  if (data.credentialId === null || !data.credentialId.equals(credentialId)) return undefined;
  if (readPublicKey(publicKey, algorithm) === undefined) return undefined;
  const { signCount, synced } = data;
  return { credentialId, publicKey, algorithm, origin, signCount, synced };
}

export type PasskeyCheck =
  | { ok: true; signCount: number }
  /** `copied`: it has signed fewer times than it had, so there are two of it. */
  | { ok: false; reason: 'wrong' | 'copied' };

/** Whether what somebody sent to sign in is of `passkey`. */
export function checkPasskey(
  passkey: Pick<NewPasskey, 'publicKey' | 'algorithm' | 'origin' | 'signCount'>,
  client: ClientData,
  said: { clientData: Buffer; authenticatorData: Buffer; signature: Buffer },
): PasskeyCheck {
  const data = readAuthenticatorData(said.authenticatorData);
  const key = readPublicKey(passkey.publicKey, passkey.algorithm);
  const right =
    data?.verified === true &&
    key !== undefined &&
    client.origin === passkey.origin &&
    isFor(client.host, data) &&
    isSigned(key, passkey.algorithm, said);
  if (!right) return { ok: false, reason: 'wrong' };
  const { signCount } = data;
  const counts = signCount > 0 || passkey.signCount > 0;
  if (counts && signCount <= passkey.signCount) return { ok: false, reason: 'copied' };
  return { ok: true, signCount };
}

function isSigned(
  key: KeyObject,
  algorithm: PasskeyAlgorithm,
  said: { clientData: Buffer; authenticatorData: Buffer; signature: Buffer },
): boolean {
  const signed = Buffer.concat([said.authenticatorData, sha256(said.clientData)]);
  try {
    // What Node does by itself is what WebAuthn uses: DER for ES256, and PKCS #1 v1.5 for RS256.
    return verify(algorithm === -8 ? null : 'sha256', signed, key, said.signature);
  } catch {
    // Some keys throw at a signature of another length.
    return false;
  }
}
