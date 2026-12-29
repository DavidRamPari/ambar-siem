/**
 * Passkeys, on the side of the browser (S40): whether this page can have them, how one is made
 * and how one signs in. The server writes bytes as base64url, and the browser takes them as such.
 */
import {
  PASSKEY_ALGORITHMS,
  passkeyAlgorithmSchema,
  type PasskeyCreateBody,
  type PasskeyDraft,
  type PasskeyLoginBody,
} from '@centinela/shared';

/** As long as the server waits for an answer. */
const TIMEOUT_MS = 5 * 60_000;

/** Why this page has no passkeys: it was opened with an address, or it is of the browser. */
export type PasskeyObstacle = 'address' | 'browser';

export function whyNoPasskeys(): PasskeyObstacle | null {
  const { hostname } = window.location;
  // No browser makes one for a number: the name is what it is good for.
  if (/^[\d.]+$/.test(hostname) || hostname.startsWith('[')) return 'address';
  const has = window.isSecureContext && typeof window.PublicKeyCredential === 'function';
  return has ? null : 'browser';
}

/**
 * `cancelled`: whoever was asked said no, took too long, or the browser does not trust the page,
 * and it does not say which. `exists`: this device has one of the account already.
 */
export type PasskeyProblem = 'cancelled' | 'exists' | 'unusable';

export class PasskeyError extends Error {
  readonly problem: PasskeyProblem;

  constructor(problem: PasskeyProblem, cause?: unknown) {
    super(`passkey: ${problem}`, { cause });
    this.name = 'PasskeyError';
    this.problem = problem;
  }
}

const PROBLEMS: Readonly<Record<string, PasskeyProblem>> = {
  NotAllowedError: 'cancelled',
  AbortError: 'cancelled',
  TimeoutError: 'cancelled',
  InvalidStateError: 'exists',
};

const bytesOf = (text: string): Uint8Array<ArrayBuffer> =>
  Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), (letter) =>
    letter.charCodeAt(0),
  );
const textOf = (bytes: ArrayBuffer): string =>
  btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/={1,2}$/, '');

async function ask(work: () => Promise<Credential | null>): Promise<PublicKeyCredential> {
  let credential: Credential | null;
  try {
    credential = await work();
  } catch (error) {
    const name = error instanceof DOMException ? error.name : '';
    throw new PasskeyError(PROBLEMS[name] ?? 'unusable', error);
  }
  if (!(credential instanceof PublicKeyCredential)) throw new PasskeyError('unusable');
  return credential;
}

/** Asks for the finger, the face or the PIN of the device, and gives what the server keeps. */
export async function makePasskey(
  { challenge, user, exclude }: PasskeyDraft,
  name: string,
): Promise<PasskeyCreateBody> {
  const credential = await ask(() =>
    navigator.credentials.create({
      publicKey: {
        // Without an id it is the name of this page, which is what the server expects.
        rp: { name: 'Ámbar' },
        user: { ...user, id: bytesOf(user.id) },
        challenge: bytesOf(challenge),
        pubKeyCredParams: PASSKEY_ALGORITHMS.map((alg) => ({ type: 'public-key', alg })),
        excludeCredentials: exclude.map((id) => ({ type: 'public-key', id: bytesOf(id) })),
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
        attestation: 'none',
        timeout: TIMEOUT_MS,
      },
    }),
  );
  const response = credential.response as AuthenticatorAttestationResponse;
  const publicKey = response.getPublicKey();
  const algorithm = passkeyAlgorithmSchema.safeParse(response.getPublicKeyAlgorithm());
  if (publicKey === null || !algorithm.success) throw new PasskeyError('unusable');
  return {
    name,
    credentialId: textOf(credential.rawId),
    clientData: textOf(response.clientDataJSON),
    authenticatorData: textOf(response.getAuthenticatorData()),
    publicKey: textOf(publicKey),
    algorithm: algorithm.data,
  };
}

/** Asks which one to sign in with: the browser shows those that it has for this page. */
export async function signWithPasskey(challenge: string): Promise<PasskeyLoginBody> {
  const credential = await ask(() =>
    navigator.credentials.get({
      publicKey: {
        challenge: bytesOf(challenge),
        userVerification: 'required',
        timeout: TIMEOUT_MS,
      },
    }),
  );
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    credentialId: textOf(credential.rawId),
    clientData: textOf(response.clientDataJSON),
    authenticatorData: textOf(response.authenticatorData),
    signature: textOf(response.signature),
  };
}
