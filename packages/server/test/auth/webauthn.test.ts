/**
 * What a passkey says (S40), with what Chrome gives a page: its own virtual authenticator made
 * these four, so nothing here is as this server would have written it.
 */
import { readFile } from 'node:fs/promises';
import { passkeyCreateBodySchema, passkeyLoginBodySchema } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  checkPasskey,
  readClientData,
  readNewPasskey,
  type ClientData,
  type NewPasskey,
} from '../../src/auth/webauthn.js';

const { passkeys } = z
  .object({
    passkeys: z.array(
      z.object({
        synced: z.boolean(),
        made: passkeyCreateBodySchema.omit({ name: true }),
        signed: z.array(passkeyLoginBodySchema),
      }),
    ),
  })
  .parse(
    JSON.parse(await readFile(new URL('./passkeys-from-chrome.json', import.meta.url), 'utf8')),
  );

const bytes = (text: string) => Buffer.from(text, 'base64url');
const text = (plain: string) => Buffer.from(plain).toString('base64url');

/** With one bit of one byte changed. */
function changed(data: Buffer, at: number): Buffer {
  const other = Buffer.from(data);
  other.writeUInt8(other.readUInt8(at) ^ 1, at);
  return other;
}

const cases = passkeys.map((one) => ({
  ...one,
  what: `${one.made.algorithm}${one.synced ? ', synced' : ''}`,
}));

describe.each(cases)('a passkey of Chrome ($what)', ({ made, signed, synced }) => {
  const client = readClientData(bytes(made.clientData), 'webauthn.create') as ClientData;
  const said: Parameters<typeof readNewPasskey>[1] = {
    credentialId: bytes(made.credentialId),
    authenticatorData: bytes(made.authenticatorData),
    publicKey: bytes(made.publicKey),
    algorithm: made.algorithm,
  };
  const passkey = readNewPasskey(client, said) as NewPasskey;

  it('is read as it was made', () => {
    expect(client).toEqual({
      challenge: text('challenge-to-make'),
      origin: 'http://localhost:4999',
      host: 'localhost',
    });
    expect(passkey).toMatchObject({
      credentialId: said.credentialId,
      origin: 'http://localhost:4999',
      synced,
    });
  });

  it('signs in, and only with what it signed', () => {
    let { signCount } = passkey;
    for (const [i, one] of signed.entries()) {
      const answer = {
        clientData: bytes(one.clientData),
        authenticatorData: bytes(one.authenticatorData),
        signature: bytes(one.signature),
      };
      const page = readClientData(answer.clientData, 'webauthn.get') as ClientData;
      expect(page.challenge).toBe(text(`challenge-to-sign-${i + 1}`));
      const checked = checkPasskey({ ...passkey, signCount }, page, answer);
      expect(checked).toMatchObject({ ok: true });
      if (checked.ok) signCount = checked.signCount;

      const wrong = { ok: false, reason: 'wrong' };
      for (const part of ['clientData', 'authenticatorData', 'signature'] as const) {
        const data = answer[part];
        for (const at of [0, data.length >> 1, data.length - 1]) {
          const other = { ...answer, [part]: changed(data, at) };
          expect(checkPasskey(passkey, page, other), `${part} ${at}`).toEqual(wrong);
        }
        expect(checkPasskey(passkey, page, { ...answer, [part]: Buffer.alloc(0) })).toEqual(wrong);
      }
      for (const other of passkeys) {
        if (other.made.publicKey === made.publicKey) continue;
        const key = { publicKey: bytes(other.made.publicKey), algorithm: other.made.algorithm };
        expect(checkPasskey({ ...passkey, ...key }, page, answer)).toEqual(wrong);
      }
    }
  });

  it('is not kept with another id, with half of what it says, nor with a key of another kind', () => {
    const { authenticatorData } = said;
    const read = (odd: Partial<typeof said>) => readNewPasskey(client, { ...said, ...odd });
    expect(read({ credentialId: changed(said.credentialId, 0) })).toBeUndefined();
    for (const length of [0, 36, 37, 54, 55, 56]) {
      const cut = authenticatorData.subarray(0, length);
      expect(read({ authenticatorData: cut }), String(length)).toBeUndefined();
    }
    expect(read({ publicKey: Buffer.from('not a key') })).toBeUndefined();
    for (const algorithm of [-7, -8, -257] as const) {
      expect(read({ algorithm }) !== undefined, String(algorithm)).toBe(
        algorithm === made.algorithm,
      );
    }
  });
});

describe('what the browser says of the page', () => {
  const page = (said: object) =>
    readClientData(
      Buffer.from(
        JSON.stringify({
          type: 'webauthn.get',
          challenge: 'abc',
          origin: 'https://siem.example',
          ...said,
        }),
      ),
      'webauthn.get',
    );

  it.each([
    'https://siem.example',
    'https://siem.example:8443',
    'http://localhost',
    'http://localhost:5173',
  ])('is taken from %s', (origin) => {
    expect(page({ origin })).toMatchObject({ origin, host: new URL(origin).hostname });
  });

  it.each([
    'http://siem.example',
    'https://siem.example/',
    'https://SIEM.example',
    'https://user@siem.example',
    'https://10.0.0.5',
    'https://[::1]',
    'http://localhost.evil.example',
    'android:apk-key-hash:abc',
    'null',
    '',
  ])('is not taken from %s', (origin) => {
    expect(page({ origin })).toBeUndefined();
  });

  it('is of what was asked, and not of a page inside of another', () => {
    expect(page({ type: 'webauthn.create' })).toBeUndefined();
    expect(page({ type: 'payment.get' })).toBeUndefined();
    expect(page({ crossOrigin: true })).toBeUndefined();
    expect(page({ crossOrigin: false })).toBeDefined();
    expect(page({ challenge: '' })).toBeUndefined();
    for (const odd of ['', '{', '[]', 'null', '"text"']) {
      expect(readClientData(Buffer.from(odd), 'webauthn.get')).toBeUndefined();
    }
  });
});
