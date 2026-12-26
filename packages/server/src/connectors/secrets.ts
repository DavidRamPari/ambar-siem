/**
 * Connector credentials at rest (S17-08), sealed (`security/seal.ts`) under a key derived from
 * `CONNECTOR_SECRET_KEY` and bound to their row: organization, connector id and kind.
 *
 * Opening fails with `CredentialsError`, whose message says only that the credentials cannot be
 * read with this key: never the plaintext, the key or the bytes.
 */
import { deriveKey, seal, unseal, type SealedColumn } from '../security/seal.js';

const VERSION = 1;
const PURPOSE = 'centinela connector credentials v1';

/** What the sealed bytes belong to; part of the authenticated data. */
export interface CredentialsBinding {
  tenantId: string;
  connectorId: string;
  kind: string;
}

export class CredentialsError extends Error {
  constructor() {
    super('the stored credentials cannot be read with this CONNECTOR_SECRET_KEY');
    this.name = 'CredentialsError';
  }
}

/** The AES-256 key for credentials, derived from `CONNECTOR_SECRET_KEY`. */
export function credentialsKey(secretKey: Buffer): Buffer {
  return deriveKey(secretKey, PURPOSE);
}

function row(binding: CredentialsBinding): string {
  return `centinela:connector:v${VERSION}:${binding.tenantId}:${binding.connectorId}:${binding.kind}`;
}

export const CONNECTOR_CREDENTIALS: SealedColumn = {
  purpose: PURPOSE,
  table: 'connectors',
  column: 'credentials',
  row: ['tenant_id', 'id', 'kind'],
  belongsTo: ({ tenant_id = '', id = '', kind = '' }) =>
    row({ tenantId: tenant_id, connectorId: id, kind }),
};

export function sealCredentials(
  key: Buffer,
  plaintext: string,
  binding: CredentialsBinding,
): Buffer {
  return seal(key, plaintext, row(binding));
}

export function openCredentials(key: Buffer, sealed: Buffer, binding: CredentialsBinding): string {
  const plaintext = unseal(key, sealed, row(binding));
  if (plaintext === undefined) throw new CredentialsError();
  return plaintext;
}
