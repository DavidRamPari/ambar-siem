import { X509Certificate } from 'node:crypto';
import { readFile } from 'node:fs/promises';

/** A folder of authorities is not what the hosts need. */
const MAX_CERTIFICATES = 8;
const PEM_CERTIFICATE = /-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----/g;

/** What a machine needs to know the certificate of this server when nobody else signed it. */
export interface Authority {
  /** The certificates as PEM, and nothing else that the file may have. */
  text: string;
  /** SHA-256 of the first one, as `openssl x509 -fingerprint -sha256` writes it. */
  fingerprint: string;
}

/**
 * The authority of HTTPS_CA_FILE (S43, ARCHITECTURE §2.5). It is read each time, because the
 * installer writes it once the server is running. Only what is a certificate goes out: a file
 * with its private key inside gives nothing of it away.
 */
export async function readAuthority(path: string): Promise<Authority> {
  const blocks = (await readFile(path, 'utf8')).match(PEM_CERTIFICATE) ?? [];
  if (blocks.length === 0) throw new Error('there is no certificate in it');
  if (blocks.length > MAX_CERTIFICATES) {
    throw new Error(`there are more than ${MAX_CERTIFICATES} certificates in it`);
  }
  const certificates = blocks.map((block) => new X509Certificate(block));
  return {
    text: certificates.map((certificate) => certificate.toString()).join(''),
    fingerprint: certificates[0]?.fingerprint256 ?? '',
  };
}
