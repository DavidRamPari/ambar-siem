/** What a host needs to trust a server with an authority of its own (S43). */
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { readAuthority } from '../../src/security/authority.js';
import {
  TEST_AUTHORITY,
  TEST_AUTHORITY_FINGERPRINT,
  TEST_SELF_SIGNED,
} from '../helpers/certificates.js';

describe('the authority of HTTPS_CA_FILE', () => {
  let folder: string;
  beforeAll(async () => {
    folder = await mkdtemp(join(tmpdir(), 'centinela-authority-'));
  });
  afterAll(() => rm(folder, { recursive: true, force: true }));

  const read = async (text: string) => {
    const path = join(folder, 'ca.crt');
    await writeFile(path, text);
    return readAuthority(path);
  };

  it('is its certificate and the fingerprint that openssl shows', async () => {
    expect(await read(TEST_AUTHORITY)).toEqual({
      text: TEST_AUTHORITY,
      fingerprint: TEST_AUTHORITY_FINGERPRINT,
    });
    // As Windows writes a file.
    expect((await read(TEST_AUTHORITY.replaceAll('\n', '\r\n'))).text).toBe(TEST_AUTHORITY);
  });

  it('can be a certificate that signed itself, or several', async () => {
    const both = await read(`${TEST_SELF_SIGNED}\n${TEST_AUTHORITY}`);
    expect(both.text).toBe(`${TEST_SELF_SIGNED}${TEST_AUTHORITY}`);
    expect(both.fingerprint).not.toBe(TEST_AUTHORITY_FINGERPRINT);
  });

  it('gives away nothing else that the file has', async () => {
    const key = '-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----';
    const { text } = await read(`subject=CN = secret\n${key}\n${TEST_AUTHORITY}${key}\n`);
    expect(text).toBe(TEST_AUTHORITY);
  });

  it.each([
    ['nothing', ''],
    ['only a key', '-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n'],
    ['half a certificate', TEST_AUTHORITY.slice(0, 200)],
    ['something else in its place', TEST_AUTHORITY.replace(/\n[^-]+\n/, '\nbm90aGluZw==\n')],
    ['too many', TEST_AUTHORITY.repeat(9)],
  ])('is refused when the file has %s', async (_what, text) => {
    await expect(read(text)).rejects.toThrow();
  });
});
