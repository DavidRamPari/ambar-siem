/**
 * Brings the database of countries of DB-IP (S28): the Lite one, which is free, comes out each
 * month and is licensed CC BY 4.0. The server never does it on its own: somebody runs
 * `npm run countries:update`.
 *
 * What comes is checked before it takes the place of the file that is there: it has a limit of
 * size, before and after it is decompressed, and it has to know a country.
 */
import { mkdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { createCountries, openCountries } from './countries.js';

/** Each month's file, `2026-12`. */
export const downloadUrl = (month: string): string =>
  `https://download.db-ip.com/free/dbip-country-lite-${month}.mmdb.gz`;

const TIMEOUT_MS = 120_000;
/** The one of December 2026 takes 4 MB, and 8 decompressed. */
const MAX_DOWNLOAD_BYTES = 40 * 1024 * 1024;
const MAX_FILE_BYTES = 100 * 1024 * 1024;

/** An address whose country every database has. */
const WELL_KNOWN = { address: '8.8.8.8', country: 'US' } as const;

export interface DownloadOptions {
  /** Where the file goes; its folder is made. */
  path: string;
  now?: Date;
  fetch?: typeof globalThis.fetch;
}

export interface Downloaded {
  month: string;
  bytes: number;
}

/** The month of a day and the one before, as DB-IP writes them. */
export function monthsToTry(now: Date): [string, string] {
  const month = (back: number) =>
    new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - back, 1)).toISOString().slice(0, 7);
  return [month(0), month(1)];
}

/** The body, cut as soon as it is longer than it can be. */
async function read(response: Response): Promise<Buffer> {
  const pieces: Uint8Array[] = [];
  let bytes = 0;
  for await (const piece of (response.body ?? []) as AsyncIterable<Uint8Array>) {
    bytes += piece.byteLength;
    if (bytes > MAX_DOWNLOAD_BYTES) throw new Error('the file is bigger than it should be');
    pieces.push(piece);
  }
  return Buffer.concat(pieces);
}

export async function downloadCountries({
  path,
  now = new Date(),
  fetch = globalThis.fetch,
}: DownloadOptions): Promise<Downloaded> {
  // The file of a month may not be there yet in its first hours.
  for (const month of monthsToTry(now)) {
    const response = await fetch(downloadUrl(month), {
      redirect: 'error',
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (response.status === 404) continue;
    if (!response.ok) throw new Error(`DB-IP answered ${response.status}`);
    const file = gunzipSync(await read(response), { maxOutputLength: MAX_FILE_BYTES });
    openCountries(file);

    mkdirSync(dirname(path), { recursive: true });
    const beside = `${path}.new`;
    try {
      writeFileSync(beside, file);
      if (createCountries(beside).of(WELL_KNOWN.address) !== WELL_KNOWN.country) {
        throw new Error('what came is not a database of countries');
      }
      renameSync(beside, path);
    } finally {
      rmSync(beside, { force: true });
    }
    return { month, bytes: file.length };
  }
  throw new Error('DB-IP has no file for this month nor for the one before');
}
