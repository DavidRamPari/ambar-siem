/**
 * The country of an address (S28, ARCHITECTURE §7.2), from a database in the MMDB format that
 * the operator puts in this machine (`npm run countries:update`). Without one no country is
 * shown, and nothing else changes.
 *
 * The file is read whole, once, and again when it changes, so a new one needs no restart. One
 * that cannot be read leaves the one before in use.
 */
import { readFileSync, statSync } from 'node:fs';
import type { CountrySource } from '@centinela/shared';
import { Reader, type Response } from 'mmdb-lib';
import { z } from 'zod';

export interface Countries {
  /** ISO 3166-1; null when it is not known. */
  of(address: string): string | null;
  /** What has to be said wherever a country is shown; null without a database. */
  source(): CountrySource | null;
}

export const NO_COUNTRIES: Countries = { of: () => null, source: () => null };

/** How often the file is looked at, when somebody asks for a country. */
const LOOK_EVERY_MS = 60_000;
/** Databases of countries take less than 50 MB; one of cities, which also has them, 130. */
const MAX_DATABASE_BYTES = 300 * 1024 * 1024;

const code = z.string().regex(/^[A-Z]{2}$/);
/** DB-IP and MaxMind write `country.iso_code`; other databases, `country_code`. */
const recordSchema = z.object({
  country: z.object({ iso_code: code }).optional().catch(undefined),
  country_code: code.optional().catch(undefined),
});

/** Some databases write this for an address that is in none. */
const NOWHERE = 'ZZ';

function countryOf(record: unknown): string | null {
  const read = recordSchema.safeParse(record);
  if (!read.success) return null;
  const found = read.data.country?.iso_code ?? read.data.country_code ?? NOWHERE;
  return found === NOWHERE ? null : found;
}

/** Whose data it is, by the name that the file has for itself. */
function sourceOf({ databaseType, buildEpoch }: Reader<Response>['metadata']): CountrySource {
  const builtAt = Number.isNaN(buildEpoch.getTime()) ? null : buildEpoch.toISOString();
  if (/^DBIP/i.test(databaseType)) return { name: 'DB-IP', url: 'https://db-ip.com', builtAt };
  if (/^Geo(?:Lite|IP)2/i.test(databaseType)) {
    return { name: 'MaxMind', url: 'https://www.maxmind.com', builtAt };
  }
  return { name: databaseType, url: null, builtAt };
}

interface Loaded {
  reader: Reader<Response>;
  source: CountrySource;
}

/** Throws when it is not a database of countries. */
export function openCountries(file: Buffer): Loaded {
  const reader = new Reader<Response>(file);
  return { reader, source: sourceOf(reader.metadata) };
}

export interface CountriesOptions {
  now?: () => number;
  onError?: (err: unknown) => void;
}

export function createCountries(
  path: string,
  { now = Date.now, onError }: CountriesOptions = {},
): Countries {
  let loaded: Loaded | undefined;
  /** The file as it was when it was last read, whether it could be used or not. */
  let version: string | undefined;
  let lookedAt = Number.NEGATIVE_INFINITY;

  function current(): Loaded | undefined {
    if (Math.abs(now() - lookedAt) < LOOK_EVERY_MS) return loaded;
    lookedAt = now();
    const file = statSync(path, { throwIfNoEntry: false });
    // One that was taken away stays in use until the server starts again.
    if (file === undefined || !file.isFile() || file.size === 0) return loaded;
    const found = `${file.mtimeMs} ${file.size}`;
    if (found === version) return loaded;
    version = found;
    try {
      if (file.size > MAX_DATABASE_BYTES) throw new Error('the database of countries is too big');
      loaded = openCountries(readFileSync(path));
    } catch (err) {
      onError?.(err);
    }
    return loaded;
  }

  return {
    of(address) {
      const { reader } = current() ?? {};
      if (reader === undefined) return null;
      try {
        return countryOf(reader.get(address));
      } catch {
        return null; // An address of the other version of IP, or a damaged part of the file.
      }
    },
    source: () => current()?.source ?? null,
  };
}
