/** Bringing the database of countries (S28, `src/context/download-countries.ts`). */
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  downloadCountries,
  downloadUrl,
  monthsToTry,
} from '../../src/context/download-countries.js';
import { mmdb, nested } from '../helpers/mmdb.js';

let dir: string;
let path: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'countries-'));
  path = join(dir, 'data', 'countries.mmdb');
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const now = new Date('2026-12-24T12:00:00Z');
const GOOD = mmdb({ '8.8.8.0/24': nested('US'), '200.48.0.0/16': nested('PE') });

/** Answers each address with what it is given, and 404 for the others. */
const server = (files: Record<string, Buffer | number>) =>
  vi.fn<typeof fetch>((url) => {
    const file = (typeof url === 'string' ? files[url] : undefined) ?? 404;
    return Promise.resolve(
      typeof file === 'number'
        ? new Response(null, { status: file })
        : new Response(new Uint8Array(file)),
    );
  });

const left = () => (existsSync(dirname(path)) ? readdirSync(dirname(path)) : []);

describe('downloadCountries', () => {
  it('brings the one of this month', async () => {
    const fetch = server({ [downloadUrl('2026-12')]: gzipSync(GOOD) });
    const brought = await downloadCountries({ path, now, fetch });
    expect(brought).toEqual({ month: '2026-12', bytes: GOOD.length });
    expect(readFileSync(path).equals(GOOD)).toBe(true);
    expect(left()).toEqual(['countries.mmdb']);
    expect(fetch.mock.calls.map(([url, init]) => [url, init?.redirect])).toEqual([
      ['https://download.db-ip.com/free/dbip-country-lite-2026-12.mmdb.gz', 'error'],
    ]);
  });

  it('brings the one before when there is none of this month yet', async () => {
    const fetch = server({ [downloadUrl('2025-12')]: gzipSync(GOOD) });
    const january = new Date('2026-01-01T00:30:00Z');
    expect(monthsToTry(january)).toEqual(['2026-01', '2025-12']);
    expect((await downloadCountries({ path, now: january, fetch })).month).toBe('2025-12');
  });

  it.each<[string, Buffer | number, RegExp]>([
    ['an error', 503, /answered 503/],
    ['a page instead of a file', Buffer.from('<html>'), /header/],
    ['a file that is not a database', gzipSync(Buffer.from('nothing')), /./],
    [
      'a database that does not know where anything is',
      gzipSync(mmdb({ '8.8.8.0/24': nested('PE') })),
      /not a database of countries/,
    ],
  ])('leaves the one it had with %s', async (_, file, message) => {
    const first = server({ [downloadUrl('2026-12')]: gzipSync(GOOD) });
    await downloadCountries({ path, now, fetch: first });
    const fetch = server({ [downloadUrl('2026-12')]: file });
    await expect(downloadCountries({ path, now, fetch })).rejects.toThrow(message);
    expect(readFileSync(path).equals(GOOD)).toBe(true);
    expect(left()).toEqual(['countries.mmdb']);
  });

  it('stops reading what is too long, and what grows too much', async () => {
    const endless = new ReadableStream<Uint8Array>({
      pull: (controller) => controller.enqueue(new Uint8Array(1024 * 1024)),
    });
    const fetch = vi.fn<typeof globalThis.fetch>(() => Promise.resolve(new Response(endless)));
    await expect(downloadCountries({ path, now, fetch })).rejects.toThrow(/bigger than it should/);
    const bomb = gzipSync(Buffer.alloc(101 * 1024 * 1024));
    await expect(
      downloadCountries({ path, now, fetch: server({ [downloadUrl('2026-12')]: bomb }) }),
    ).rejects.toThrow(/larger than/);
    expect(left()).toEqual([]);
  });

  it('says so when there is no file, and takes a folder that is there', async () => {
    await expect(downloadCountries({ path, now, fetch: server({}) })).rejects.toThrow(/no file/);
    writeFileSync(join(dir, 'other'), '');
    const fetch = server({ [downloadUrl('2026-12')]: gzipSync(GOOD) });
    await downloadCountries({ path: join(dir, 'countries.mmdb'), now, fetch });
    expect(readdirSync(dir).sort()).toEqual(['countries.mmdb', 'other']);
  });
});
