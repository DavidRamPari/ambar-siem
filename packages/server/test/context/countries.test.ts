/** In which country an address is, from a file of this machine (S28, `src/context/countries.ts`). */
import { mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { addressFacts, networkOf } from '../../src/context/addresses.js';
import { createCountries, NO_COUNTRIES } from '../../src/context/countries.js';
import { flat, mmdb, nested } from '../helpers/mmdb.js';

let dir: string;
let path: string;
let clock: number;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'countries-'));
  path = join(dir, 'countries.mmdb');
  clock = Date.parse('2026-12-24T12:00:00Z');
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const now = () => clock;
const later = () => (clock += 61_000);
/** Written at another moment, so it is seen to be another file. */
function write(file: Buffer): void {
  writeFileSync(path, file);
  utimesSync(path, new Date(clock), new Date(clock));
}

const PERU = mmdb({ '200.48.0.0/16': nested('PE'), '2800:200::/32': nested('PE') });

describe('createCountries', () => {
  it('knows the country of an address of either version', () => {
    write(PERU);
    const countries = createCountries(path, { now });
    expect(countries.of('200.48.225.130')).toBe('PE');
    expect(countries.of('2800:200::1')).toBe('PE');
    expect(countries.of('200.49.0.1')).toBeNull();
    expect(countries.of('not an address')).toBeNull();
  });

  it('reads the databases that write it in another way', () => {
    write(mmdb({ '1.1.1.0/24': flat('AU'), '9.9.9.0/24': nested('ZZ') }, 'country ipv4'));
    const countries = createCountries(path, { now });
    expect(countries.of('1.1.1.1')).toBe('AU');
    expect(countries.of('9.9.9.9')).toBeNull();
  });

  it.each([
    ['DBIP-Country-Lite', 'DB-IP', 'https://db-ip.com'],
    ['GeoLite2-Country', 'MaxMind', 'https://www.maxmind.com'],
    ['something else', 'something else', null],
  ])('says whose data it is: %s', (type, name, url) => {
    write(mmdb({ '200.48.0.0/16': nested('PE') }, type));
    expect(createCountries(path, { now }).source()).toEqual({
      name,
      url,
      builtAt: '2026-12-01T00:00:00.000Z',
    });
  });

  it('has nothing to say while there is no file, and takes it when it comes', () => {
    const countries = createCountries(path, { now });
    expect([countries.of('200.48.0.1'), countries.source()]).toEqual([null, null]);
    write(PERU);
    // It looks once a minute, and not for each address.
    expect(countries.of('200.48.0.1')).toBeNull();
    later();
    expect(countries.of('200.48.0.1')).toBe('PE');
  });

  it('goes on with the one it had when another cannot be read, and says it once', () => {
    write(PERU);
    const onError = vi.fn();
    const countries = createCountries(path, { now, onError });
    expect(countries.of('200.48.0.1')).toBe('PE');
    later();
    write(Buffer.from('not a database'));
    expect(countries.of('200.48.0.1')).toBe('PE');
    later();
    expect(countries.of('200.48.0.1')).toBe('PE');
    expect(onError).toHaveBeenCalledTimes(1);
    later();
    write(mmdb({ '200.48.0.0/16': nested('CL') }));
    expect(countries.of('200.48.0.1')).toBe('CL');
    later();
    rmSync(path);
    expect(countries.of('200.48.0.1')).toBe('CL');
  });

  it('answers with a file that is damaged after its description', () => {
    const file = Buffer.from(PERU);
    file.fill(0xff, 0, 60);
    write(file);
    expect(createCountries(path, { now }).of('200.48.0.1')).toBeNull();
  });
});

describe('the network of an address', () => {
  it.each([
    ['8.8.8.8', 'public'],
    ['2606:4700:4700::1111', 'public'],
    ['10.20.0.5', 'private'],
    ['172.16.4.1', 'private'],
    ['192.168.1.20', 'private'],
    ['fd12:3456::1', 'private'],
    ['100.64.3.2', 'carrier'],
    ['127.0.0.1', 'loopback'],
    ['::1', 'loopback'],
    ['169.254.10.1', 'link-local'],
    ['fe80::1', 'link-local'],
    ['224.0.0.251', 'multicast'],
    ['255.255.255.255', 'multicast'],
    ['203.0.113.45', 'documentation'],
    ['2001:db8::7', 'documentation'],
    ['240.0.0.1', 'reserved'],
    ['0.0.0.0', 'reserved'],
    ['nothing', 'reserved'],
  ])('%s: %s', (address, network) => {
    expect(networkOf(address)).toBe(network);
  });

  it('looks for the country of the public ones only', () => {
    const of = vi.fn(() => 'PE');
    const countries = { ...NO_COUNTRIES, of };
    expect(addressFacts('200.48.0.1', countries)).toEqual({ network: 'public', country: 'PE' });
    expect(addressFacts('10.0.0.1', countries)).toEqual({ network: 'private', country: null });
    expect(of).toHaveBeenCalledTimes(1);
  });
});
