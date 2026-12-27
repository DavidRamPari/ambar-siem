/** The certificate that hosts and browsers see (S58), asked for as they do. */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer as createPlainServer, type AddressInfo, type Server } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createSecureContext, createServer } from 'node:tls';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { endsSoon, readCertificate } from '../../src/health/certificate.js';

const DAY = 86_400_000;

describe('readCertificate', () => {
  const folder = mkdtempSync(join(tmpdir(), 'ambar-certificate-'));
  let proxy: Server;
  let silent: Server;

  /** One that nobody signed, for some days from now. */
  function made(name: string, days: number) {
    const [key, cert] = [join(folder, `${name}.key`), join(folder, `${name}.pem`)];
    const asked = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes'];
    execFileSync(
      'openssl',
      ['req', '-x509', ...asked, '-keyout', key, '-out', cert, '-days', String(days)].concat([
        '-subj',
        `/CN=${name}`,
      ]),
      { stdio: 'pipe' },
    );
    return { key: readFileSync(key), cert: readFileSync(cert) };
  }
  const listen = (server: Server) =>
    new Promise<Server>((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
  const portOf = (server: Server) => (server.address() as AddressInfo).port;
  const daysLeft = async (name: string, server = proxy) => {
    const dates = await readCertificate({ host: '127.0.0.1', port: portOf(server), name }, 500);
    return dates && Math.round((dates.to.getTime() - Date.now()) / DAY);
  };

  beforeAll(async () => {
    const ours = createSecureContext(made('siem.company.lan', 40));
    proxy = await listen(
      createServer({
        ...made('other.company.lan', 5),
        SNICallback: (name, answer) => answer(null, name === 'siem.company.lan' ? ours : undefined),
      }),
    );
    silent = await listen(createPlainServer(() => undefined));
  });
  afterAll(() => {
    proxy.close();
    silent.close();
    rmSync(folder, { recursive: true });
  });

  it('reads the dates of the one of the name that people write, whoever signed it', async () => {
    expect(await daysLeft('siem.company.lan')).toBe(40);
    expect(await daysLeft('another.company.lan')).toBe(5);
    // An address is not a name that can be asked for.
    expect(await daysLeft('127.0.0.1')).toBe(5);
  });

  it('is null when nobody shows one', async () => {
    expect(await daysLeft('siem.company.lan', silent)).toBeNull();
    const gone = await listen(createPlainServer());
    const port = portOf(gone);
    await new Promise((resolve) => gone.close(resolve));
    const place = { host: '127.0.0.1', port, name: 'siem.company.lan' };
    expect(await readCertificate(place)).toBeNull();
    expect(await readCertificate({ ...place, host: 'nobody.invalid' })).toBeNull();
  });
});

describe('endsSoon', () => {
  const T0 = Date.parse('2026-12-26T00:00:00Z');
  const HOUR = DAY / 24;
  /** With how much left it is said, of one that lasts this long. */
  const saidWith = (whole: number, left: number) =>
    endsSoon({ from: new Date(T0), to: new Date(T0 + whole) }, new Date(T0 + whole - left));

  it.each([
    ['a year', 365 * DAY, 21 * DAY],
    ['ninety days, which are renewed with thirty left', 90 * DAY, 15 * DAY],
    ['six days', 6 * DAY, DAY],
    ['the twelve hours of the ones that the installation signs', 12 * HOUR, 2 * HOUR],
  ])('of %s', (_, whole, left) => {
    expect(saidWith(whole, left)).toBe(false);
    expect(saidWith(whole, left - 1)).toBe(true);
    expect(saidWith(whole, -HOUR)).toBe(true);
  });
});
