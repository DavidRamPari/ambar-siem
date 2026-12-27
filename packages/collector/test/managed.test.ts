/**
 * The collector of an installation (S65): it asks the server which devices there are, takes
 * messages from them and from nobody else, and goes on while the server does not answer.
 */
import { createSocket } from 'node:dgram';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { Logger } from '../src/log.js';
import {
  createManagedCollector,
  managedEnvSchema,
  queueOf,
  type ManagedCollector,
} from '../src/managed.js';
import { TOKEN, closed, octets, tcpClient, tempDir, until } from './helpers.js';

interface Device {
  name: string;
  address: string;
  kind: string;
  timezone: string;
}
const FIREWALL: Device = {
  name: 'FW-01',
  address: '127.0.0.1',
  kind: 'fortigate',
  timezone: 'America/Lima',
};
const SWITCH: Device = { name: 'sw.piso-2', address: '127.0.0.2', kind: 'other', timezone: 'UTC' };

/** A server that says which devices there are, and stores what it is sent. */
class FakeServer {
  devices: unknown = { items: [] };
  status = 200;
  asked = 0;
  /** What it was told the last time that it was asked. */
  report: { refused: Array<{ address: string; lastSeenAt: string }> } = { refused: [] };
  readonly tokens = new Set<string | undefined>();
  readonly stored: Array<{ query: Record<string, string>; envelope: Record<string, unknown> }> = [];
  private server: Server | undefined;
  port = 0;

  get url(): string {
    return `http://127.0.0.1:${this.port}`;
  }
  async start(port = 0): Promise<void> {
    this.server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        const url = new URL(req.url ?? '/', 'http://x');
        this.tokens.add(req.headers.authorization);
        res.setHeader('content-type', 'application/json');
        if (req.method === 'POST' && url.pathname === '/api/collector/devices') {
          this.asked += 1;
          this.report = JSON.parse(Buffer.concat(chunks).toString('utf8')) as typeof this.report;
          res.statusCode = this.status;
          res.end(typeof this.devices === 'string' ? this.devices : JSON.stringify(this.devices));
          return;
        }
        const lines = gunzipSync(Buffer.concat(chunks)).toString('utf8').trim().split('\n');
        const query = Object.fromEntries(url.searchParams);
        for (const line of lines) {
          this.stored.push({ query, envelope: JSON.parse(line) as Record<string, unknown> });
        }
        res.end(JSON.stringify({ accepted: lines.length, rejected: 0 }));
      });
    });
    await new Promise<void>((resolve) => this.server?.listen(port, '127.0.0.1', resolve));
    this.port = (this.server.address() as AddressInfo).port;
  }
  async stop(): Promise<void> {
    const server = this.server;
    this.server = undefined;
    if (server === undefined) return;
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

describe('the collector of an installation', () => {
  let server: FakeServer;
  let spool: ReturnType<typeof tempDir>;
  let collector: ManagedCollector;
  let said: Array<{ level: string; message: string; fields: Record<string, unknown> }>;

  const make = (over: Partial<Parameters<typeof createManagedCollector>[0]> = {}) => {
    const say =
      (level: string): Logger['info'] =>
      (message, fields = {}) =>
        void said.push({ level, message, fields });
    return createManagedCollector({
      server: server.url,
      token: TOKEN,
      spool: spool.path,
      port: 0,
      // Each test asks when it wants to.
      askEveryMs: 3_600_000,
      log: { debug: say('debug'), info: say('info'), warn: say('warn'), error: say('error') },
      ...over,
    });
  };
  const portOf = (protocol: 'tcp' | 'udp') =>
    collector
      .running()
      ?.listeners()
      .find((one) => one.protocol === protocol)?.port ?? 0;
  /** A datagram from one of the addresses of this machine. */
  const udpFrom = async (address: string, text: string) => {
    const socket = createSocket('udp4');
    await new Promise<void>((resolve) => socket.bind(0, address, resolve));
    await new Promise<void>((resolve, reject) =>
      socket.send(text, portOf('udp'), '127.0.0.1', (err) => (err ? reject(err) : resolve())),
    );
    socket.close();
  };
  const messages = () => server.stored.map(({ envelope }) => envelope['message']);

  beforeEach(async () => {
    server = new FakeServer();
    await server.start();
    spool = tempDir('managed-');
    said = [];
    collector = make();
  });
  afterEach(async () => {
    await collector.stop();
    await server.stop();
    spool.remove();
  });

  it('listens to nobody while there are no devices', async () => {
    await collector.start();
    expect(server.asked).toBe(1);
    expect([...server.tokens]).toEqual([`Bearer ${TOKEN}`]);
    expect(collector.running()).toBeUndefined();
  });

  it('passes on what each device sends, as that host and as what it is', async () => {
    server.devices = {
      items: [FIREWALL, SWITCH, { ...SWITCH, name: 'web-07', address: '127.0.0.3', kind: 'linux' }],
    };
    await collector.start();
    const socket = await tcpClient(portOf('tcp'));
    socket.write(octets('<189>date=2026-12-26 devname="FW-01" type="event"'));
    await udpFrom('127.0.0.2', '<13>1 - sw - - - - up');
    await udpFrom('127.0.0.3', '<38>Dec 26 09:00:00 web-07 sshd[1]: hello');
    await until(() => server.stored.length === 3, 8_000, 'the three messages');
    socket.destroy();
    const by = (host: string) => server.stored.find(({ query }) => query['host'] === host);
    expect(by('FW-01')).toMatchObject({
      query: { source: 'fortigate', tz: 'America/Lima', ack: 'stored' },
      envelope: { transport: 'tcp', peer: '127.0.0.1', hosts: ['fw-01'], host: 'FW-01' },
    });
    expect(by('sw.piso-2')).toMatchObject({
      query: { source: 'syslog', tz: 'UTC' },
      envelope: { transport: 'udp', peer: '127.0.0.2', host: 'sw.piso-2' },
    });
    expect(by('sw.piso-2')?.envelope['product']).toBeUndefined();
    expect(by('web-07')).toMatchObject({
      query: { source: 'syslog' },
      envelope: { product: 'linux' },
    });
  });

  it('takes nothing from an address that is of no device', async () => {
    server.devices = { items: [SWITCH] };
    await collector.start();
    const socket = await tcpClient(portOf('tcp'));
    await closed(socket);
    await udpFrom('127.0.0.1', '<13>1 - x - - - - from somebody else');
    await udpFrom('127.0.0.2', '<13>1 - sw - - - - from the switch');
    await until(() => server.stored.length === 1, 8_000, 'the message of the switch');
    expect(messages()).toEqual(['<13>1 - sw - - - - from the switch']);
  });

  it('tells the server who else sends something, the last ones first', async () => {
    let clock = Date.parse('2026-12-26T14:00:00.000Z');
    collector = make({ now: () => new Date(clock) });
    server.devices = { items: [SWITCH] };
    await collector.start();
    expect(server.report).toEqual({ refused: [] });
    const refused = () => collector.running()?.counters.refusedAddress ?? 0;
    const from = async (address: string) => {
      const before = refused();
      await udpFrom(address, '<13>1 - x - - - - hello');
      await until(() => refused() > before, 5_000, address);
    };
    await from('127.0.0.1');
    clock += 60_000;
    await from('127.0.0.3');
    await collector.ask();
    expect(server.report.refused).toEqual([
      { address: '127.0.0.3', lastSeenAt: '2026-12-26T14:01:00.000Z' },
      { address: '127.0.0.1', lastSeenAt: '2026-12-26T14:00:00.000Z' },
    ]);
    // Anybody can write any address in a datagram, so there is an end.
    for (let i = 10; i < 35; i += 1) await from(`127.0.0.${i}`);
    await collector.ask();
    expect(server.report.refused).toHaveLength(20);
    expect(server.report.refused[0]?.address).toBe('127.0.0.34');
    // One that is a device now, and what is of more than an hour ago.
    server.devices = { items: [SWITCH, { ...FIREWALL, address: '127.0.0.34' }] };
    await collector.ask();
    await collector.ask();
    expect(server.report.refused[0]?.address).toBe('127.0.0.33');
    clock += 61 * 60_000;
    await collector.ask();
    expect(server.report).toEqual({ refused: [] });
  });

  it('follows the list: one that is added, and one that is taken out with what waited of it', async () => {
    await collector.start();
    server.devices = { items: [FIREWALL] };
    await collector.ask();
    const first = collector.running();
    expect(first).toBeDefined();
    // The same answer changes nothing, nobody is cut off, and it is not written again.
    writeFileSync(join(spool.path, 'devices.json'), 'as it was');
    await collector.ask();
    expect(collector.running()).toBe(first);
    expect(readFileSync(join(spool.path, 'devices.json'), 'utf8')).toBe('as it was');
    expect(readdirSync(spool.path).sort()).toEqual(['devices.json', queueOf('FW-01')].sort());

    server.devices = { items: [SWITCH] };
    await collector.ask();
    expect(collector.running()).not.toBe(first);
    expect(readdirSync(spool.path).sort()).toEqual(['devices.json', queueOf('sw.piso-2')].sort());
    server.devices = { items: [] };
    await collector.ask();
    expect(collector.running()).toBeUndefined();
    expect(readdirSync(spool.path)).toEqual(['devices.json']);
  });

  it('begins with the devices that there were when the server does not answer', async () => {
    server.devices = { items: [FIREWALL] };
    await collector.start();
    await collector.stop();
    const { port } = server;
    await server.stop();

    collector = make({ server: `http://127.0.0.1:${port}` });
    await collector.start();
    expect(collector.running()).toBeDefined();
    const socket = await tcpClient(portOf('tcp'));
    socket.write(octets('<189>date=2026-12-26 devname="FW-01" type="event" meanwhile'));
    await until(() => (collector.running()?.counters.spooled ?? 0) === 1, 5_000, 'the spool');
    socket.destroy();
    // It comes back, and what waited arrives.
    await server.start(port);
    await collector.ask();
    await until(() => server.stored.length === 1, 10_000, 'what waited');
    expect(messages()).toEqual(['<189>date=2026-12-26 devname="FW-01" type="event" meanwhile']);
  });

  it('goes on with the last devices when the answer is no answer, and says why once', async () => {
    server.devices = { items: [FIREWALL] };
    await collector.start();
    const listening = collector.running();
    for (const [status, devices, why] of [
      [401, '{}', 'the server has another SYSLOG_TOKEN, or none'],
      [500, '{}', 'HTTP 500'],
      [200, '<html>', /JSON/],
      [200, '{"items":[{"name":"x"}]}', 'an answer that is not a list'],
    ] as const) {
      said = [];
      server.status = status;
      server.devices = devices;
      await collector.ask();
      await collector.ask();
      expect(collector.running(), String(why)).toBe(listening);
      const errors = said.filter(({ level }) => level === 'error');
      expect(errors, String(why)).toHaveLength(1);
      expect(String(errors[0]?.fields['reason'])).toMatch(why);
    }
    server.status = 200;
    server.devices = { items: [FIREWALL] };
    await collector.ask();
    expect(said.map(({ message }) => message)).toContain('the server answers again');
    expect(collector.running()).toBe(listening);
  });

  it('reads a kind that it does not know as plain syslog', async () => {
    server.devices = { items: [{ ...FIREWALL, kind: 'sonicwall', more: true }], total: 1 };
    await collector.start();
    await udpFrom('127.0.0.1', '<13>1 - fw-01 - - - - hello');
    await until(() => server.stored.length === 1, 8_000, 'the message');
    expect(server.stored[0]?.query).toMatchObject({ source: 'syslog', host: 'FW-01' });
  });

  it('tries again when it could not listen', async () => {
    const busy = createServer();
    await new Promise<void>((resolve) => busy.listen(0, '0.0.0.0', resolve));
    const { port } = busy.address() as AddressInfo;
    collector = make({ port });
    server.devices = { items: [FIREWALL] };
    await collector.start();
    expect(collector.running()).toBeUndefined();
    expect(said.map(({ message }) => message)).toContain(
      'could not listen to the devices; trying again',
    );
    await new Promise<void>((resolve) => busy.close(() => resolve()));
    await collector.ask();
    expect(collector.running()?.listeners()).toHaveLength(2);
  });

  it('does not begin with a file that is not a list', async () => {
    writeFileSync(join(spool.path, 'devices.json'), '{"items": 3}');
    mkdirSync(join(spool.path, 'old-queue'));
    server.status = 500;
    await collector.start();
    expect(collector.running()).toBeUndefined();
    // Without an answer nothing is taken for gone either.
    expect(existsSync(join(spool.path, 'old-queue'))).toBe(true);
    expect(readFileSync(join(spool.path, 'devices.json'), 'utf8')).toBe('{"items": 3}');
  });

  it('gives each device a folder of its own, whatever it is called', () => {
    const names = ['FW-01', 'fw.01', 'fw_01', '-', '...', 'x'.repeat(255), 'x'.repeat(254)];
    const queues = names.map(queueOf);
    expect(new Set(queues).size).toBe(names.length);
    for (const queue of queues) expect(queue).toMatch(/^[a-z0-9][a-z0-9-]{0,31}$/);
    expect(queueOf('fw-01')).toBe(queueOf('FW-01'));
  });

  it('takes what it needs from the environment', () => {
    expect(managedEnvSchema.parse({ COLLECTOR_TOKEN: TOKEN })).toEqual({
      COLLECTOR_SERVER: 'http://server:3000',
      COLLECTOR_TOKEN: TOKEN,
      COLLECTOR_SPOOL: '/var/lib/centinela-collector',
      COLLECTOR_PORT: 5514,
    });
    expect(managedEnvSchema.safeParse({}).success).toBe(false);
    expect(
      managedEnvSchema.safeParse({ COLLECTOR_TOKEN: TOKEN, COLLECTOR_PORT: 'x' }).success,
    ).toBe(false);
  });
});
