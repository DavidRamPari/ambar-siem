/**
 * The collector of an installation (S65, ARCHITECTURE §2.4). Nobody writes a configuration for
 * it: it asks the server every few seconds which devices somebody added in the dashboard, takes
 * messages from their addresses and from no other, and passes them on as each one's. With no
 * devices it listens to nobody.
 *
 * Each time that it asks it says who else sent something: a firewall has many addresses, and the
 * one that it sends from may not be the one that somebody wrote in the dashboard.
 *
 * The last list that it could listen to is kept beside the messages that wait, so a server that is
 * down or starting does not leave the network without a collector: it goes on with the devices
 * that there were, and what they send waits on the disk.
 *
 * One device that cannot be listened to does not leave the others without anybody. On a machine
 * without IPv6 the devices with an IPv4 address go on, and it says which ones it does not hear;
 * and when a new list cannot be listened to for another reason, the devices of before go on. It
 * tells the server which ones those are, so that the dashboard does not wait for them (S78).
 */
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { join } from 'node:path';
import { z } from 'zod';
import { createCollector, type Collector, type CollectorOptions } from './collector.js';
import { ConfigError, validateConfig, type LoadedConfig } from './config.js';
import { silentLogger, type Logger } from './log.js';

const ASK_EVERY_MS = 15_000;
const ASK_TIMEOUT_MS = 10_000;
/** The same trouble is said once in a while, and not each time that it asks. */
const SAY_AGAIN_MS = 10 * 60_000;
/**
 * A list that could not be listened to is tried again after this long while the devices of before
 * go on: each try stops listening for a moment, and cuts off whoever is connected.
 */
const TRY_AGAIN_MS = 10 * 60_000;
/** What was answered last. It is no folder, so it is no queue of messages either. */
const REMEMBERED = 'devices.json';
/** A night of what the firewall of an office writes, while the server is stopped. */
const SPOOL_BYTES = 1024 ** 3;
/** As many as the server takes, and for how long somebody may want to know of them. */
const MAX_REFUSED = 20;
const REFUSED_FOR_MS = 60 * 60_000;

/** What the server says of a device. What a later version adds is of no matter here. */
const devicesSchema = z.object({
  items: z
    .array(
      z.object({
        name: z.string().min(1).max(255),
        address: z.string().refine((text) => isIP(text) !== 0, { message: 'not an address' }),
        // One that this version does not know is read as plain syslog.
        kind: z.enum(['fortigate', 'mikrotik', 'linux', 'other']).catch('other'),
        timezone: z.string().min(1).max(64),
      }),
    )
    .max(1000),
});
type Devices = z.infer<typeof devicesSchema>['items'];

export const managedEnvSchema = z.object({
  COLLECTOR_SERVER: z.url({ protocol: /^https?$/ }).default('http://server:3000'),
  COLLECTOR_TOKEN: z.string().min(8),
  COLLECTOR_SPOOL: z.string().min(1).default('/var/lib/centinela-collector'),
  COLLECTOR_PORT: z.coerce.number().int().min(0).max(65_535).default(5514),
});

export interface ManagedOptions {
  /** The server's address. In an installation both are in one machine, so it can be `http`. */
  server: string;
  token: string;
  /** A folder that is only of this collector. */
  spool: string;
  /** Over TCP and over UDP. */
  port: number;
  log?: Logger;
  /** From which address Docker passes on what has no other, when this runs in a container. */
  dockerAddress?: string | undefined;
  askEveryMs?: number;
  now?: () => Date;
  /** What makes the one that listens. The tests give one that cannot. */
  collector?: (loaded: LoadedConfig, options: CollectorOptions) => Collector;
}

export interface ManagedCollector {
  /** Begins with the devices that it remembers, and asks for the first time. */
  start(): Promise<void>;
  stop(): Promise<void>;
  /** Asks now, and answers when it takes messages from whoever the server says. */
  ask(): Promise<void>;
  /** The one that listens; undefined without devices. */
  running(): Collector | undefined;
}

/**
 * The address that Docker has in the network of this container, which is its way out. Docker passes
 * on with it what arrives over IPv6 and what its own machine sends to itself. Outside of a
 * container the way out is the router, which can be a device like any other: then there is none.
 */
export function dockerAddress(read = (path: string) => readFileSync(path, 'utf8')) {
  try {
    read('/.dockerenv');
    const [, hex] = /^\S+\t0{8}\t([0-9A-F]{8})\t/m.exec(read('/proc/net/route')) ?? [];
    if (hex === undefined || /^0+$/.test(hex)) return undefined;
    // The bytes of the address are in the order of the processor, the last one first.
    return [6, 4, 2, 0].map((at) => parseInt(hex.slice(at, at + 2), 16)).join('.');
  } catch {
    return undefined;
  }
}

/** What the kernel answers to whoever listens on `::` in a machine without IPv6. */
const NO_IPV6: ReadonlySet<unknown> = new Set(['EAFNOSUPPORT', 'EADDRNOTAVAIL']);
const codeOf = (err: unknown): unknown =>
  typeof err === 'object' && err !== null && 'code' in err ? err.code : undefined;

/** The folder of a device: what it is called, for whoever reads it, and what tells it apart. */
export function queueOf(name: string): string {
  const lower = name.toLowerCase();
  const words = lower.replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
  const hash = createHash('sha256').update(lower, 'utf8').digest('hex').slice(0, 8);
  return `${words.slice(0, 20) || 'device'}-${hash}`.replace(/--+/g, '-');
}

export function createManagedCollector(options: ManagedOptions): ManagedCollector {
  const { server, token, spool, port, askEveryMs = ASK_EVERY_MS } = options;
  const log = options.log ?? silentLogger;
  const now = options.now ?? (() => new Date());
  const makeCollector = options.collector ?? createCollector;
  const remembered = join(spool, REMEMBERED);
  let current: { said: string; items: Devices; collector: Collector | undefined } | undefined;
  /** The list that could not be listened to, and when it was tried, while another one goes on. */
  let unheard: { said: string; at: number } | undefined;
  /** The devices of the last list, and the ones of them that nobody listens to now. */
  let wanted: Devices = [];
  let notHeard: readonly string[] = [];
  const without = (heard: Devices): string[] =>
    wanted.map(({ name }) => name).filter((name) => !heard.some((one) => one.name === name));
  let timer: NodeJS.Timeout | undefined;
  let working: Promise<void> = Promise.resolve();
  let trouble: { what: string; at: number } | undefined;
  let stopped = false;
  /** When each address that is of no device sent something, the last one at the end. */
  const refused = new Map<string, number>();

  /** Anybody can write any address in a datagram: only the last ones are kept. */
  function refuse(address: string): void {
    refused.delete(address);
    refused.set(address, now().getTime());
    for (const oldest of refused.keys()) {
      if (refused.size <= MAX_REFUSED) break;
      refused.delete(oldest);
    }
  }

  function report(): string {
    const from = now().getTime() - REFUSED_FOR_MS;
    for (const [address, at] of refused) if (at < from) refused.delete(address);
    return JSON.stringify({
      refused: [...refused].reverse().map(([address, at]) => ({
        address,
        lastSeenAt: new Date(at).toISOString(),
        ...(address === options.dockerAddress ? { docker: true } : {}),
      })),
      ...(notHeard.length > 0 ? { unheard: notHeard } : {}),
    });
  }

  /** Says what is wrong, once, until it is something else or some minutes have gone by. */
  function complain(what: string): void {
    const at = now().getTime();
    if (trouble?.what === what && at - trouble.at < SAY_AGAIN_MS) return;
    trouble = { what, at };
    log.error('could not ask the server which devices there are; going on with the last ones', {
      reason: what,
    });
  }

  async function fromServer(): Promise<Devices | undefined> {
    try {
      const response = await fetch(new URL('/api/collector/devices', server), {
        method: 'POST',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: report(),
        signal: AbortSignal.timeout(ASK_TIMEOUT_MS),
        redirect: 'error',
      });
      if (!response.ok) {
        await response.body?.cancel();
        complain(
          response.status === 401
            ? 'the server has another SYSLOG_TOKEN, or none'
            : `HTTP ${response.status}`,
        );
        return undefined;
      }
      const { items } = devicesSchema.parse(await response.json());
      if (trouble !== undefined) log.info('the server answers again');
      trouble = undefined;
      return items;
    } catch (err) {
      const cause = err instanceof Error && err.cause instanceof Error ? err.cause : err;
      complain(cause instanceof z.ZodError ? 'an answer that is not a list' : String(cause));
      return undefined;
    }
  }

  function fromDisk(): Devices | undefined {
    try {
      return devicesSchema.parse(JSON.parse(readFileSync(remembered, 'utf8'))).items;
    } catch {
      return undefined;
    }
  }

  function remember(items: Devices): void {
    try {
      mkdirSync(spool, { recursive: true, mode: 0o700 });
      // Whole or not at all: it may be stopped while it writes.
      writeFileSync(`${remembered}.new`, JSON.stringify({ items }), { mode: 0o600 });
      renameSync(`${remembered}.new`, remembered);
    } catch (err) {
      log.warn('could not write down which devices there are', { error: String(err) });
    }
  }

  /** What waits of a device that was taken out is of nobody, and the server would refuse it. */
  function forgetOthers(queues: ReadonlySet<string>): void {
    for (const entry of readdirSync(spool, { withFileTypes: true })) {
      if (!entry.isDirectory() || queues.has(entry.name)) continue;
      rmSync(join(spool, entry.name), { recursive: true, force: true });
      log.info('dropped what waited of a device that was taken out', { sender: entry.name });
    }
  }

  function collectorOf(items: Devices): Collector {
    const allow = items.map(({ address }) => address);
    // One address family when it is enough: a machine without IPv6 cannot listen on `::`.
    const host = allow.some((address) => isIP(address) === 6) ? '::' : '0.0.0.0';
    const loaded = validateConfig(
      {
        server: { url: server, allow_http: true },
        listeners: (['tcp', 'udp'] as const).map((protocol) => ({ protocol, host, port, allow })),
        senders: items.map(({ name, address, kind, timezone }) => ({
          name: queueOf(name),
          match: address,
          source: kind === 'fortigate' || kind === 'mikrotik' ? kind : 'syslog',
          ...(kind === 'linux' ? { product: 'linux' } : {}),
          host: name,
          single_host: true,
          timezone,
        })),
        spool: { directory: spool, max_bytes: SPOOL_BYTES },
      },
      { COLLECTOR_TOKEN: token },
      '/',
    );
    return makeCollector(loaded, { log, now, onRefused: refuse });
  }

  /**
   * Starts to listen to these devices, and says to which. A machine without IPv6 cannot listen on
   * `::`, which one device with such an address asks for: there the others go on, and it says
   * which ones do not.
   */
  async function listenTo(items: Devices): Promise<Collector> {
    const heard = (devices: Devices) => {
      log.info('taking messages from the devices', { devices: devices.map(({ name }) => name) });
      notHeard = without(devices);
    };
    const collector = collectorOf(items);
    try {
      await collector.start();
      heard(items);
      return collector;
    } catch (err) {
      const reachable = items.filter(({ address }) => isIP(address) === 4);
      if (
        !NO_IPV6.has(codeOf(err)) ||
        reachable.length === 0 ||
        reachable.length === items.length
      ) {
        throw err;
      }
      const others = collectorOf(reachable);
      await others.start();
      heard(reachable);
      log.error('this machine has no IPv6; the devices with an IPv6 address are not listened to', {
        devices: notHeard,
      });
      return others;
    }
  }

  /** Listens to these devices, and to no other. */
  async function use(items: Devices): Promise<void> {
    const said = JSON.stringify(items);
    if (current?.said === said) return;
    const at = now().getTime();
    // The devices of before go on, and this list was tried a moment ago.
    if (current?.collector && unheard?.said === said && at - unheard.at < TRY_AGAIN_MS) return;
    const before = current;
    await before?.collector?.stop();
    current = undefined;
    wanted = items;
    notHeard = without([]);
    mkdirSync(spool, { recursive: true, mode: 0o700 });
    forgetOthers(new Set(items.map(({ name }) => queueOf(name))));
    for (const { address } of items) refused.delete(address);
    if (items.length === 0) {
      current = { said, items, collector: undefined };
      unheard = undefined;
      log.info('there are no devices; nothing listens');
      return;
    }
    try {
      current = { said, items, collector: await listenTo(items) };
    } catch (err) {
      // One more device must not leave the ones that there were without anybody: they go on, but
      // for the ones that were taken out. With nobody to go on with it is left undone, so the
      // next round tries again.
      const same = new Set(items.map((item) => JSON.stringify(item)));
      const kept = (before?.collector ? before.items : []).filter((item) =>
        same.has(JSON.stringify(item)),
      );
      if (kept.length === 0) throw err;
      current = { said: JSON.stringify(kept), items: kept, collector: await listenTo(kept) };
      unheard = { said, at };
      log.error('could not listen to the new list of devices; going on with the ones of before', {
        error: err instanceof ConfigError ? err.message : String(err),
      });
      return;
    }
    unheard = undefined;
  }

  async function round(items: Devices | undefined): Promise<void> {
    if (items === undefined || stopped) return;
    try {
      await use(items);
    } catch (err) {
      log.error('could not listen to the devices; trying again', {
        error: err instanceof ConfigError ? err.message : String(err),
      });
    }
  }

  /** One thing at a time: a change waits for the one before to be done. */
  function next(work: () => Promise<void>): Promise<void> {
    working = working.then(work, work);
    return working;
  }

  const ask = () =>
    next(async () => {
      const items = await fromServer();
      const before = current?.said;
      await round(items);
      // What it begins with the next time is what it could listen to. The answer is the same
      // nearly always, and it asks thousands of times in a day.
      if (
        items !== undefined &&
        current?.said !== before &&
        current?.said === JSON.stringify(items)
      ) {
        remember(items);
      }
    });

  return {
    async start() {
      await next(() => round(fromDisk()));
      await ask();
      timer = setInterval(() => void ask(), askEveryMs);
    },
    async stop() {
      stopped = true;
      clearInterval(timer);
      await next(async () => {
        await current?.collector?.stop();
        current = undefined;
      });
    },
    ask,
    running: () => current?.collector,
  };
}
