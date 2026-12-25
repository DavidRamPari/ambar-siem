/** The two halves of `npm run soak` (S48): what the hosts write and when, and how it is sent. */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import {
  dayOf,
  daysOf,
  hostClock,
  nextTurn,
  percentile,
  withNextDay,
} from '../../../../scripts/soak/plan.js';
import { createShipper, nothingSent } from '../../../../scripts/soak/shipper.js';

const HOUR_MS = 60 * 60_000;
const START_MS = Date.UTC(2026, 9, 25);

describe('dayOf', () => {
  const day = dayOf({ sites: 2, seed: 42, startMs: START_MS });
  const hosts = new Set(day.streams.map(({ host }) => host));

  it('has the seven hosts of each site under names of their own, and every line in its order', () => {
    expect(hosts.size).toBe(14);
    for (const { lines } of day.streams) {
      const times = lines.map(({ at }) => at);
      expect(times).toEqual(times.toSorted((a, b) => a - b));
      expect(times[0]).toBeGreaterThanOrEqual(START_MS);
    }
  });

  it('gives way to the next one, although its last lines are from after midnight', () => {
    const next = dayOf({ sites: 1, seed: 44, startMs: START_MS + 24 * HOUR_MS });
    let over = 0;
    for (const { host, source, lines } of next.streams) {
      const before = day.streams.find((one) => one.host === host && one.source === source);
      const left = before?.lines ?? [];
      over += left.filter(({ at }) => at >= START_MS + 24 * HOUR_MS).length;
      const both = withNextDay(left, lines);
      expect(both).toHaveLength(left.length + lines.length);
      const times = both.map(({ at }) => at);
      expect(times).toEqual(times.toSorted((a, b) => a - b));
    }
    expect(over).toBeGreaterThan(0);
  });

  it('says whom each attack comes from as the lines of its site do', () => {
    expect(day.attacks.length).toBeGreaterThan(0);
    const texts = day.streams.flatMap(({ lines }) => lines.map(({ text }) => text)).join('\n');
    for (const { entities } of day.attacks) {
      for (const ip of entities.ips) expect(texts).toContain(ip);
    }
    const addresses = day.attacks.map(({ entities }) => entities.ips.join());
    expect(new Set(addresses).size).toBeGreaterThan(1);
  });

  it('leaves out what happens after the end', () => {
    const untilMs = START_MS + 6 * HOUR_MS;
    const part = dayOf({ sites: 1, seed: 42, startMs: START_MS, untilMs });
    const lines = part.streams.flatMap(({ lines }) => lines);
    const whole = day.streams.flatMap(({ lines }) => lines).filter(({ at }) => at <= untilMs);
    expect(lines.length).toBeGreaterThan(0);
    // The other site of the whole day has the rest.
    expect(lines.length).toBeLessThan(whole.length);
    expect(Math.max(...lines.map(({ at }) => at))).toBeLessThanOrEqual(untilMs);
    for (const { end } of part.attacks) expect(Date.parse(end)).toBeLessThanOrEqual(untilMs);
    expect(part.attacks.length).toBeLessThan(day.attacks.length);
  });

  it('is the same for the same seed, and another for another', () => {
    const again = dayOf({ sites: 2, seed: 42, startMs: START_MS });
    expect(again.streams.map(({ lines }) => lines.length)).toEqual(
      day.streams.map(({ lines }) => lines.length),
    );
    expect(dayOf({ sites: 2, seed: 43, startMs: START_MS }).streams).not.toEqual(day.streams);
  });
});

describe('hostClock', () => {
  it('goes at its speed, and ends when the run does', () => {
    const clock = hostClock(START_MS, 2, 12);
    const end = START_MS + 2 * HOUR_MS;
    expect(clock.startMs).toBe(end - 24 * HOUR_MS);
    expect(clock.at(START_MS)).toBe(clock.startMs);
    expect(clock.at(START_MS + HOUR_MS)).toBe(clock.startMs + 12 * HOUR_MS);
    expect(clock.at(end)).toBe(end);
    // Whoever asks late is not told of an hour that has not come.
    expect(clock.at(end + HOUR_MS)).toBe(end);
  });

  it('is the real one when it goes as fast as it', () => {
    const clock = hostClock(START_MS, 24, 1);
    expect(clock.startMs).toBe(START_MS);
    expect(clock.at(START_MS + 90_000)).toBe(START_MS + 90_000);
  });

  it('needs as many days of logs as it goes through', () => {
    expect(daysOf(24, 1)).toBe(1);
    expect(daysOf(2, 12)).toBe(1);
    expect(daysOf(2, 13)).toBe(2);
    expect(daysOf(48, 1)).toBe(2);
  });
});

describe('nextTurn', () => {
  it('keeps the moment of each host, whatever the pause', () => {
    const [one, other] = [START_MS + 1_000, START_MS + 3_500];
    expect(nextTurn(START_MS, one, 5_000)).toBe(one);
    expect(nextTurn(one, one, 5_000)).toBe(one + 5_000);
    expect(nextTurn(one + 5_200, one, 5_000)).toBe(one + 10_000);
    // Nobody sent for a minute and something: they do not go on in the same instant.
    const after = START_MS + 61_234;
    expect(nextTurn(after, one, 5_000)).toBe(one + 65_000);
    expect(nextTurn(after, other, 5_000)).toBe(other + 60_000);
  });
});

describe('percentile', () => {
  it('is a value that was measured', () => {
    const values = [5, 1, 4, 2, 3];
    expect(percentile(values, 0.5)).toBe(3);
    expect(percentile(values, 0.95)).toBe(5);
    expect(percentile(values, 1)).toBe(5);
    expect(percentile([], 0.5)).toBeNull();
    expect(values).toEqual([5, 1, 4, 2, 3]);
  });
});

describe('createShipper', () => {
  let server: Server | undefined;
  afterEach(() => new Promise((done) => (server ? server.close(done) : done(undefined))));

  /** A server that answers each request with the next of these, and keeps what it was sent. */
  async function start(answers: ((res: ServerResponse, lines: number) => void)[]) {
    const bodies: string[] = [];
    const urls: string[] = [];
    let open = 0;
    let most = 0;
    server = createServer((req: IncomingMessage, res) => {
      open += 1;
      most = Math.max(most, open);
      let body = '';
      req.setEncoding('utf8');
      req.on('data', (chunk: string) => (body += chunk));
      req.on('end', () => {
        bodies.push(body);
        urls.push(req.url ?? '');
        res.on('close', () => (open -= 1));
        (answers.shift() ?? taken)(res, body.split('\n').length);
      });
    });
    await new Promise<void>((ready) => server?.listen(0, '127.0.0.1', ready));
    const { port } = server.address() as AddressInfo;
    const sent = nothingSent();
    const to = { url: `http://127.0.0.1:${port}`, token: 't', host: 'web-01' };
    const shipper = createShipper({ ...to, source: 'nginx_access' }, sent);
    return { shipper, sent, bodies, urls, atOnce: () => most };
  }

  const taken = (res: ServerResponse, lines: number) => {
    res.setHeader('Content-Type', 'application/json');
    const summary = { accepted: lines, rejected: 0, rejections: [], durationMs: 1 };
    res.end(JSON.stringify({ ...summary, alertsCreated: 0, alertsUpdated: 0 }));
  };
  const lines = (from: number, count: number) =>
    Array.from({ length: count }, (_, i) => `line ${from + i}`);

  it('sends every line once and in order, one request at a time', async () => {
    const { shipper, sent, bodies, urls, atOnce } = await start([]);
    shipper.add(lines(0, 1500));
    const first = shipper.flush();
    shipper.add(lines(1500, 700));
    await Promise.all([first, shipper.flush()]);
    expect(bodies.join('\n').split('\n')).toEqual(lines(0, 2200));
    expect(atOnce()).toBe(1);
    expect(sent).toMatchObject({ accepted: 2200, rejected: 0, waits: 0, failures: 0 });
    expect(sent.requests).toBe(bodies.length);
    expect(sent.tookMs).toHaveLength(bodies.length);
    expect(new Set(urls)).toEqual(
      new Set(['/api/ingest?source=nginx_access&host=web-01&ack=stored']),
    );
    await shipper.flush();
    expect(sent.requests).toBe(bodies.length);
  });

  it('sends the same again when it is told to wait, or when nobody took it', async () => {
    const { shipper, sent, bodies } = await start([
      (res) => res.writeHead(429, { 'Retry-After': '1' }).end(),
      (res) => res.writeHead(503).end(),
      (res) => res.destroy(),
    ]);
    shipper.add(lines(0, 3));
    await shipper.flush();
    expect(bodies).toEqual(Array.from({ length: 4 }, () => 'line 0\nline 1\nline 2'));
    expect(sent).toMatchObject({ accepted: 3, requests: 4, waits: 1, failures: 2 });
  });

  it('stops when asking again would not change the answer', async () => {
    const { shipper, sent } = await start([(res) => res.writeHead(401).end('no such token')]);
    shipper.add(lines(0, 1));
    await expect(shipper.flush()).rejects.toThrow('nginx_access of web-01: 401 no such token');
    expect(sent.accepted).toBe(0);
  });
});
