/**
 * `npm run soak -- --url <dashboard> [options]`
 *
 * Sends a server that is running what many hosts write, at the time that each line says, for as
 * long as it is told to (S48, docs/CAPACITY.md). It asks the server how it is each minute, and in
 * the end it counts: all that was sent has to be stored, and each attack has to have its alerts.
 *
 * With `--speed 12` a day of logs goes by in two hours, which is also the load of twelve times as
 * many hosts. It signs in as the administrator of AMBAR_USER and AMBAR_PASSWORD, makes a token for
 * each host and ends them when it finishes. The events stay, so the server has to be for this.
 */
import { appendFileSync, writeFileSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { parseArgs } from 'node:util';
import {
  alertsPageSchema,
  apiKeyCreatedSchema,
  ingestTokenCreatedSchema,
  rulesPageSchema,
  statsOverviewResponseSchema,
  statusSchema,
  type RuleMeta,
  type SourceType,
  type Status,
} from '@centinela/shared';
import { formatBytes, formatCount, formatMs } from '../packages/server/src/capacity/index.js';
import { ruleIdsByName } from '../packages/server/src/db/ground-truth.js';
import {
  dayOf,
  daysOf,
  hostClock,
  nextTurn,
  percentile,
  withNextDay,
  type Day,
  type Line,
} from './soak/plan.js';
import { createShipper, nothingSent, type Shipper } from './soak/shipper.js';
import { Api } from './upgrade-steps.js';

type Attack = Day['attacks'][number];

const HOUR_MS = 60 * 60_000;
const DAY_MS = 24 * HOUR_MS;
/** As in the configuration that Ámbar writes for a host. */
const FLUSH_MS = 5_000;
const SAMPLE_MS = 60_000;
/** The first part of a day is there before the hosts get to it. */
const AHEAD_MS = 10 * 60_000;
/** Of seven hosts each: there can be a thousand tokens. */
const MAX_SITES = 142;

const USAGE = `Usage: npm run soak -- --url <dashboard> [options]

  --url <url>      The dashboard, such as http://localhost:3000
  --sites <n>      Groups of seven hosts, from 1 to ${MAX_SITES} (default 10)
  --hours <n>      How long, in hours of the clock (default 24)
  --speed <n>      How many times as fast the hosts write (default 1)
  --seed <n>       Another seed is another run (default 42)
  --out <file>     Where a line goes each minute (default soak.ndjson)

AMBAR_USER and AMBAR_PASSWORD are an administrator of that server. Its events stay in it.
A day of ten groups takes 400 MB of memory here, so with a hundred it has to be a part of a day.
`;

interface Options {
  url: string;
  sites: number;
  hours: number;
  speed: number;
  seed: number;
  out: string;
  username: string;
  password: string;
}

function readOptions(): Options | undefined {
  const { values } = parseArgs({
    options: {
      url: { type: 'string' },
      sites: { type: 'string', default: '10' },
      hours: { type: 'string', default: '24' },
      speed: { type: 'string', default: '1' },
      seed: { type: 'string', default: '42' },
      out: { type: 'string', default: 'soak.ndjson' },
    },
  });
  const [sites, hours, speed, seed] = [values.sites, values.hours, values.speed, values.seed].map(
    Number,
  ) as [number, number, number, number];
  const { AMBAR_USER: username, AMBAR_PASSWORD: password } = process.env;
  const right =
    Number.isInteger(sites) &&
    sites >= 1 &&
    sites <= MAX_SITES &&
    hours > 0 &&
    speed >= 1 &&
    Number.isInteger(seed) &&
    seed >= 0;
  if (!right || !values.url || !username || !password) return undefined;
  const url = values.url.replace(/\/+$/, '');
  return { url, sites, hours, speed, seed, out: values.out, username, password };
}

const print = (line = '') => process.stdout.write(`${line}\n`);
const iso = (ms: number) => new Date(ms).toISOString();

/** What the server says of a range: how many events happened in it. */
async function eventsIn(api: Api, from: number, to: number): Promise<number> {
  const query = `from=${iso(from)}&to=${iso(to)}`;
  return statsOverviewResponseSchema.parse(await api.get(`/stats/overview?${query}`)).events;
}

async function everyRule(api: Api): Promise<RuleMeta[]> {
  const rules: RuleMeta[] = [];
  for (let cursor: string | null = ''; cursor !== null;) {
    const after: string = cursor === '' ? '' : `&cursor=${encodeURIComponent(cursor)}`;
    const page = rulesPageSchema.parse(await api.get(`/rules?limit=200${after}`));
    rules.push(...page.items);
    cursor = page.nextCursor;
  }
  return rules;
}

/**
 * The attacks that have not all of their alerts, each with the rules that said nothing. As in
 * `checkScenarios`: an alert is of the attack when both have a moment and somebody in common.
 */
async function missedOf(api: Api, attacks: Day['attacks']): Promise<Map<Attack, string[]>> {
  const ids = ruleIdsByName(await everyRule(api));
  const missed = new Map<Attack, string[]>();
  for (const attack of attacks) {
    const { start, end, entities, expected } = attack;
    const who = [
      ...entities.ips.map((ip) => `&ip=${encodeURIComponent(ip)}`),
      ...entities.users.map((user) => `&user=${encodeURIComponent(user)}`),
    ];
    const silent: string[] = [];
    for (const name of expected) {
      let found = false;
      for (const one of who.length === 0 ? [''] : who) {
        const query = `ruleId=${ids.get(name) ?? ''}&from=${start}&limit=200${one}`;
        const { items } = alertsPageSchema.parse(await api.get(`/alerts?${query}`));
        found ||= items.some(({ firstSeen }) => Date.parse(firstSeen) <= Date.parse(end));
      }
      if (!found) silent.push(name);
    }
    if (silent.length > 0) missed.set(attack, silent);
  }
  return missed;
}

async function main(options: Options): Promise<boolean> {
  const { url, sites, hours, speed, seed, out, username, password } = options;
  const api = new Api(`${url}/api`);
  await api.signIn(username, password);

  const began = Date.now();
  const clock = hostClock(began, hours, speed);
  const endMs = began + hours * HOUR_MS;
  const range = [clock.startMs - HOUR_MS, endMs + HOUR_MS] as const;
  const before = await eventsIn(api, ...range);

  // Whoever looks at it for a day needs no session, which ends before.
  const { key, secret } = apiKeyCreatedSchema.parse(
    await api.ask('POST', '/auth/keys', { password, name: 'soak', role: 'viewer', days: 30 }),
  );
  const status = async (): Promise<Status> => {
    const answer = await fetch(`${url}/api/status`, {
      headers: { Authorization: `Bearer ${secret}` },
    });
    return statusSchema.parse(await answer.json());
  };

  const sent = nothingSent();
  const attacks: Day['attacks'] = [];
  const tokens = new Map<string, { id: string; secret: string }>();
  const files = new Map<string, { shipper: Shipper; lines: Line[] }>();
  let days = 0;
  async function nextDay(): Promise<void> {
    const startMs = clock.startMs + days * DAY_MS;
    for (let site = 0; site < sites; site += 1) {
      const day = dayOf({ site, seed: seed + days * sites + site, startMs, untilMs: endMs });
      // Writing the day of a site takes this program a moment, and the others go on sending.
      await sleep(1);
      attacks.push(...day.attacks);
      for (const { host, source, lines } of day.streams) await give(host, source, lines);
    }
    days += 1;
  }

  /** What a file of a host has to send. The first time that a host has something, its token. */
  async function give(host: string, source: SourceType, lines: Line[]): Promise<void> {
    let token = tokens.get(host);
    if (token === undefined) {
      const made = ingestTokenCreatedSchema.parse(
        await api.ask('POST', '/tokens', { label: `soak ${host}`, hosts: [host] }),
      );
      token = { id: made.token.id, secret: made.secret };
      tokens.set(host, token);
    }
    const name = `${host} ${source}`;
    const file = files.get(name);
    if (file === undefined) {
      const to = { url, token: token.secret, host, source };
      files.set(name, { shipper: createShipper(to, sent), lines });
    } else {
      file.lines = withNextDay(file.lines, lines);
    }
  }

  await nextDay();
  const total = daysOf(hours, speed);
  print(`${sites * 7} hosts, ${hours} hours, ${speed} times as fast: ${total} days of logs`);
  print(`The hosts begin at ${iso(clock.startMs)}. A line each minute goes to ${out}.`);

  /** Hands over what a file has until now. */
  const ship = async (name: string): Promise<void> => {
    const file = files.get(name);
    if (file === undefined) return;
    const now = clock.at(Date.now());
    const first = file.lines.findIndex(({ at }) => at > now);
    const due = first === -1 ? file.lines.splice(0) : file.lines.splice(0, first);
    file.shipper.add(due.map(({ text }) => text));
    await file.shipper.flush();
  };

  let failed: Error | undefined;
  const fail = (error: unknown) => {
    failed ??= error instanceof Error ? error : new Error(String(error));
  };
  const timers = new Map<string, NodeJS.Timeout>();
  /** Not all of them at once: each file has its own moment of the five seconds, and keeps it. */
  const shipAt = (name: string, first: number) => {
    const wait = nextTurn(Date.now(), first, FLUSH_MS) - Date.now();
    const timer = setTimeout(() => {
      shipAt(name, first);
      void ship(name).catch(fail);
    }, wait);
    timers.set(name, timer);
  };
  const startAll = () => {
    const names = [...files.keys()].filter((name) => !timers.has(name));
    names.forEach((name, i) => shipAt(name, Date.now() + (i * FLUSH_MS) / names.length));
  };
  startAll();

  writeFileSync(out, '');
  const first = await status();
  let last = first;
  let most = { memory: first.memory, delayMs: 0, waiting: 0 };
  let shown = 0;
  while (Date.now() < endMs && failed === undefined) {
    await sleep(Math.min(SAMPLE_MS, Math.max(0, endMs - Date.now())));
    if (days < total && clock.at(Date.now()) > clock.startMs + days * DAY_MS - AHEAD_MS * speed) {
      await api.signIn(username, password);
      await nextDay();
      startAll();
    }
    last = await status().catch(() => last);
    const { memory, detection, database, problems } = last;
    most = {
      memory: Math.max(most.memory, memory),
      delayMs: Math.max(most.delayMs, detection.delayMs ?? 0),
      waiting: Math.max(most.waiting, detection.waiting),
    };
    const minute = {
      at: last.at,
      hosts: iso(clock.at(Date.now())),
      sent: sent.accepted,
      p95: percentile(sent.tookMs.slice(shown), 0.95),
      waits: sent.waits,
      failures: sent.failures,
      delayMs: detection.delayMs,
      waiting: detection.waiting,
      busy: detection.busy,
      memory,
      database: database.bytes,
      problems: problems.map(({ code }) => code),
    };
    shown = sent.tookMs.length;
    appendFileSync(out, `${JSON.stringify(minute)}\n`);
  }
  for (const timer of timers.values()) clearTimeout(timer);
  await Promise.all([...files.keys()].map(ship)).catch(fail);
  for (let tries = 0; tries < 60 && (await status()).detection.waiting > 0; tries += 1) {
    await sleep(5_000);
  }

  await api.signIn(username, password);
  const stored = (await eventsIn(api, ...range)) - before;
  const missed = await missedOf(api, attacks);
  for (const { id } of tokens.values()) await api.ask('POST', `/tokens/${id}/revoke`);
  await api.ask('POST', `/auth/keys/${key.id}/revoke`);
  if (failed !== undefined) throw failed;

  const end = await status().catch(() => last);
  const took = (share: number) => formatMs(percentile(sent.tookMs, share) ?? 0);
  const rows: [string, string][] = [
    ['Hosts', `${sites * 7}, ${speed} times as fast`],
    ['Time', `${hours} h, for ${formatCount(total)} days of logs`],
    ['Events sent', formatCount(sent.accepted)],
    ['Events stored', formatCount(stored)],
    ['Lines that nobody could read', formatCount(sent.rejected)],
    ['Requests', formatCount(sent.requests)],
    ['Told to wait, or not answered', `${sent.waits}, ${sent.failures}`],
    ['A request: median, 95 %, 99 %, the longest', [0.5, 0.95, 0.99, 1].map(took).join(', ')],
    ['The longest that an event waited for the rules', formatMs(most.delayMs)],
    [
      'Memory of the server: at the start, the most, at the end',
      [first.memory, most.memory, end.memory].map(formatBytes).join(', '),
    ],
    ['Database', `${formatBytes(first.database.bytes)} to ${formatBytes(end.database.bytes)}`],
    ['Attacks with all of their alerts', `${attacks.length - missed.size} of ${attacks.length}`],
  ];
  print(`\n| | |\n| --- | ---: |`);
  for (const [what, value] of rows) print(`| ${what} | ${value} |`);
  for (const [{ id, host, start }, rules] of missed) {
    print(`Without an alert: ${id}, ${host}, ${start}: ${rules.join(', ')}`);
  }
  return stored === sent.accepted && missed.size === 0;
}

const options = readOptions();
if (options === undefined) {
  process.stderr.write(USAGE);
  process.exitCode = 2;
} else {
  process.exitCode = (await main(options)) ? 0 : 1;
}
