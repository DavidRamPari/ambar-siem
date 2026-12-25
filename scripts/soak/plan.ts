/**
 * What `npm run soak` sends: the logs of many hosts, line by line at the time that each one says,
 * and what has to be found in them.
 */
import type { SourceType } from '@centinela/shared';
import { FILE_SOURCES, atSite, generate, type ScenarioTruth } from '@centinela/loggen';

const DAY_MS = 24 * 60 * 60_000;

/** When a line happened, and the line. */
export interface Line {
  at: number;
  text: string;
}

/** What one file of one host has to send, the oldest line first. */
export interface Stream {
  host: string;
  source: SourceType;
  lines: Line[];
}

export interface Day {
  streams: Stream[];
  /** The attacks of the day, with the names and the addresses of their site. */
  attacks: ScenarioTruth[];
}

/**
 * One day of `sites` copies of the demo company, seven hosts each, from `startMs` on. What
 * happens after `untilMs` is left out, attacks that end later included.
 */
export function dayOf({
  sites,
  seed,
  startMs,
  untilMs = Infinity,
}: {
  sites: number;
  seed: number;
  startMs: number;
  untilMs?: number;
}): Day {
  const streams = new Map<string, Stream>();
  const attacks: ScenarioTruth[] = [];
  for (let site = 0; site < sites; site += 1) {
    const { lines, groundTruth } = generate({ seed: seed + site, days: 1, startMs, small: false });
    for (const { host, file, tsUs, text } of lines) {
      const at = tsUs / 1000;
      if (at > untilMs) continue;
      const key = `${site}/${host}/${file}`;
      let stream = streams.get(key);
      if (stream === undefined) {
        stream = { host: atSite(host, site), source: FILE_SOURCES[file], lines: [] };
        streams.set(key, stream);
      }
      stream.lines.push({ at, text: atSite(text, site) });
    }
    for (const attack of groundTruth.scenarios) {
      if (Date.parse(attack.end) > untilMs) continue;
      const { ips, users } = attack.entities;
      attacks.push({ ...attack, entities: { ips: ips.map((ip) => atSite(ip, site)), users } });
    }
  }
  return { streams: [...streams.values()], attacks };
}

/**
 * What a file still has to send, with the lines of its next day. Whoever signed in before
 * midnight signs out after it, so the last lines of a day are among the first of the next one.
 */
export const withNextDay = (left: readonly Line[], next: readonly Line[]): Line[] =>
  [...left, ...next].sort((a, b) => a.at - b.at);

/**
 * The clock of the hosts. It ends when the real one does, and goes `speed` times as fast: with 12,
 * two hours have a day of logs, whose first line is of 22 hours before the first one is sent.
 */
export interface HostClock {
  startMs: number;
  /** What time it is for the hosts when it is `now` here. */
  at(now: number): number;
}

export function hostClock(beganMs: number, hours: number, speed: number): HostClock {
  const lastMs = beganMs + hours * 60 * 60_000;
  const startMs = Math.floor(lastMs - hours * 60 * 60_000 * speed);
  return { startMs, at: (now) => Math.min(lastMs, startMs + (now - beganMs) * speed) };
}

/**
 * When a host sends next: at its own moment of every `everyMs`, however late it is. An interval of
 * Node counts from the last time that it ran, so after a pause of this program all of the hosts
 * would send in the same instant for the rest of the run, which no two machines do.
 */
export const nextTurn = (now: number, first: number, everyMs: number): number =>
  first + (Math.floor((now - first) / everyMs) + 1) * everyMs;

/** The days that a run needs, the last one whole or not. */
export const daysOf = (hours: number, speed: number): number =>
  Math.ceil((hours * speed * 60 * 60_000) / DAY_MS);

/** The value under which `share` of them are, from 0 to 1; null without any. */
export function percentile(values: readonly number[], share: number): number | null {
  const sorted = values.toSorted((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * share))] ?? null;
}
