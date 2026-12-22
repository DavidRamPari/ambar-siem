/**
 * Traffic at scale, to measure capacity (S18): day after day of the demo company's logs,
 * for one site or several, handed over the way shippers deliver them: what each log file of
 * each host wrote in an hour, hour by hour.
 *
 * Every day is generated on its own with its own seed. So a run of any length fits in
 * memory, and every line is new: repeated text would leave the search index much smaller
 * than real logs do.
 */
import type { SourceType } from '@centinela/shared';
import { generate } from './generate.js';
import { FILE_SOURCES } from './model.js';

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

export const MAX_SCALE_DAYS = 1000;
/** A site takes the first digit of the host names, which is 0 in the demo. */
export const MAX_SITES = 10;

export interface ScaleOptions {
  seed: number;
  days: number;
  /** Copies of the demo company, each with its own host names and internal network. */
  sites: number;
  /** First instant (epoch ms), a whole hour. */
  startMs: number;
}

/** What one log file of one host wrote in one hour, in time order. */
export interface Delivery {
  host: string;
  source: SourceType;
  /** Start of the hour (epoch ms). */
  hourMs: number;
  lines: string[];
}

const HOST_NAMES = /\b(bastion|web|db|app|ws)-\d(\d+)\b/gi;
const INTERNAL_NETWORK = /\b10\.20\./g;

/**
 * The same text at another site: `web-01` is `web-31` at site 3, `ws-0142` is `ws-3142`, and
 * the internal network 10.20.0.0/16 is 10.23.0.0/16. Site 0 is the demo as it is.
 */
export function atSite(text: string, site: number): string {
  if (site === 0) return text;
  return text
    .replace(HOST_NAMES, (_, name: string, rest: string) => `${name}-${site}${rest}`)
    .replace(INTERNAL_NETWORK, `10.${20 + site}.`);
}

export function validateScale({ seed, days, sites, startMs }: ScaleOptions): void {
  if (!Number.isInteger(seed) || seed < 0 || seed + days * sites > 0xffffffff) {
    throw new RangeError('seed must be an integer from 0, with room for one seed per day and site');
  }
  if (!Number.isInteger(days) || days < 1 || days > MAX_SCALE_DAYS) {
    throw new RangeError(`days must be an integer between 1 and ${MAX_SCALE_DAYS}`);
  }
  if (!Number.isInteger(sites) || sites < 1 || sites > MAX_SITES) {
    throw new RangeError(`sites must be an integer between 1 and ${MAX_SITES}`);
  }
  if (!Number.isFinite(startMs) || startMs % HOUR_MS !== 0) {
    throw new RangeError('start must be a whole hour');
  }
}

/** Every delivery of the run, in the order of its hours; the same options give the same run. */
export function* deliveries(options: ScaleOptions): Generator<Delivery> {
  validateScale(options);
  const { seed, days, sites, startMs } = options;
  const lastHourMs = startMs + days * DAY_MS - HOUR_MS;
  for (let day = 0; day < days; day += 1) {
    const byFile = new Map<string, Delivery>();
    for (let site = 0; site < sites; site += 1) {
      const { lines } = generate({
        seed: seed + day * sites + site,
        days: 1,
        startMs: startMs + day * DAY_MS,
        small: false,
      });
      for (const { host, file, tsUs, text } of lines) {
        // The last lines of a day's scenarios can fall past its midnight.
        const hourMs = Math.min(lastHourMs, Math.floor(tsUs / 1000 / HOUR_MS) * HOUR_MS);
        const key = `${hourMs}/${site}/${host}/${file}`;
        let delivery = byFile.get(key);
        if (!delivery) {
          delivery = { host: atSite(host, site), source: FILE_SOURCES[file], hourMs, lines: [] };
          byFile.set(key, delivery);
        }
        delivery.lines.push(atSite(text, site));
      }
    }
    // Array.prototype.sort is stable: within an hour the files keep their order.
    yield* [...byFile.values()].sort((a, b) => a.hourMs - b.hourMs);
  }
}
