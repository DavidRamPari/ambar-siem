/**
 * What arrives, as the rules ask for it (S29, ARCHITECTURE §5.11). Of each event it says which
 * logsources of the rules it has, with what somebody connected for it to arrive. Those of the
 * event itself are not written down: a line can say that it is of any program, and the rules ask
 * for a few.
 */
import {
  feedSchema,
  THREAT_INDICATOR_CATEGORY,
  type Feed,
  type LogSource,
} from '@centinela/shared';
import { feedOf } from '../parsers/given.js';
import { createLogsourceRouter, logsourceKey } from './routing.js';

/** A feed and the logsource of a rule, as they are stored: `windows_sysmon windows||dns_query`. */
export type ArrivalKey = string;

/** What an event with these logsources is, for the rules. */
export type ArrivalReader = (logsources: readonly LogSource[]) => readonly ArrivalKey[];

/** Like those of the router: events have few shapes, and the cap is a safety net. */
const MAX_CACHED_SHAPES = 1024;

export function createArrivalReader(wanted: Iterable<LogSource>): ArrivalReader {
  const byKey = new Map([...wanted].map((logsource) => [logsourceKey(logsource), logsource]));
  const router = createLogsourceRouter(
    [...byKey].map(([rule, logsource]) => ({ logsource, rule })),
  );
  const cache = new Map<string, readonly ArrivalKey[]>();
  return (logsources) => {
    const shape = logsources.map(logsourceKey).join(';');
    const cached = cache.get(shape);
    if (cached !== undefined) return cached;
    // That it has something of a list is not something that somebody sends (S27).
    const sent = logsources.filter(({ category }) => category !== THREAT_INDICATOR_CATEGORY);
    const feed = feedOf(sent);
    const keys = feed === null ? [] : router.route(sent).map((key) => `${feed} ${key}`);
    if (cache.size >= MAX_CACHED_SHAPES) cache.clear();
    cache.set(shape, keys);
    return keys;
  };
}

/** The two parts of a stored key; null for one of another version. */
export function readArrivalKey(key: ArrivalKey): { feed: Feed; logsource: string } | null {
  const at = key.indexOf(' ');
  const feed = feedSchema.safeParse(key.slice(0, at));
  return feed.success ? { feed: feed.data, logsource: key.slice(at + 1) } : null;
}
