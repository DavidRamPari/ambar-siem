/**
 * Says of each event that arrives whether it has something of a list, before it is stored (S27,
 * ARCHITECTURE §5.13). What it finds goes in the event, in `THREAT_FIELDS`, so it is stored with
 * it: the rules see the same when the server starts again, and a search finds it.
 *
 * The filter in memory answers for nearly every event. The database is asked about the values
 * that the filter knows, once for each batch: which list has them and whether they are still
 * good. If it does not answer, the event says what it has without the name of the list, because
 * an alert with less in it is better than none.
 */
import { THREAT_FIELDS, type NormalizedEvent } from '@centinela/shared';
import type { ListMatches } from '../db/indicators.js';
import type { EventCompleter } from '../pipeline/types.js';
import { IndicatorFilter, wordsOf } from './filter.js';
import { firstOf, type IndicatorValue } from './read-value.js';
import { valuesOf, withIndicatorLogsource, type EventValue } from './values.js';

/** An indicator that is good now, with the name of a list that has it. */
export interface ListedValue extends IndicatorValue {
  readonly list: string;
}

/** Those of the values that some list has, once for each list. */
export type IndicatorReader = (values: readonly IndicatorValue[]) => Promise<ListedValue[]>;

export interface MatcherOptions {
  read: IndicatorReader;
  /** Adds to how many events have had something of each list. */
  count?: (matches: ListMatches[]) => Promise<void>;
  /** Called when the database does not answer. The events go on, with what is known. */
  onError?: (err: unknown) => void;
}

/** How many of these events have something of each list, and when the last one happened. */
export function matchesOf(
  marked: ReadonlyArray<{ event: Pick<NormalizedEvent, 'ts'>; names: readonly string[] }>,
): ListMatches[] {
  const matches = new Map<string, ListMatches>();
  for (const { event, names } of marked) {
    for (const list of names) {
      const { times, last } = matches.get(list) ?? { times: 0, last: event.ts };
      matches.set(list, { list, times: times + 1, last: event.ts > last ? event.ts : last });
    }
  }
  return [...matches.values()];
}

/** A value of an event with what may be in a list: itself, or a network or name it is in. */
export interface Candidate {
  readonly seen: EventValue;
  readonly listed: IndicatorValue;
}

export interface IndicatorMatcher extends EventCompleter {
  /** From the next event on, these are the indicators. */
  use(filter: IndicatorFilter): void;
}

/** What an address is in the lists as: itself, or one of its networks. */
const written = (address: string, length: number, bits: number): string =>
  length === bits ? address : `${firstOf(address, length)}/${length}`;

/** What of an event may be in the lists, first what says most. */
export const candidatesOf = (
  filter: IndicatorFilter,
  event: Pick<NormalizedEvent, 'fields' | 'srcIp'>,
): Candidate[] => (filter.size === 0 ? [] : candidatesIn(filter, valuesOf(event)));

/** What of some values may be in the lists, in their order. */
export function candidatesIn(filter: IndicatorFilter, values: readonly EventValue[]): Candidate[] {
  return values.flatMap((seen): Candidate[] => {
    const { kind, value } = seen;
    const as = (found: string): Candidate => ({ seen, listed: { kind, value: found } });
    if (kind === 'file') return filter.hasFile(value) ? [as(value)] : [];
    if (kind === 'domain') return filter.domainsOf(value).map(as);
    const bits = (wordsOf(value)?.length ?? 1) * 32;
    return filter.networksOf(value).map((length) => as(written(value, length, bits)));
  });
}

const nameOf = ({ kind, value }: IndicatorValue): string => `${kind} ${value}`;

/** The names of the lists that have each value, in order. */
export function listsByValue(found: readonly ListedValue[]): ReadonlyMap<string, string[]> {
  const lists = new Map<string, string[]>();
  for (const listed of found) {
    const names = lists.get(nameOf(listed)) ?? [];
    names.push(listed.list);
    lists.set(nameOf(listed), names);
  }
  for (const names of lists.values()) names.sort();
  return lists;
}

/** The first of the candidates that a list has, and which lists. */
export function chosenOf(
  candidates: readonly Candidate[],
  lists: ReadonlyMap<string, string[]>,
): { candidate: Candidate; names: string[] } | undefined {
  for (const candidate of candidates) {
    const names = lists.get(nameOf(candidate.listed));
    if (names !== undefined) return { candidate, names };
  }
  return undefined;
}

/** Writes in the event what it has. `names` is empty when it is not known which list it is. */
export function mark(
  event: NormalizedEvent,
  { seen, listed }: Candidate,
  names: readonly string[],
): void {
  event.fields[THREAT_FIELDS.value] = listed.value;
  event.fields[THREAT_FIELDS.kind] = listed.kind;
  event.fields[THREAT_FIELDS.field] = seen.field;
  if (names.length > 0) event.fields[THREAT_FIELDS.list] = names.join(', ');
  event.logsources = withIndicatorLogsource(event.logsources, event.fields);
}

export function createIndicatorMatcher({ read, count, onError }: MatcherOptions): IndicatorMatcher {
  let filter = new IndicatorFilter();

  return {
    use(next) {
      filter = next;
    },

    async complete(events) {
      const found: Array<{ event: NormalizedEvent; candidates: Candidate[] }> = [];
      for (const event of events) {
        // Only this module writes them: a log that brings its own says nothing.
        for (const field of Object.values(THREAT_FIELDS)) delete event.fields[field];
        const candidates = candidatesOf(filter, event);
        if (candidates.length > 0) found.push({ event, candidates });
      }
      if (found.length === 0) return;
      try {
        const values = found.flatMap(({ candidates }) => candidates.map(({ listed }) => listed));
        const lists = listsByValue(await read(values));
        const marked = found.flatMap(({ event, candidates }) => {
          const chosen = chosenOf(candidates, lists);
          if (chosen === undefined) return [];
          mark(event, chosen.candidate, chosen.names);
          return [{ event, names: chosen.names }];
        });
        if (marked.length > 0) await count?.(matchesOf(marked));
      } catch (err) {
        onError?.(err);
        for (const { event, candidates } of found) {
          const [first] = candidates;
          const known = event.fields[THREAT_FIELDS.value] !== undefined;
          if (first !== undefined && !known) mark(event, first, []);
        }
      }
    },
  };
}
