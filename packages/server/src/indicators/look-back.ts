/**
 * Looks for what is new in the lists among the events that were stored before it came (S27,
 * ARCHITECTURE §5.13). An address is often called dangerous days after somebody talked to it, and
 * that is the visit that matters.
 *
 * It goes from today to the past, one day at a time, and what it finds is written in the event
 * and raises the alert that it would have raised then. An event that already says that it has
 * something of a list is only looked at again for what says more of it, as the hash of its file
 * does of one that had an address, so it can begin anew after a restart. Going to the past,
 * everything about the same address and host ends in one alert, with when it began.
 */
import { THREAT_FIELDS, type Alert, type NormalizedEvent } from '@centinela/shared';
import type { Pool } from 'pg';
import {
  daysWithEvents,
  markStoredEvents,
  readDayValues,
  readEventsWith,
  type DayValue,
} from '../db/indicator-events.js';
import {
  countIndicatorMatches,
  findIndicators,
  listsToLookFor,
  noteLookBack,
  readIndicators,
  type ListToLookFor,
} from '../db/indicators.js';
import type { DetectionEngine } from '../detection/index.js';
import type { Logger } from '../logger.js';
import type { AlertPublisher, AlertSink } from '../pipeline/types.js';
import { IndicatorFilter } from './filter.js';
import { candidatesOf, chosenOf, listsByValue, mark, matchesOf } from './matcher.js';
import { saysLessThan } from './values.js';

/**
 * Events of the past that one list can have before it is left. With more it is a list of what is
 * normal here, such as the address of the company itself, and not of threats.
 */
export const MAX_PAST_MATCHES = 10_000;

export interface LookBackOptions {
  pool: Pool;
  /** The rules for indicators as they are now, in an engine that has seen nothing. */
  engine: () => DetectionEngine;
  sink: AlertSink;
  publisher: AlertPublisher;
  log: Pick<Logger, 'info' | 'warn'>;
  now?: () => Date;
  maxMatches?: number;
}

/** What an event of the past would be if it only had this: enough to know if it is in a list. */
const pretended = ({ field, value }: DayValue): Pick<NormalizedEvent, 'fields' | 'srcIp'> =>
  field === 'source.ip' ? { fields: {}, srcIp: value } : { fields: { [field]: value } };

/**
 * One look at everything that is stored, for all of the lists that wait for one. Answers whether
 * one of them changed meanwhile, and so waits for another look.
 */
export async function lookBack(
  { pool, engine, sink, publisher, log, now = () => new Date(), maxMatches }: LookBackOptions,
  signal: AbortSignal,
): Promise<boolean> {
  const started = now();
  let lists = await listsToLookFor(pool, started);
  if (lists.length === 0) return false;
  let filter = await readFilter();
  const days = filter.size === 0 ? [] : await daysWithEvents(pool);
  const detector = engine();
  const byName = new Map(lists.map((list) => [list.name, list]));
  const found = new Map(lists.map(({ id }) => [id, 0]));
  let looked = 0;

  /** What waits to be looked for. A list that was left does not wait any more. */
  async function readFilter(): Promise<IndicatorFilter> {
    const pending = new IndicatorFilter();
    await readIndicators(pool, started, (indicator) => pending.add(indicator), { pending: true });
    return pending;
  }

  const oldest = days.at(-1) ?? started.getTime();
  const note = (those: ListToLookFor[], doneMs: number, state: 'running' | 'done' | 'too-many') =>
    noteLookBack(pool, those, {
      state,
      from: new Date(oldest),
      to: started,
      done: new Date(doneMs),
      events: looked,
      found,
    });
  await note(lists, started.getTime(), 'running');

  /** The events of a day that are in a list: they say so from now on, and raise their alerts. */
  async function take(dayMs: number, events: NormalizedEvent[]): Promise<ListToLookFor[]> {
    const candidates = events.map((event) => ({ event, those: candidatesOf(filter, event) }));
    const values = candidates.flatMap(({ those }) => those.map(({ listed }) => listed));
    const listed = listsByValue(await findIndicators(pool, values, now()));
    const marked = candidates.flatMap(({ event, those }) => {
      const chosen = chosenOf(those, listed);
      if (chosen === undefined) return [];
      const before = event.fields[THREAT_FIELDS.field];
      const less = saysLessThan(chosen.candidate.seen.field);
      if (typeof before === 'string' && !less.includes(before)) return [];
      mark(event, chosen.candidate, chosen.names);
      return [{ event, names: chosen.names }];
    });
    const alerts = marked
      .flatMap(({ event }) => detector.process(event))
      .map((alert) => ({ ...alert, lookedBack: true as const }));
    const written = await sink.upsert(alerts, detector.takeLeftOut());
    // The alert first: an event that says that it was found is not looked at again.
    await markStoredEvents(
      pool,
      dayMs,
      marked.map(({ event }) => event),
    );
    await countIndicatorMatches(pool, matchesOf(marked));
    const tell = (type: 'alert.created' | 'alert.updated') => (alert: Alert) =>
      publisher.publish({ type, alert });
    written.created.forEach(tell('alert.created'));
    written.updated.forEach(tell('alert.updated'));
    for (const { names } of marked) {
      for (const name of names) {
        const list = byName.get(name);
        if (list !== undefined) found.set(list.id, (found.get(list.id) ?? 0) + 1);
      }
    }
    return lists.filter(({ id }) => (found.get(id) ?? 0) >= (maxMatches ?? MAX_PAST_MATCHES));
  }

  /** Looks at a day. Answers with the lists that have too much, and then the day is not over. */
  async function look(dayMs: number): Promise<ListToLookFor[]> {
    const wanted: DayValue[] = [];
    const events = await readDayValues(pool, dayMs, signal, (values) => {
      wanted.push(...values.filter((value) => candidatesOf(filter, pretended(value)).length > 0));
    });
    let over: ListToLookFor[] = [];
    await readEventsWith(pool, dayMs, wanted, signal, async (some) => {
      over = await take(dayMs, some);
      return over.length === 0;
    });
    if (over.length === 0) looked += events;
    return over;
  }

  for (const dayMs of days) {
    signal.throwIfAborted();
    for (let over = await look(dayMs); over.length > 0; over = await look(dayMs)) {
      const left = over;
      const names = left.map(({ name }) => name);
      log.warn({ lists: names }, 'lists that have too much of what is normal here; look at them');
      await note(left, dayMs, 'too-many');
      // The others go on where they were.
      lists = lists.filter((list) => !left.includes(list));
      filter = await readFilter();
    }
    if (lists.length === 0) break;
    await note(lists, Math.min(dayMs, started.getTime()), 'running');
  }
  await note(lists, oldest, 'done');
  const matches = [...found.values()].reduce((sum, times) => sum + times, 0);
  const seconds = Math.round((now().getTime() - started.getTime()) / 1000);
  log.info(
    { lists: byName.size, days: days.length, events: looked, matches, seconds },
    'looked for what is new in the lists among the stored events',
  );
  // One that changed meanwhile waits for another look.
  return (await listsToLookFor(pool, now())).length > 0;
}
