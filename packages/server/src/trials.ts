/**
 * Tries a rule that nobody has kept (S30, ARCHITECTURE §5.12): with what is stored of the last
 * days, with one event or with a line. It is loaded in a room of its own, so the live engine does
 * not notice, and nothing of what it finds is written down. Once it is kept, a hunt can go over
 * all that there is (§5.7).
 */
import {
  MAX_TRIED_EXAMPLES,
  TRIED_HOURS,
  type NormalizedEvent,
  type RuleProblem,
  type RuleTry,
  type RuleTryBody,
  type TriedEvent,
} from '@centinela/shared';
import type { Pool } from 'pg';
import { v7 as uuidv7 } from 'uuid';
import { getEvent } from './db/events-read.js';
import { readWanted } from './db/hunt-events.js';
import { sourcesFor } from './db/logsources.js';
import { newestEvents } from './db/newest-events.js';
import {
  checkRule,
  createRoom,
  type CheckContext,
  type CheckedRule,
  type Room,
} from './detection/check.js';
import { planHunt } from './detection/hunt.js';
import type { RuleRecord, RuleSet } from './detection/index.js';
import { closeness, createTrial, type Trial } from './detection/tried.js';
import { createParserRegistry } from './parsers/index.js';
import type { AlertCandidate } from './pipeline/types.js';

const HOUR_MS = 60 * 60 * 1000;
/** Whoever writes a rule is looking at the screen meanwhile. */
const LIMIT_MS = 4_000;
/** Of the newest events of a log, those that are looked at to find one that is close. */
const NEWEST = 500;

export type Tried =
  | { readonly tried: RuleTry }
  | { readonly problems: readonly RuleProblem[] }
  /** The event is not stored any more. */
  | { readonly missing: true }
  /** Why the line cannot be read. */
  | { readonly unread: string };

export interface TrialOptions {
  readonly pool: Pool;
  readonly context: CheckContext;
  readonly now?: Date;
  readonly limitMs?: number;
  /** Nobody waits for the answer any more. */
  readonly signal?: AbortSignal;
}

/** A rule that is loaded in a room, which is the only place where it can be used. */
interface Loaded {
  readonly room: Room;
  readonly record: RuleRecord;
  readonly ruleSet: RuleSet;
  /** Null for a correlation. */
  readonly trial: Trial | null;
}

/** The last ones of many, the newest first. */
class Newest<T> {
  private readonly kept: T[] = [];

  add(one: T): void {
    this.kept.push(one);
    if (this.kept.length > MAX_TRIED_EXAMPLES) this.kept.shift();
  }

  list(): T[] {
    return this.kept.toReversed();
  }
}

/** What the rule finds in the last hours; undefined when there was no time to look at all. */
async function lookBack(
  { room, record, ruleSet, trial }: Loaded,
  { pool, now = new Date(), signal: gone }: TrialOptions,
  hours: number,
  deadline: number,
): Promise<Omit<RuleTry, 'hours'> | undefined> {
  const { id } = record.meta;
  const plan = room.run(() => planHunt(ruleSet, id));
  if (plan === undefined) throw new Error(`the rule ${id} was loaded and cannot run`);
  const toMs = now.getTime();
  const fromMs = toMs - hours * HOUR_MS;
  const stopping = new AbortController();
  const timer = setTimeout(() => stopping.abort(), Math.max(0, deadline - performance.now()));
  const signal = gone === undefined ? stopping.signal : AbortSignal.any([stopping.signal, gone]);
  let matched = 0;
  const times = new Newest<string>();
  const examples = new Newest<NormalizedEvent>();
  const take = (candidates: readonly AlertCandidate[], event?: NormalizedEvent) => {
    for (const { rule, lastSeen } of candidates) {
      if (rule.id !== id || Date.parse(lastSeen) < fromMs) continue;
      matched += 1;
      times.add(lastSeen);
      if (event !== undefined) examples.add(event);
    }
  };
  try {
    await readWanted(
      pool,
      plan.wanted,
      { fromMs: fromMs - plan.warmUpMs, toMs },
      signal,
      (events) => {
        room.run(() => {
          for (const event of events) {
            take(plan.engine.process(event), event);
            // The timer cannot say it while this is running.
            if (performance.now() < deadline) continue;
            stopping.abort();
            return;
          }
        });
      },
      (endMs) => room.run(() => take(plan.engine.flush(new Date(endMs)))),
    );
  } catch (err) {
    if (signal.aborted) return undefined;
    throw err;
  } finally {
    clearTimeout(timer);
  }
  return {
    matched,
    times: times.list(),
    examples: trial === null ? [] : room.run(() => examples.list().map(trial.look)),
  };
}

/** The last event of its logs that comes closest to what the rule asks for. */
async function closest(
  { room, record, trial }: Loaded,
  { pool, now = new Date() }: TrialOptions,
): Promise<TriedEvent[]> {
  const { logsource } = record.meta;
  if (trial === null || logsource === null) return [];
  const since = new Date(now.getTime() - (TRIED_HOURS.at(-1) ?? 0) * HOUR_MS);
  const events = await newestEvents(pool, sourcesFor(logsource), since, NEWEST);
  return room.run(() => {
    let best: TriedEvent | undefined;
    for (const event of events) {
      if (!trial.looksAt(event)) continue;
      const tried = trial.look(event);
      if (best === undefined || closeness(tried) > closeness(best)) best = tried;
    }
    return best === undefined ? [] : [best];
  });
}

async function tryRecent(loaded: Loaded, options: TrialOptions): Promise<RuleTry> {
  const deadline = performance.now() + (options.limitMs ?? LIMIT_MS);
  let tried: RuleTry = { hours: null, matched: 0, times: [], examples: [] };
  // Each one goes over what the one before it did, which was a small part.
  for (const hours of TRIED_HOURS) {
    const found = await lookBack(loaded, options, hours, deadline);
    if (found === undefined) break;
    tried = { hours, ...found };
  }
  return tried.matched > 0 ? tried : { ...tried, examples: await closest(loaded, options) };
}

const one = (event: TriedEvent): RuleTry => ({
  hours: null,
  matched: event.matched ? 1 : 0,
  times: event.matched ? [event.event.ts] : [],
  examples: [event],
});

const parsers = createParserRegistry();

/** Tries a rule, once those that were asked for before have ended: the server is for the logs. */
export type TryRule = (body: RuleTryBody, options: TrialOptions) => Promise<Tried>;

export function createTrials(): TryRule {
  let last: Promise<unknown> = Promise.resolve();
  return (body, options) => {
    const next = last.then(() => {
      options.signal?.throwIfAborted();
      return tryRule(body, options);
    });
    last = next.catch(() => undefined);
    return next;
  };
}

/**
 * Reads the text of a rule to try it. One without a title is never kept, and it can be tried
 * before anybody says how it is called: it is read again with one, where that goes.
 */
function readToTry(text: string, context: CheckContext): { checked: CheckedRule; room: Room } {
  const room = createRoom();
  const checked = checkRule(text, context, room);
  const untitled = checked.problems.find(
    ({ code, detail }) => code === 'missing' && detail === 'title',
  );
  if (untitled === undefined) return { checked, room };
  const lines = text.split('\n');
  const at = untitled.line ?? lines.length + 1;
  const titled = [...lines.slice(0, at - 1), 'title: untitled', ...lines.slice(at)].join('\n');
  const another = createRoom();
  return { checked: checkRule(titled, context, another), room: another };
}

/** Tries the text of a rule, when it is one. */
export async function tryRule(body: RuleTryBody, options: TrialOptions): Promise<Tried> {
  const { checked, room } = readToTry(body.source, options.context);
  if (checked.loaded === null) return { problems: checked.problems };
  const { record, ruleSet } = checked.loaded;
  const trial = room.run(() => createTrial(record));
  if (body.with.kind === 'recent') {
    return { tried: await tryRecent({ room, record, ruleSet, trial }, options) };
  }
  const look = (event: NormalizedEvent): TriedEvent =>
    trial === null
      ? { event, matched: false, otherLogs: false, parts: [] }
      : room.run(() => trial.look(event));
  let event: NormalizedEvent | undefined;
  if (body.with.kind === 'event') {
    event = await getEvent(options.pool, body.with.id);
    if (event === undefined) return { missing: true };
  } else {
    const { source, text } = body.with;
    const now = options.now ?? new Date();
    const context = { source, host: 'unknown', receivedAt: now, timezone: 'UTC' };
    const parsed = parsers.get(source)?.parse(text.trim(), context);
    if (parsed === undefined || !parsed.ok) return { unread: parsed?.reason ?? 'no parser' };
    const { event: read } = parsed;
    event = { ...read, id: uuidv7(), ingestedAt: now.toISOString() };
  }
  return { tried: one(look(event)) };
}
