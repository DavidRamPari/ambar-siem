/**
 * So that nothing stops the server for good (S74, ARCHITECTURE §7.9). It does one thing at a time,
 * and what it reads is written by whoever attacks: one line that is never read to its end was
 * enough. No test finds every line like that, so there is somebody who looks from another thread.
 */
import { Worker } from 'node:worker_threads';
import type { Pool } from 'pg';
import { readAside, type Said, type SetAside } from '../db/set-aside.js';
import type { Logger } from '../logger.js';
import type { Guard } from '../pipeline/types.js';
import { Hands, digestOfLine } from './hands.js';
import type { WatcherData } from './watcher.js';

const BEAT_MS = 1_000;
/**
 * Whoever found one such line can write others. After this many of one log in an hour, nothing of
 * it is read until the hour ends: the rest of the machines go on, and whoever sends that log keeps
 * it meanwhile (S90).
 */
const MAX_IN_AN_HOUR = 3;
const HOUR_MS = 3_600_000;

export interface Watch extends Guard {
  /** Learn what this version could not finish with. Whoever reads a line waits for it. */
  ready(): Promise<void>;
  start(): void;
  stop(): Promise<void>;
}

export interface WatchOptions {
  pool: Pool;
  databaseUrl: string;
  version: string;
  stuckAfterSeconds: number;
  log: Pick<Logger, 'error' | 'warn'>;
  now?: () => number;
}

const keyOf = (...parts: Array<string | number>): string => parts.join('\0');
/** An event without what each arrival gives it: the same line read again says the same. */
const sayingOf = ({ source, host, ts, message }: Said): string => keyOf(source, host, ts, message);

/** What is known of what was set aside, ready to be asked for each line. */
export function indexOf(rows: readonly SetAside[]) {
  const lines = new Map<string, Set<string>>();
  const events = new Set<string>();
  /** What those events say, for when their lines come again. */
  const again = new Set<string>();
  const times = new Map<string, number[]>();
  /** Until when nothing of a log is read. */
  const closed = new Map<string, number>();
  for (const { source, host, length, digest, eventId, at, said } of rows) {
    if (eventId !== null) events.add(eventId);
    if (said !== undefined && said !== null) again.add(sayingOf(said));
    if (digest !== null && length !== null) {
      const key = keyOf(source, length);
      lines.set(key, (lines.get(key) ?? new Set()).add(digest));
    }
    if (source === '') continue;
    const log = keyOf(source, host);
    const ofLog = [...(times.get(log) ?? []), at.getTime()].slice(-MAX_IN_AN_HOUR);
    times.set(log, ofLog);
    const [first = 0] = ofLog;
    if (ofLog.length === MAX_IN_AN_HOUR && at.getTime() - first < HOUR_MS) {
      closed.set(log, at.getTime() + HOUR_MS);
    }
  }
  /** Whether an event says what one of those says. */
  const says = (event: Said): boolean => again.has(sayingOf(event));
  return { lines, events, again, says, closed };
}

export function createWatch(options: WatchOptions): Watch {
  const { pool, log, version, now = Date.now } = options;
  const hands = new Hands();
  let known = indexOf([]);
  let loading: Promise<void> | undefined;
  let worker: Worker | undefined;
  let beating: NodeJS.Timeout | undefined;

  const ready = (): Promise<void> =>
    (loading ??= readAside(pool, version).then(
      (rows) => {
        known = indexOf(rows);
        if (rows.length > 0) log.warn({ setAside: rows.length }, 'not taking what left it stuck');
      },
      (err: unknown) => {
        loading = undefined;
        throw err;
      },
    ));

  // Nearly always there is none, and this is asked for every line.
  const closedUntil = (source: string, host: string): Date | undefined => {
    if (known.closed.size === 0) return undefined;
    const until = known.closed.get(keyOf(source, host)) ?? 0;
    return until > now() ? new Date(until) : undefined;
  };

  return {
    ready,
    closedUntil,
    from: (source, host) => hands.from(source, host),
    line: (text) => hands.line(text),
    event: (id) => hands.event(id),
    nothing: () => hands.nothing(),

    // Nearly always there is nothing, and this is asked for every line and every event.
    isLineAside(source, host, text) {
      if (closedUntil(source, host) !== undefined) return true;
      if (known.lines.size === 0) return false;
      return known.lines.get(keyOf(source, text.length))?.has(digestOfLine(text)) ?? false;
    },
    isEventAside: (id) => known.events.size > 0 && known.events.has(id),
    isEventAgain: (event) => known.again.size > 0 && known.says(event),

    start() {
      if (worker !== undefined) return;
      const { databaseUrl, stuckAfterSeconds } = options;
      const data: WatcherData = { memory: hands.memory, databaseUrl, version, stuckAfterSeconds };
      beating = setInterval(() => hands.beat(), BEAT_MS);
      beating.unref();
      const file = import.meta.url.endsWith('.ts') ? './watcher.ts' : './watcher.js';
      worker = new Worker(new URL(file, import.meta.url), { workerData: data, name: 'watcher' });
      worker.unref();
      worker.on('message', () => {
        loading = undefined;
        ready().catch((err: unknown) => log.error({ err }, 'what was set aside is not known yet'));
      });
      worker.on('error', (err) => log.error({ err }, 'nobody looks at whether the server goes on'));
    },

    async stop() {
      clearInterval(beating);
      const ending = worker;
      worker = undefined;
      await ending?.terminate();
    },
  };
}
