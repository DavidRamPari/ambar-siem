/**
 * Fill a database through the real pipeline (S18): parse, store, detect, write alerts. The
 * lines come in deliveries, one log file and hour each, as a shipper that had been waiting
 * would send them.
 */
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import type { SourceType } from '@centinela/shared';
import type { Pool } from 'pg';
import { v7 as uuidv7 } from 'uuid';
import { createEventDays } from '../db/event-days.js';
import { createEventStore } from '../db/events-write.js';
import { createDetector } from '../detection/index.js';
import { repoRoot } from '../paths.js';
import { createPipeline } from '../pipeline/index.js';
import { createRuleCatalog } from '../pipeline/rule-catalog.js';
import type { EventStore } from '../pipeline/types.js';

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

/** What one log file of one host wrote in the hour that starts at `hourMs`. */
export interface Delivery {
  host: string;
  source: SourceType;
  hourMs: number;
  lines: readonly string[];
}

/** A stretch of the load: how many events went in and how long it took. */
export interface LoadStep {
  events: number;
  alerts: number;
  /** Parsing, storing, detecting and writing alerts. */
  seconds: number;
  /** The part of `seconds` spent storing events. */
  storeSeconds: number;
}

export interface LoadOptions {
  /** The first hour of the data (epoch ms). */
  startMs: number;
  rulesDir?: string;
  /** Called after every delivery with the events stored so far. */
  onProgress?: (stored: number) => void;
}

/** One step per day of data. */
export async function loadDeliveries(
  pool: Pool,
  deliveries: Iterable<Delivery>,
  { startMs, rulesDir = join(repoRoot, 'rules'), onProgress }: LoadOptions,
): Promise<LoadStep[]> {
  // The clock is the delivery's: events get the ids and the arrival times they would have
  // had on the day, and the ids grow with the table, as they do in a running server.
  let arrivalMs = startMs;
  let storeMs = 0;
  const store = createEventStore(pool, createEventDays(pool, { now: () => arrivalMs }));
  const timedStore: EventStore = {
    async insertMany(events, meta) {
      const started = performance.now();
      try {
        return await store.insertMany(events, meta);
      } finally {
        storeMs += performance.now() - started;
      }
    },
  };
  const engine = createDetector({ rulesDir });
  const pipeline = createPipeline({
    pool,
    detector: engine,
    rules: createRuleCatalog({ engine, pool }),
    eventStore: timedStore,
    now: () => new Date(arrivalMs),
    newId: () => uuidv7({ msecs: arrivalMs }),
    // An hour of one file is evaluated once the same hour of the others is there too.
    reorder: { windowMs: HOUR_MS, idleMs: Number.POSITIVE_INFINITY },
  });

  const steps: LoadStep[] = [];
  let stored = 0;
  for (const { host, source, hourMs, lines } of deliveries) {
    const day = Math.max(0, Math.floor((hourMs - startMs) / DAY_MS));
    const step = (steps[day] ??= { events: 0, alerts: 0, seconds: 0, storeSeconds: 0 });
    arrivalMs = Math.max(arrivalMs, hourMs + HOUR_MS);
    storeMs = 0;
    const started = performance.now();
    const summary = await pipeline.ingest(lines, {
      source,
      host,
      timezone: 'UTC',
      receivedAt: new Date(arrivalMs),
      stream: { kind: 'token', tokenId: null },
      ack: 'stored',
    });
    step.seconds += (performance.now() - started) / 1000;
    step.storeSeconds += storeMs / 1000;
    step.events += summary.accepted;
    step.alerts += summary.alertsCreated;
    const [rejection] = summary.rejections;
    if (rejection) throw new Error(`a line of ${host} was rejected: ${rejection.reason}`);
    stored += summary.accepted;
    onProgress?.(stored);
  }
  await pipeline.drain();
  return steps.filter((step) => step !== undefined);
}
