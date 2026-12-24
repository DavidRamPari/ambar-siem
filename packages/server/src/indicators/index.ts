/**
 * Threat indicators in the server (S27, ARCHITECTURE §5.13): what every pipeline needs to compare
 * its events with the lists, and what only the server does, which is to notice that a list
 * changed and to look for what is new in it among what is stored.
 */
import { THREAT_INDICATOR_CATEGORY, type KnownThreat } from '@centinela/shared';
import type { Pool } from 'pg';
import {
  countIndicatorMatches,
  failLookBacks,
  findIndicators,
  listsToLookFor,
  readIndicators,
  readIndicatorsState,
} from '../db/indicators.js';
import { engineOf, type DetectionEngine } from '../detection/index.js';
import type { Logger } from '../logger.js';
import type { RuleCatalog } from '../pipeline/rule-catalog.js';
import type { AlertPublisher, AlertSink, EventCompleter } from '../pipeline/types.js';
import { IndicatorFilter } from './filter.js';
import { lookBack } from './look-back.js';
import { candidatesIn, createIndicatorMatcher } from './matcher.js';
import type { EventValue } from './values.js';

/** How often the server asks whether a list changed. What the dashboard changes is seen at once. */
export const LOOK_EVERY_MS = 60_000;

/** The indicators of a pipeline: they are read before its first event, and again when asked. */
export interface Indicators extends EventCompleter {
  /** Reads the lists, once. The pipeline awaits it before each batch, as with the rules. */
  ready(): Promise<void>;
  /** Reads them again if one of them changed; answers whether it did. */
  refresh(): Promise<boolean>;
  /** What of these values the lists have now, in the order in which they were given. */
  known(values: readonly EventValue[]): Promise<KnownThreat[]>;
  /** How many there are to compare with, and the memory that they take. */
  size(): { indicators: number; bytes: number };
}

export interface IndicatorsOptions {
  pool: Pool;
  now?: () => Date;
  onError?: (err: unknown) => void;
}

export function createIndicators({
  pool,
  now = () => new Date(),
  onError,
}: IndicatorsOptions): Indicators {
  const matcher = createIndicatorMatcher({
    read: (values) => findIndicators(pool, values, now()),
    count: (matches) => countIndicatorMatches(pool, matches),
    ...(onError && { onError }),
  });
  let filter = new IndicatorFilter();
  /** What the lists were like when they were read. */
  let state: string | undefined;
  let first: Promise<unknown> | undefined;
  /** One at a time, so that what is used at the end is what was stored last. */
  let turn: Promise<unknown> = Promise.resolve();

  async function read(): Promise<boolean> {
    const found = await readIndicatorsState(pool, now());
    if (found.state === state) return false;
    // The one in use goes on until the other has them all.
    const next = new IndicatorFilter(found.total);
    if (found.total > 0) await readIndicators(pool, now(), (indicator) => next.add(indicator));
    filter = next;
    state = found.state;
    matcher.use(next);
    return true;
  }

  function refresh(): Promise<boolean> {
    const next = turn.then(read);
    turn = next.catch(() => undefined);
    return next;
  }

  async function ready(): Promise<void> {
    first ??= refresh().catch((err: unknown) => {
      first = undefined;
      throw err;
    });
    await first;
  }

  return {
    ready,
    refresh,
    async known(values) {
      await ready();
      const candidates = candidatesIn(filter, values);
      const listed = await findIndicators(
        pool,
        candidates.map(({ listed }) => listed),
        now(),
      );
      return candidates.flatMap(({ seen, listed: { kind, value } }) =>
        listed
          .filter((one) => one.kind === kind && one.value === value)
          .map(({ listId, list, ...indicator }) => ({
            ...indicator,
            seen: seen.value,
            list: { id: listId, name: list },
          })),
      );
    },
    size: () => ({ indicators: filter.size, bytes: filter.bytes }),
    complete: (events) => matcher.complete(events),
  };
}

export interface IndicatorRunner {
  start(): void;
  /** Something changed in the lists: from now on it is compared, and what is new, looked for. */
  changed(): Promise<void>;
  /** Settles once nothing is being looked for. */
  idle(): Promise<void>;
  stop(): Promise<void>;
}

export interface IndicatorRunnerOptions {
  pool: Pool;
  indicators: Pick<Indicators, 'refresh'>;
  rules: Pick<RuleCatalog, 'ready' | 'list' | 'ruleSet' | 'exceptionsOf'>;
  /** Settles once the events that were arriving are stored. */
  settled: () => Promise<unknown>;
  sink: AlertSink;
  publisher: AlertPublisher;
  log: Pick<Logger, 'info' | 'warn' | 'error'>;
  now?: () => Date;
  maxMatches?: number;
}

/** The rules for indicators, as they are now, in an engine of their own that has seen nothing. */
export function indicatorEngine(rules: IndicatorRunnerOptions['rules']): DetectionEngine {
  const engine = engineOf(
    rules.ruleSet,
    ({ logsource }) => logsource?.category?.toLowerCase() === THREAT_INDICATOR_CATEGORY,
  );
  const now = new Map(rules.list().map((meta) => [meta.id, meta]));
  for (const { meta } of engine.ruleSet.rules) {
    const live = now.get(meta.id);
    if (live === undefined) continue;
    engine.setRuleEnabled(meta.id, live.enabled && live.buildingBlock !== true);
    engine.setRuleLevel(meta.id, live.level);
  }
  const exceptions = engine.ruleSet.rules.flatMap(({ meta }) => rules.exceptionsOf(meta.id));
  engine.setExceptions([...new Set(exceptions)]);
  return engine;
}

export function createIndicatorRunner({
  pool,
  indicators,
  rules,
  settled,
  sink,
  publisher,
  log,
  now,
  maxMatches,
}: IndicatorRunnerOptions): IndicatorRunner {
  const stopping = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  let looking: Promise<void> | undefined;
  /** Something came while it was looking. */
  let again = false;

  async function look(): Promise<void> {
    try {
      if ((await listsToLookFor(pool, now?.() ?? new Date())).length === 0) return;
      // What was arriving when the lists changed was compared with the ones before.
      await settled();
      await rules.ready();
      const options = {
        pool,
        engine: () => indicatorEngine(rules),
        sink,
        publisher,
        log,
        ...(now && { now }),
        ...(maxMatches !== undefined && { maxMatches }),
      };
      do {
        again = false;
        while (await lookBack(options, stopping.signal));
      } while (again);
    } catch (err) {
      if (stopping.signal.aborted) return;
      log.error({ err }, 'looking for the indicators among the stored events failed');
      await failLookBacks(pool).catch(() => undefined);
    }
  }

  function begin(): void {
    again = true;
    looking ??= look().finally(() => {
      looking = undefined;
    });
  }

  async function changed(): Promise<void> {
    await indicators.refresh();
    if (!stopping.signal.aborted) begin();
  }

  return {
    start() {
      // What a server left halfway goes on, and what a command changed is seen.
      changed().catch((err: unknown) => log.warn({ err }, 'the lists could not be read yet'));
      timer = setInterval(() => {
        changed().catch((err: unknown) => {
          log.warn({ err }, 'the lists could not be read; asking again later');
        });
      }, LOOK_EVERY_MS);
      timer.unref();
    },
    changed,
    async idle() {
      while (looking !== undefined) await looking;
    },
    async stop() {
      clearInterval(timer);
      stopping.abort();
      await looking;
    },
  };
}
