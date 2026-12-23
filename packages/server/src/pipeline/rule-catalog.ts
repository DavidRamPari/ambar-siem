/**
 * The loaded rules plus what was decided here about them: which are off, the level of their
 * alerts (`rule_state`) and what is normal here (`rule_exceptions`, S26). The engine keeps it in
 * memory (S2-07) and the database across restarts and processes.
 *
 * `ready()` copies all of it into the engine once. The pipeline awaits it before its first batch
 * and the rules API before answering, so a disabled rule never runs and is never shown as
 * enabled. A failed load (database down) is retried on the next call.
 */
import type { AlertWhy, NormalizedEvent, RuleMeta } from '@centinela/shared';
import type { Pool } from 'pg';
import { recentSenders } from '../db/arrivals.js';
import { exceptionsInForce } from '../db/exceptions.js';
import { loadRuleState, saveRuleState, type RuleState } from '../db/rule-state.js';
import { createCoverageReader, type Coverage, type CoverageReader } from '../detection/coverage.js';
import type { DetectionEngine, ExceptionInForce } from '../detection/index.js';
import { whyAlert } from '../detection/why.js';
import type { Logger } from '../logger.js';

export interface RuleDetail {
  meta: RuleMeta;
  /** The rule's YAML text. */
  source: string;
}

export interface RuleCatalog {
  ready(): Promise<void>;
  /** Every rule (supported or not) with its current `enabled` flag and level, in path order. */
  list(): RuleMeta[];
  /** A rule by id (case-insensitive). */
  get(id: string): RuleDetail | undefined;
  /** The fields that the events of a correlation have in common; null for any other rule. */
  groupBy(id: string): readonly string[] | null;
  /**
   * Why a rule raised an alert with these events, oldest first (S21b); null when it is not
   * loaded, cannot run or does not match them any more.
   */
  why(id: string, events: readonly NormalizedEvent[]): AlertWhy | null;
  /** Persist and apply what changes of a rule; undefined when the id is unknown. */
  change(id: string, change: Partial<RuleState>): Promise<RuleMeta | undefined>;
  /** The exceptions that the engine applies to the alerts of a rule, those for every rule too. */
  exceptionsOf(id: string): ExceptionInForce[];
  /** Give the engine the exceptions that are stored now, once one of them changed. */
  readExceptions(): Promise<void>;
  /** Which rules have something to look at, given who has sent what lately (S29). */
  coverage(): Promise<Coverage>;
}

export interface RuleCatalogOptions {
  engine: DetectionEngine;
  pool: Pool;
  now?: () => Date;
  /** Told of the exceptions that this version cannot apply. */
  log?: Pick<Logger, 'warn'>;
}

export function createRuleCatalog({ engine, pool, now, log }: RuleCatalogOptions): RuleCatalog {
  let loading: Promise<void> | undefined;
  let exceptions: readonly ExceptionInForce[] = [];
  let readCoverage: CoverageReader | undefined;
  /** One reading after another, so that the last one to be asked for is the last to be applied. */
  let reading: Promise<void> = Promise.resolve();

  function apply(id: string, { enabled, level }: RuleState): void {
    engine.setRuleEnabled(id, enabled);
    engine.setRuleLevel(id, level);
  }

  function readExceptions(): Promise<void> {
    const read = async () => {
      const stored = await exceptionsInForce(pool);
      exceptions = stored.exceptions;
      engine.setExceptions(exceptions);
      if (stored.unreadable.length > 0) {
        log?.warn({ ids: stored.unreadable }, 'exceptions of a newer version leave out nothing');
      }
    };
    const next = reading.then(read);
    reading = next.catch(() => {
      // What the engine has is not what is stored: whoever asks next loads everything again.
      loading = undefined;
    });
    return next;
  }

  async function load(): Promise<void> {
    for (const [id, state] of await loadRuleState(pool)) apply(id, state);
    await readExceptions();
  }

  function ready(): Promise<void> {
    loading ??= load().catch((err: unknown) => {
      loading = undefined;
      throw err;
    });
    return loading;
  }

  function meta(id: string): RuleMeta | undefined {
    const key = id.toLowerCase();
    return engine.rules().find((rule) => rule.id.toLowerCase() === key);
  }

  return {
    ready,
    list: () => engine.rules(),
    get(id) {
      const record = engine.ruleSet.rule(id);
      const current = record && meta(record.meta.id);
      return record && current ? { meta: current, source: record.source } : undefined;
    },
    groupBy(id) {
      const compiled = engine.ruleSet.rule(id)?.compiled;
      return compiled?.kind === 'correlation' ? compiled.groupBy : null;
    },
    why(id, events) {
      const record = engine.ruleSet.rule(id);
      if (!record) return null;
      return whyAlert(record, events, (ref) => engine.ruleSet.rule(ref)?.meta.title);
    },
    async change(id, change) {
      await ready();
      const record = engine.ruleSet.rule(id);
      if (!record) return undefined;
      apply(record.meta.id, await saveRuleState(pool, record.meta.id, change, now?.()));
      return meta(record.meta.id);
    },
    exceptionsOf(id) {
      const key = id.toLowerCase();
      return exceptions.filter(({ ruleId }) => ruleId === null || ruleId.toLowerCase() === key);
    },
    readExceptions,
    async coverage() {
      await ready();
      readCoverage ??= createCoverageReader(engine.ruleSet);
      return readCoverage(await recentSenders(pool, now?.() ?? new Date()));
    },
  };
}
