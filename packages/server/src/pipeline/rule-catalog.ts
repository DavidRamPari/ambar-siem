/**
 * The loaded rules, those of the repository and the ones that were written in the dashboard
 * (`own_rules`, S30), plus what was decided here about them: which are off, the level of their
 * alerts (`rule_state`) and what is normal here (`rule_exceptions`, S26). The engine keeps it in
 * memory (S2-07) and the database across restarts and processes.
 *
 * `ready()` copies all of it into the engine once. The pipeline awaits it before its first batch
 * and the rules API before answering, so a disabled rule never runs and is never shown as
 * enabled. A failed load (database down) is retried on the next call.
 */
import type { AlertWhy, NormalizedEvent, RuleMeta } from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { recentSenders } from '../db/arrivals.js';
import { exceptionsInForce } from '../db/exceptions.js';
import { hasIndicators } from '../db/indicators.js';
import { ownRules, type OwnRule } from '../db/own-rules.js';
import { loadRuleState, saveRuleState, type RuleState } from '../db/rule-state.js';
import { withTransaction } from '../db/sql.js';
import {
  createCoverageReader,
  THREAT_LISTS,
  type Coverage,
  type CoverageReader,
} from '../detection/coverage.js';
import {
  addRules,
  OWN_FOLDER,
  type DetectionEngine,
  type ExceptionInForce,
  type RuleSet,
} from '../detection/index.js';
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
  /** Every rule there is now, compiled, to read another one among them. */
  readonly ruleSet: RuleSet;
  /** A rule that was written in the dashboard, by id. */
  own(id: string): OwnRule | undefined;
  /** How many were written in the dashboard. */
  ownCount(): number;
  /** How many characters their texts have together. */
  ownLength(): number;
  /**
   * The rules that run now and could not if one of the dashboard had this text, or if it were no
   * more: those that refer to it.
   */
  brokenBy(id: string, source: string | null): RuleMeta[];
  /** Give the engine the rules that are stored now, once one of them changed. */
  readOwnRules(): Promise<void>;
  /** The fields that the events of a correlation have in common; null for any other rule. */
  groupBy(id: string): readonly string[] | null;
  /**
   * Why a rule raised an alert with these events, oldest first (S21b); null when it is not
   * loaded, cannot run or does not match them any more.
   */
  why(id: string, events: readonly NormalizedEvent[]): AlertWhy | null;
  /**
   * Persist and apply what changes of a rule; undefined when the id is unknown. `withIt` is
   * written in the same transaction, with the rule as it is left.
   */
  change(
    id: string,
    change: Partial<RuleState>,
    withIt?: (client: PoolClient, rule: RuleMeta) => Promise<void>,
  ): Promise<RuleMeta | undefined>;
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
  /** What there is without the rules of the dashboard. */
  let repository: RuleSet | undefined;
  /** Those of the dashboard by id, in lower case. */
  let own: ReadonlyMap<string, OwnRule> = new Map();
  /** One at a time, so that what the engine has at the end is what was stored last. */
  let turn: Promise<unknown> = Promise.resolve();

  function apply(id: string, { enabled, level }: RuleState): void {
    engine.setRuleEnabled(id, enabled);
    engine.setRuleLevel(id, level);
  }

  function inTurn<T>(work: () => Promise<T>): Promise<T> {
    const next = turn.then(work);
    turn = next.catch(() => {
      // What the engine has may not be what is stored: whoever asks next loads everything again.
      loading = undefined;
    });
    return next;
  }

  const readExceptions = () =>
    inTurn(async () => {
      const stored = await exceptionsInForce(pool);
      exceptions = stored.exceptions;
      engine.setExceptions(exceptions);
      if (stored.unreadable.length > 0) {
        log?.warn({ ids: stored.unreadable }, 'exceptions of a newer version leave out nothing');
      }
    });

  /** Those of the repository and these. */
  function withOwn(texts: Iterable<Pick<OwnRule, 'id' | 'source'>>): RuleSet {
    repository ??= engine.ruleSet;
    const sources = [...texts].map(({ id, source }) => {
      return { relPath: `${OWN_FOLDER}${id}.yml`, text: source };
    });
    return addRules(repository, sources);
  }

  const readOwnRules = () =>
    inTurn(async () => {
      const stored = await ownRules(pool);
      const states = await loadRuleState(pool);
      own = new Map(stored.map((rule) => [rule.id, rule]));
      engine.setRules(withOwn(stored));
      // At once, so that one that is off never sees an event.
      for (const [id, state] of states) apply(id, state);
      readCoverage = undefined;
      // Each could run when it was kept. With other rules or another version it may not.
      const broken = [...own.keys()].filter((id) => !engine.ruleSet.rule(id)?.meta.supported);
      if (broken.length > 0) log?.warn({ ids: broken }, 'rules of the dashboard cannot run');
    });

  async function load(): Promise<void> {
    await readOwnRules();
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
    get ruleSet() {
      return engine.ruleSet;
    },
    own: (id) => own.get(id.toLowerCase()),
    ownCount: () => own.size,
    ownLength: () => [...own.values()].reduce((length, { source }) => length + source.length, 0),
    brokenBy(id, source) {
      const key = id.toLowerCase();
      const others = [...own.values()].filter((rule) => rule.id !== key);
      const next = withOwn(source === null ? others : [...others, { id: key, source }]);
      return engine.ruleSet.rules.flatMap(({ meta }) => {
        const stays = meta.id.toLowerCase() === key || !meta.supported;
        return stays || next.rule(meta.id)?.meta.supported ? [] : [meta];
      });
    },
    readOwnRules,
    groupBy(id) {
      const compiled = engine.ruleSet.rule(id)?.compiled;
      return compiled?.kind === 'correlation' ? compiled.groupBy : null;
    },
    why(id, events) {
      const record = engine.ruleSet.rule(id);
      if (!record) return null;
      return whyAlert(record, events, (ref) => engine.ruleSet.rule(ref)?.meta.title);
    },
    async change(id, change, withIt) {
      await ready();
      const known = engine.ruleSet.rule(id)?.meta.id;
      if (known === undefined) return undefined;
      return inTurn(() =>
        withTransaction(pool, async (client) => {
          // If it is not stored in the end, everything is loaded again (`inTurn`).
          apply(known, await saveRuleState(client, known, change, now?.()));
          const rule = meta(known);
          if (rule !== undefined) await withIt?.(client, rule);
          return rule;
        }),
      );
    },
    exceptionsOf(id) {
      const key = id.toLowerCase();
      return exceptions.filter(({ ruleId }) => ruleId === null || ruleId.toLowerCase() === key);
    },
    readExceptions,
    async coverage() {
      await ready();
      readCoverage ??= createCoverageReader(engine.ruleSet);
      const at = now?.() ?? new Date();
      const senders = await recentSenders(pool, at);
      return readCoverage((await hasIndicators(pool, at)) ? [...senders, THREAT_LISTS] : senders);
    },
  };
}
