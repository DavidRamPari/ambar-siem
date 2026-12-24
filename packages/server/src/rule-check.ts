/**
 * What somebody who is writing a rule wants to know of it (S30, ARCHITECTURE §5.12): what is
 * wrong with its text, whether its logs arrive and which fields they have.
 */
import type { LogSource, RuleCheck, RuleCheckBody, TitledRule } from '@centinela/shared';
import type { Pool } from 'pg';
import { recentSenders } from './db/arrivals.js';
import { sourcesFor } from './db/logsources.js';
import { newestEvents } from './db/newest-events.js';
import { checkRule, fieldsFor, logsourceIn, type CheckContext } from './detection/check.js';
import { createCoverageReader } from './detection/coverage.js';
import { asciiLower } from './detection/event-view.js';
import type { RuleRecord, RuleSet } from './detection/index.js';
import { createLogsourceRouter, logsourceKey } from './detection/routing.js';
import { feedsFor } from './parsers/given.js';
import type { RuleCatalog } from './pipeline/rule-catalog.js';

const DAY_MS = 24 * 60 * 60 * 1000;
/** Whoever writes a rule asks for the same logs again and again. */
const SEEN_FOR_MS = 60_000;
/** Of the newest events of a log, enough to know which fields they have. */
const NEWEST = 200;
/** In a list to choose from. */
const MAX_FIELDS = 60;

export interface RuleReader {
  /** What a rule is checked against, once those that there are have been read. */
  context(source: string, id: string | undefined): Promise<CheckContext>;
  check(body: RuleCheckBody): Promise<RuleCheck>;
}

export interface RuleReaderOptions {
  readonly pool: Pool;
  readonly rules: RuleCatalog;
  readonly now?: () => Date;
}

/** The rules that a correlation looks at, directly or not, and itself. */
function family(record: RuleRecord, ruleSet: RuleSet, seen = new Set<RuleRecord>()): RuleRecord[] {
  if (seen.has(record)) return [];
  seen.add(record);
  const { compiled } = record;
  if (compiled?.kind !== 'correlation') return [record];
  const others = compiled.refs.flatMap((id) => {
    const other = ruleSet.rule(id);
    return other === undefined ? [] : family(other, ruleSet, seen);
  });
  return [record, ...others];
}

/** Of the rules that there are, those that raise no alerts of their own because this one is on. */
function silencedBy({ compiled }: RuleRecord, ruleSet: RuleSet): TitledRule[] {
  if (compiled?.kind !== 'correlation' || compiled.generate) return [];
  return [...new Set(compiled.refs)].flatMap((id) => {
    const other = ruleSet.rule(id);
    if (other?.compiled?.kind !== 'sigma') return [];
    // A correlation of the repository already decides whether it does, and is always there.
    if (other.compiled.consumers.some(({ meta }) => meta.origin !== 'own')) return [];
    return [{ id: other.meta.id, title: other.meta.title }];
  });
}

export function createRuleReader({
  pool,
  rules,
  now = () => new Date(),
}: RuleReaderOptions): RuleReader {
  const seen = new Map<string, { readonly fields: readonly string[]; readonly until: number }>();

  /** The fields that the last events of these logs have, those of more events first. */
  async function fieldsSeen(logsource: LogSource): Promise<readonly string[]> {
    const key = logsourceKey(logsource);
    const at = now().getTime();
    const before = seen.get(key);
    if (before !== undefined && before.until > at) return before.fields;
    for (const [other, { until }] of seen) if (until <= at) seen.delete(other);

    const since = new Date(at - 7 * DAY_MS);
    const events = await newestEvents(pool, sourcesFor(logsource), since, NEWEST);
    const router = createLogsourceRouter([{ logsource, rule: true }]);
    const times = new Map<string, number>();
    for (const { logsources, fields } of events) {
      if (router.route(logsources).length === 0) continue;
      for (const field of Object.keys(fields)) times.set(field, (times.get(field) ?? 0) + 1);
    }
    const fields = [...times]
      .sort(([a, one], [b, other]) => other - one || (a < b ? -1 : 1))
      .map(([field]) => field);
    seen.set(key, { fields, until: at + SEEN_FOR_MS });
    return fields;
  }

  async function context(source: string, id: string | undefined): Promise<CheckContext> {
    await rules.ready();
    const logsource = logsourceIn(source);
    const fields = logsource === null ? [] : await fieldsSeen(logsource);
    return { ruleSet: rules.ruleSet, id, seen: fields };
  }

  return {
    context,

    async check({ source, id }) {
      const known = await context(source, id);
      const { problems, loaded } = checkRule(source, known);
      const logsource = logsourceIn(source);
      const asked = logsource === null ? [] : fieldsFor(known.ruleSet, logsource, id);
      const names = new Map(
        [...(known.seen ?? []), ...asked].map((field) => [asciiLower(field), field]),
      );
      const checked = { problems: [...problems], fields: [...names.values()].slice(0, MAX_FIELDS) };
      if (loaded === null) return { ...checked, rule: null, logs: null, silences: [] };

      const { record, ruleSet } = loaded;
      const coverage = createCoverageReader(ruleSet)(await recentSenders(pool, now()));
      const feeds = family(record, ruleSet).flatMap(({ compiled }) =>
        compiled?.kind === 'sigma' ? feedsFor(compiled.logsource) : [],
      );
      return {
        ...checked,
        rule: record.meta,
        logs: { arrive: !coverage.waits(record.meta.id), feeds: [...new Set(feeds)] },
        silences: silencedBy(record, known.ruleSet),
      };
    },
  };
}
