/**
 * What the rules have to look at (S29, ARCHITECTURE §5.11): which of them wait for a log that
 * does not arrive, and what somebody would have to connect for it to. It goes by what machines
 * and services have sent lately (`arrivals.ts`), never by what a rule has found.
 */
import {
  FEEDS,
  THREAT_INDICATOR_CATEGORY,
  type CoverageResponse,
  type Feed,
  type FeedCoverage,
  type LogSource,
  type RuleMeta,
} from '@centinela/shared';
import { feedsFor } from '../parsers/given.js';
import { readArrivalKey, type ArrivalKey } from './arrivals.js';
import { meets } from './correlation/settings.js';
import { logsourceKey } from './routing.js';
import type { RuleSet } from './rules/ruleset.js';
import type { CompiledCorrelation, CompiledRule } from './types.js';

/** Somebody who has sent something lately (`db/arrivals.ts`). */
export interface Sender {
  readonly host: string;
  /** What a person uploads, and what the command line reads: no machine sends it by itself. */
  readonly byHand: boolean;
  /** What it has sent, by its key; null when that was not written down yet. */
  readonly arrivals: readonly ArrivalKey[] | null;
}

/** The lists of threat indicators, when one is on: what their rules look at (S27). */
export const THREAT_LISTS: Sender = {
  host: '',
  byHand: true,
  arrivals: [`threat_lists ${logsourceKey({ category: THREAT_INDICATOR_CATEGORY })}`],
};

/** The rules it is asked about come with what was decided here: the ones that are off are not counted. */
export interface Coverage {
  /** Whether nothing that the rule looks at arrives; false for a rule that cannot run. */
  waits(ruleId: string): boolean;
  /** How many of the rules that are on wait, by technique. */
  waitingByTechnique(rules: readonly RuleMeta[]): ReadonlyMap<string, number>;
  summary(rules: readonly RuleMeta[]): CoverageResponse;
}

/**
 * Logs that come only when something is wrong, with the one of the same program that says that
 * they would: Microsoft Defender writes that it is alive every day, and of threats when it finds
 * one.
 */
const COMES_WITH: ReadonlyArray<readonly [there: string, also: string]> = [
  [
    logsourceKey({ product: 'windows', service: 'windefend' }),
    logsourceKey({ category: 'antivirus' }),
  ],
];

/** What a rule needs: a log, or so many of these. */
type Needs = string | { readonly atLeast: number; readonly of: readonly Needs[] };

/**
 * How many of its rules a correlation needs to have logs. One that counts what any of them
 * matched needs one, and one that waits for all of them to match, all. One that waits for some
 * of them, as `temporal` with `gte: 2`, needs as many as its number asks for: with the logs of
 * one alone it was said to have something to look at, and nothing could trigger it (S25-S30
 * review). In a sequence a rule can be several of the steps.
 */
function leastOf({ type, limits, refs, decidedBy }: CompiledCorrelation): number {
  if (!type.startsWith('temporal') || decidedBy !== 'match') return 1;
  const times = new Map<string, number>();
  for (const id of refs) times.set(id, type === 'temporal' ? 1 : (times.get(id) ?? 0) + 1);
  const steps = [...times.values()].reduce((sum, n) => sum + n, 0);
  let asked = steps;
  if (Object.keys(limits).length > 0) {
    asked = 1;
    while (asked < steps && !meets(limits, asked)) asked += 1;
  }
  // The rules that are most of the steps first: the fewest that can be that many steps.
  let [rules, taken] = [0, 0];
  for (const n of [...times.values()].sort((a, b) => b - a)) {
    if (taken >= asked) break;
    taken += n;
    rules += 1;
  }
  return Math.max(1, rules);
}

function needsOf(rule: CompiledRule, ruleSet: RuleSet): Needs {
  if (rule.kind === 'sigma') return logsourceKey(rule.logsource);
  const of = [...new Set(rule.refs)].flatMap((id) => {
    const compiled = ruleSet.rule(id)?.compiled;
    return compiled ? [needsOf(compiled, ruleSet)] : [];
  });
  return { atLeast: leastOf(rule), of };
}

function arrives(needs: Needs, logs: ReadonlySet<string>): boolean {
  if (typeof needs === 'string') return logs.has(needs);
  return needs.of.filter((one) => arrives(one, logs)).length >= needs.atLeast;
}

/** `windows` for the feeds of a Windows machine, and so on; those of a service are on their own. */
const systemOf = (feed: Feed): string => /^(windows|linux)_/.exec(feed)?.[1] ?? feed;

interface Arriving {
  /** The logsources of the rules, by their key. */
  readonly logs: ReadonlySet<string>;
  /** Of each feed that somebody sends, the machines; none for what is only uploaded. */
  readonly machines: ReadonlyMap<Feed, ReadonlySet<string>>;
  /** Machines of which it is not known yet what they send. */
  readonly unknown: number;
}

function arrivingFrom(senders: readonly Sender[]): Arriving {
  const logs = new Set<string>();
  const machines = new Map<Feed, Set<string>>();
  const unknown = new Set<string>();
  for (const { host, byHand, arrivals } of senders) {
    if (arrivals === null && !byHand) unknown.add(host);
    for (const key of arrivals ?? []) {
      const read = readArrivalKey(key);
      if (read === null) continue;
      logs.add(read.logsource);
      const own = machines.get(read.feed) ?? new Set();
      machines.set(read.feed, own);
      if (!byHand) own.add(host);
    }
  }
  for (const [there, also] of COMES_WITH) if (logs.has(there)) logs.add(also);
  return { logs, machines, unknown: unknown.size };
}

/** How many machines send a feed, and how many of the same system send others and not this. */
function machinesOf(feed: Feed, machines: Arriving['machines']): FeedCoverage['machines'] {
  const sending = machines.get(feed) ?? new Set();
  const others = [...machines]
    .filter(([other]) => systemOf(other) === systemOf(feed))
    .flatMap(([, hosts]) => [...hosts]);
  return {
    sending: sending.size,
    without: new Set(others.filter((host) => !sending.has(host))).size,
  };
}

export type CoverageReader = (senders: readonly Sender[]) => Coverage;

/** What a Sigma rule looks at, and what can send it. A correlation has no logsource of its own. */
interface Look {
  readonly key: string;
  readonly logsource: LogSource;
  readonly feeds: readonly Feed[];
}

export function createCoverageReader(ruleSet: RuleSet): CoverageReader {
  const needs = new Map<string, Needs>();
  const looks = new Map<string, Look>();
  for (const { meta, compiled } of ruleSet.rules) {
    if (compiled === null) continue;
    needs.set(meta.id, needsOf(compiled, ruleSet));
    if (compiled.kind === 'sigma') {
      const { logsource } = compiled;
      const key = logsourceKey(logsource);
      looks.set(meta.id, { key, logsource, feeds: feedsFor(logsource) });
    }
  }
  const isOn = ({ supported, enabled }: RuleMeta) => supported && enabled;

  /** The logs that these rules wait for, the ones that most of them do first. */
  function missingFor(idle: readonly RuleMeta[]): FeedCoverage['missing'] {
    const missing = new Map<string, { logsource: LogSource; rules: number }>();
    for (const { id } of idle) {
      const look = looks.get(id);
      if (look === undefined) continue;
      const { key, logsource } = look;
      missing.set(key, { logsource, rules: (missing.get(key)?.rules ?? 0) + 1 });
    }
    return [...missing]
      .sort(([a, one], [b, other]) => other.rules - one.rules || (a < b ? -1 : 1))
      .map(([, entry]) => entry);
  }

  return (senders) => {
    const { logs, machines, unknown } = arrivingFrom(senders);
    const waits = (id: string) => {
      const what = needs.get(id);
      return what !== undefined && !arrives(what, logs);
    };

    return {
      waits,
      waitingByTechnique(rules) {
        const waiting = new Map<string, number>();
        for (const rule of rules.filter((one) => isOn(one) && waits(one.id))) {
          for (const id of rule.techniques) waiting.set(id, (waiting.get(id) ?? 0) + 1);
        }
        return waiting;
      },
      summary(rules) {
        const enabled = rules.filter(isOn);
        const waiting = enabled.filter(({ id }) => waits(id));
        const idle = new Set(waiting);
        /** Techniques that a rule can see today. */
        const seen = new Set(enabled.flatMap((rule) => (idle.has(rule) ? [] : rule.techniques)));
        const feeds = FEEDS.map((feed): FeedCoverage => {
          const looksAtIt = ({ id }: RuleMeta) => looks.get(id)?.feeds.includes(feed) === true;
          const own = waiting.filter(looksAtIt);
          const unseen = own.flatMap((rule) => rule.techniques.filter((id) => !seen.has(id)));
          return {
            feed,
            rules: enabled.filter(looksAtIt).length,
            waiting: own.length,
            techniques: new Set(unseen).size,
            arrives: machines.has(feed),
            machines: machinesOf(feed, machines),
            missing: missingFor(own),
          };
        });
        return {
          rules: { enabled: enabled.length, waiting: waiting.length },
          techniques: {
            withRules: new Set(enabled.flatMap((rule) => rule.techniques)).size,
            seen: seen.size,
          },
          feeds: feeds.filter((one) => one.rules > 0).sort((a, b) => b.waiting - a.waiting),
          unknown,
        };
      },
    };
  };
}
