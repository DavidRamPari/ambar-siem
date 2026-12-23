/**
 * Exceptions (S26, ARCHITECTURE §5.9). What a rule found raises no alert when an exception for
 * it, or for every rule, holds: the event says all that its conditions ask for and happened
 * before it ends. For a correlation, what is looked at is what its events have in common.
 *
 * They decide about alerts and about nothing else. A correlation goes on counting what an
 * exception of one of its rules leaves out: whoever wrote that exception was not told about it,
 * and one that waits for a silence would take it for one.
 */
import type { ExceptionCondition } from '@centinela/shared';
import ipaddr from 'ipaddr.js';
import type { LeftOut } from '../pipeline/types.js';
import { valueText, type EventView } from './event-view.js';
import { inNetwork, parseIp, type Network } from './sigma/modifiers.js';

export interface ExceptionInForce {
  readonly id: string;
  /** Null when it is for every rule. */
  readonly ruleId: string | null;
  readonly conditions: readonly ExceptionCondition[];
  /** Epoch ms: it leaves out what happened before. */
  readonly until: number;
}

type Test = (view: EventView) => boolean;

/** An address, or a network with its prefix. */
function networkOf(text: string): Network {
  if (text.includes('/')) return ipaddr.parseCIDR(text);
  const address = ipaddr.process(text);
  return [address, address.kind() === 'ipv4' ? 32 : 128];
}

function conditionTest({ field, kind, values }: ExceptionCondition): Test {
  // Without the slots of the rules' fields: these names come from the dashboard.
  const textOf = (view: EventView): string | undefined => {
    const value = view.value(field);
    return value === undefined || value === null ? undefined : valueText(value);
  };
  if (kind === 'network') {
    const networks = values.map(networkOf);
    return (view) => {
      const address = parseIp(textOf(view));
      return address !== undefined && networks.some((network) => inNetwork(address, network));
    };
  }
  const wanted = values.map((value) => value.toLowerCase());
  const compare = {
    is: (text: string, value: string) => text === value,
    starts: (text: string, value: string) => text.startsWith(value),
    ends: (text: string, value: string) => text.endsWith(value),
    contains: (text: string, value: string) => text.includes(value),
  }[kind];
  return (view) => {
    const text = textOf(view)?.toLowerCase();
    return text !== undefined && wanted.some((value) => compare(text, value));
  };
}

/** Whether an event says all that the conditions ask for. */
export function conditionsTest(conditions: readonly ExceptionCondition[]): Test {
  const tests = conditions.map(conditionTest);
  return (view) => tests.length > 0 && tests.every((test) => test(view));
}

interface Compiled {
  readonly id: string;
  readonly until: number;
  readonly test: Test;
}

export class Exceptions {
  private forRule = new Map<string, Compiled[]>();
  private forEveryRule: Compiled[] = [];
  private left = new Map<string, { times: number; last: number }>();
  private countedFrom = -Infinity;

  /**
   * The ones there are from now on. What the others left out is still counted. What happened
   * before `countedFrom` is left out all the same, and not counted.
   */
  set(exceptions: readonly ExceptionInForce[], countedFrom = -Infinity): void {
    this.forRule = new Map();
    this.forEveryRule = [];
    this.countedFrom = countedFrom;
    for (const { id, ruleId, conditions, until } of exceptions) {
      const compiled = { id, until, test: conditionsTest(conditions) };
      if (ruleId === null) {
        this.forEveryRule.push(compiled);
        continue;
      }
      const key = ruleId.toLowerCase();
      const same = this.forRule.get(key);
      if (same) same.push(compiled);
      else this.forRule.set(key, [compiled]);
    }
  }

  /**
   * Whether what a rule found at `time` is left out, which is then counted for the first
   * exception that says so: those of the rule before the ones for every rule.
   */
  leavesOut(ruleId: string, time: number, viewOf: () => EventView): boolean {
    if (this.forRule.size === 0 && this.forEveryRule.length === 0) return false;
    const own = this.forRule.get(ruleId.toLowerCase()) ?? [];
    let view: EventView | undefined;
    for (const list of [own, this.forEveryRule]) {
      for (const { id, until, test } of list) {
        if (time >= until || !test((view ??= viewOf()))) continue;
        this.count(id, time);
        return true;
      }
    }
    return false;
  }

  private count(id: string, time: number): void {
    if (time < this.countedFrom) return;
    const { times, last } = this.left.get(id) ?? { times: 0, last: time };
    this.left.set(id, { times: times + 1, last: Math.max(last, time) });
  }

  /** What they left out since the last time this was asked. */
  take(): LeftOut[] {
    if (this.left.size === 0) return [];
    const taken = [...this.left].map(([exceptionId, { times, last }]) => ({
      exceptionId,
      times,
      last: new Date(last).toISOString(),
    }));
    this.left = new Map();
    return taken;
  }
}
