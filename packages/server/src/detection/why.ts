/**
 * Why a rule matched an event (S21b, ARCHITECTURE §5.8): each thing that it asks for and the
 * event has, with the place where it is. An analyst who sees only the title of a rule and a
 * long command line guesses the reason, and often wrongly.
 *
 * The rule is read again and each of its parts evaluated on its own, with the functions the
 * engine uses, so nothing is given as a reason that the engine would not take. What must not
 * be in the event is not one: that the rule leaves some cases out, and this is none of them,
 * is said once for all (`exceptions`). A few rules ask for nothing else.
 */
import type { AlertWhy, MatchReason, ReasonKind, SaidPart } from '@centinela/shared';
import { UnsupportedRuleError } from './errors.js';
import { EventView, fieldSlot, valueText, type MatchableEvent } from './event-view.js';
import { parseRuleYaml, type RuleRecord } from './rules/ruleset.js';
import type { ConditionNode } from './sigma/condition.js';
import {
  compileDetectionItem,
  literalShape,
  planModifiers,
  toValueList,
  variantsOf,
  type ModifierPlan,
  type RuleScalar,
} from './sigma/modifiers.js';
import {
  evaluate,
  isPlainObject,
  ruleParts,
  type RuleItem,
  type RuleParts,
  type RuleSelection,
} from './sigma/parts.js';
import {
  WINDASH_CHARS,
  locatePattern,
  lowerTokens,
  normalizeTokens,
  parseSigmaString,
  wrapContains,
  wrapEnd,
  wrapStart,
  type Span,
} from './sigma/pattern.js';
import { compileRegex } from './sigma/regex.js';
import { LIMITS, type CompiledCorrelation } from './types.js';

export interface MatchWhy {
  reasons: MatchReason[];
  exceptions: boolean;
}

/** Text kept on each side of what matched. */
const AROUND = 60;
/** Less than this left out between two parts is not worth it. */
const MIN_CUT = 24;
/** Of a value in which nothing stands out, or of a long part that matched. */
const MAX_PLAIN = 240;
/** Of the values of a list that are in the event: the rest would repeat the same. */
const MAX_WANTED = 5;

// ---- what the event says ------------------------------------------------------------------

/** Overlapping parts as one, in order. */
function mergeSpans(spans: readonly Span[]): Array<[number, number]> {
  const merged: Array<[number, number]> = [];
  for (const [start, end] of [...spans].sort((a, b) => a[0] - b[0] || a[1] - b[1])) {
    if (end <= start) continue;
    const last = merged[merged.length - 1];
    if (last && start <= last[1]) last[1] = Math.max(last[1], end);
    else merged.push([start, end]);
  }
  return merged;
}

/** `at`, or one less when it is in the middle of a character that takes two units. */
function boundary(value: string, at: number): number {
  const code = value.charCodeAt(at);
  return at > 0 && at < value.length && code >= 0xdc00 && code <= 0xdfff ? at - 1 : at;
}

/** A value as what the rule looks for, what is around it and how much is left out. */
export function excerpt(value: string, spans: readonly Span[]): SaidPart[] {
  const hits = mergeSpans(spans);
  const parts: SaidPart[] = [];
  const add = (start: number, end: number, hit: boolean) => {
    if (end > start) parts.push({ text: value.slice(start, end), hit });
  };
  const addCut = (start: number, end: number) => {
    const from = boundary(value, start);
    const to = boundary(value, end);
    if (to > from) parts.push({ cut: to - from });
  };
  if (hits.length === 0) {
    const end = value.length > MAX_PLAIN + MIN_CUT ? boundary(value, MAX_PLAIN) : value.length;
    add(0, end, false);
    addCut(end, value.length);
    return parts;
  }

  let pos = 0;
  for (const [start, end] of hits) {
    // How the value begins, or what follows the last hit; and what precedes this one.
    const after = Math.min(start, boundary(value, pos + AROUND));
    const before = Math.max(after, boundary(value, Math.max(0, start - AROUND)));
    if (before - after >= MIN_CUT) {
      add(pos, after, false);
      addCut(after, before);
      add(before, start, false);
    } else {
      add(pos, start, false);
    }
    if (end - start > MAX_PLAIN + MIN_CUT) {
      const stop = boundary(value, start + MAX_PLAIN);
      add(start, stop, true);
      addCut(stop, end);
    } else {
      add(start, end, true);
    }
    pos = end;
  }
  const tail = boundary(value, Math.min(value.length, pos + AROUND));
  if (value.length - tail >= MIN_CUT) {
    add(pos, tail, false);
    addCut(tail, value.length);
  } else {
    add(pos, value.length, false);
  }
  return parts;
}

// ---- what a string value asks ----------------------------------------------------------------

const SHAPE_KINDS = {
  equals: 'is',
  contains: 'contains',
  prefix: 'starts',
  suffix: 'ends',
} as const;

/** How a value has to be in the field, and its text without the marks of the rule language. */
function asked(
  value: Exclude<RuleScalar, null>,
  plan: ModifierPlan,
  keyword: boolean,
): { kind: ReasonKind; wanted: string | null } {
  const text = String(value);
  let tokens = parseSigmaString(text);
  for (const transform of plan.transforms) {
    if (transform === 'contains') tokens = wrapContains(tokens);
    else if (transform === 'startswith') tokens = wrapEnd(tokens);
    else if (transform === 'endswith') tokens = wrapStart(tokens);
  }
  tokens = normalizeTokens(keyword ? wrapContains(tokens) : tokens);
  if (tokens.length === 0) return { kind: 'absent', wanted: null };
  if (tokens.every((token) => token.kind === 'any')) return { kind: 'exists', wanted: null };
  const simple = literalShape(tokens);
  return simple === null
    ? { kind: 'pattern', wanted: text }
    : { kind: SHAPE_KINDS[simple.shape], wanted: simple.literal };
}

function encodingOf({ transforms }: ModifierPlan): MatchReason['encoding'] {
  if (transforms.some((name) => name.startsWith('base64'))) return 'base64';
  if (transforms.some((name) => name === 'wide' || name.startsWith('utf16'))) return 'utf16';
  return null;
}

/** What the event says in a field, and the same in lower case, as rules compare it. */
interface Said {
  readonly text: string;
  /** Null for the few letters that change length in lower case: their places would be others. */
  readonly folded: string | null;
}

function saidOf(text: string | undefined): Said | null {
  if (text === undefined) return null;
  const folded = text.toLowerCase();
  return { text, folded: folded.length === text.length ? folded : null };
}

/** Where in the text a value is, in any of the forms its modifiers give it; null when it is not. */
function placesOf(
  value: Exclude<RuleScalar, null>,
  plan: ModifierPlan,
  keyword: boolean,
  { text, folded }: Said,
): readonly Span[] | null {
  for (const { tokens, cased } of variantsOf(value, plan, keyword)) {
    const spans = cased
      ? locatePattern(tokens, text)
      : folded === null
        ? null
        : locatePattern(lowerTokens(tokens), folded);
    if (spans !== null) return spans;
  }
  return null;
}

/**
 * The values of an item that the event has. With several, the engine only says that one of
 * them is there, or that all are. It decides here too, about each value on its own; but some
 * rules list thousands of hashes, so it is not asked about those that are nowhere in the text.
 */
function matchedValues(
  item: RuleItem,
  plan: ModifierPlan,
  view: EventView,
  said: Said | null,
): RuleScalar[] {
  const each = item.modifiers.filter((name) => name !== 'all');
  const skips = (value: RuleScalar) =>
    plan.type === 'string' &&
    value !== null &&
    said !== null &&
    said.folded !== null &&
    placesOf(value, plan, item.field === null, said) === null;
  return toValueList(item.value).filter(
    (value) => !skips(value) && compileDetectionItem(item.field, each, value).test(view),
  );
}

/**
 * For a rule that takes `/s` for `-s` (`windash`), the one that the event has: what it asks for
 * and what is marked in the event would not look the same otherwise.
 */
function withDashesOf(
  wanted: string,
  plan: ModifierPlan,
  text: string,
  spans: readonly Span[],
): string {
  const [span] = spans;
  if (!plan.transforms.includes('windash') || spans.length !== 1 || span === undefined)
    return wanted;
  if (span[1] - span[0] !== wanted.length) return wanted;
  const isDash = (char: string) => WINDASH_CHARS.includes(char);
  let out = '';
  for (let i = 0; i < wanted.length; i += 1) {
    const asked = wanted.charAt(i);
    const there = text.charAt(span[0] + i);
    out += isDash(asked) && isDash(there) ? there : asked;
  }
  return out;
}

function stringReasons(
  item: RuleItem,
  plan: ModifierPlan,
  matched: readonly RuleScalar[],
  said: Said | null,
  from: string[],
  read: boolean,
): MatchReason[] {
  const byKind = new Map<ReasonKind, { wanted: string[]; spans: Span[] }>();
  for (const value of matched) {
    const { kind, wanted } =
      value === null
        ? { kind: 'absent' as const, wanted: null }
        : asked(value, plan, item.field === null);
    const group = byKind.get(kind) ?? { wanted: [], spans: [] };
    byKind.set(kind, group);
    if (value === null || wanted === null || group.wanted.length >= MAX_WANTED) continue;
    const spans = said === null ? null : placesOf(value, plan, item.field === null, said);
    group.wanted.push(
      said === null || spans === null ? wanted : withDashesOf(wanted, plan, said.text, spans),
    );
    group.spans.push(...(spans ?? []));
  }
  return [...byKind].map(([kind, { wanted, spans }]) => ({
    field: item.field,
    from,
    kind,
    wanted,
    encoding: wanted.length === 0 ? null : encodingOf(plan),
    said: said === null || said.text === '' ? null : excerpt(said.text, spans),
    read,
  }));
}

// ---- the parts of a rule ------------------------------------------------------------------------

/** The event with only what an item is about. */
interface Seen {
  readonly view: EventView;
  /** The log does not have it as such: it is an address as the server reads it (S75). */
  readonly read: boolean;
}

/**
 * Of the parts of a line, the one that has what the item looks for: first what the log has, and
 * then the ways of reading it. All of them when it takes more than one.
 *
 * What the log has is the line as it is stored. A rule looks in the line as it says things, which
 * is another text for a line of JSON, without its escapes, and for an entry of the journal, with
 * its program in front (S76): that one is a reading too, and until the review of 0.4.4 it was
 * shown as the line of the log (R08).
 */
function seenInLine({ test }: RuleItem, event: EventView): Seen {
  const { line, stored, read, said } = event.lineParts();
  if (stored === null && read.length === 0 && said.length === 0)
    return { view: event, read: false };
  const only = (text: string) => event.withLine(text);
  const inLog = [stored ?? line, ...said];
  const written = inLog.map(only).find(test);
  if (written !== undefined) return { view: written, read: false };
  const reading = [...(stored === null ? [] : [line]), ...read].map(only).find(test);
  if (reading !== undefined) return { view: reading, read: true };
  return { view: event, read: !test(only(inLog.join('\n'))) };
}

/** The one of the values of a field that the item is about, and the one that the log has first. */
function seenIn(item: RuleItem, event: EventView): Seen {
  const { field, test } = item;
  if (field === null) return seenInLine(item, event);
  const those = event.each(fieldSlot(field), field)?.filter(test) ?? [];
  const address = event.reading(field)?.address;
  const [first] = those;
  if (first === undefined || address === undefined) return { view: first ?? event, read: false };
  const written = [address.paths[0], address.queries[0], address.wholes[0]].flatMap((text) =>
    text === undefined ? [] : [valueText(text)],
  );
  const ways = new Set([...address.paths, ...address.queries, ...address.wholes].map(valueText));
  const isReading = (view: EventView): boolean => {
    const text = view.text(field);
    return text !== undefined && ways.has(text) && !written.includes(text);
  };
  const own = those.find((view) => !isReading(view));
  return own === undefined ? { view: first, read: true } : { view: own, read: false };
}

/** Before the number that a part of a date is compared with. */
const SIGNS: Readonly<Record<string, string>> = { lt: '< ', lte: '≤ ', gt: '> ', gte: '≥ ' };
/** Where the value of another field is in this one. */
const IN_FIELD: Readonly<Record<string, ReasonKind>> = {
  contains: 'contains-field',
  startswith: 'starts-field',
  endswith: 'ends-field',
};

function reasonsOf(item: RuleItem, event: EventView): MatchReason[] {
  const plan = planModifiers(item.modifiers);
  const { view, read } = seenIn(item, event);
  const text = item.field === null ? view.message : view.text(item.field);
  const reading = item.field === null ? null : event.reading(item.field);
  const from = [...(reading?.from ?? [])];
  const said = saidOf(text);
  const reason = (
    kind: ReasonKind,
    values: readonly unknown[],
    spans: readonly Span[],
  ): MatchReason[] => [
    {
      field: item.field,
      from,
      kind,
      wanted: values.slice(0, MAX_WANTED).map(String),
      encoding: null,
      said: text === undefined || text === '' ? null : excerpt(text, spans),
      read,
    },
  ];
  if (plan.negated) return reason('not', toValueList(item.value), []);
  if (reading?.countsAs === true && text !== String(reading.values[0])) {
    // What the event says is the first of its values, and the rule took it for another.
    const own = excerpt(String(reading.values[0]), []);
    const wanted = text === undefined ? [] : [text];
    const kind = 'counts-as';
    return [{ field: item.field, from: [], kind, wanted, encoding: null, said: own, read: false }];
  }
  const matched = matchedValues(item, plan, view, said);
  if (plan.type === 'string') return stringReasons(item, plan, matched, said, from, read);

  const whole: Span[] = [[0, text?.length ?? 0]];
  switch (plan.type) {
    case 'exists':
      return reason(matched[0] === true ? 'exists' : 'absent', [], []);
    case 're':
      return reason(
        'regex',
        matched,
        matched.slice(0, MAX_WANTED).flatMap((pattern) => {
          const span = compileRegex(String(pattern), plan.regexFlags).find(text ?? '');
          return span === null ? [] : [span];
        }),
      );
    case 'cidr':
      return reason('network', matched, whole);
    case 'fieldref':
      return reason(IN_FIELD[plan.transforms[0] ?? ''] ?? 'same', matched, whole);
    case 'time': {
      const sign = SIGNS[plan.numericOperator ?? ''] ?? '';
      const asked = matched.map((value) => `${sign}${String(value)}`);
      return reason(plan.timeUnit ?? 'hour', asked, whole);
    }
    case 'numeric':
      return reason((plan.numericOperator ?? 'gte') as ReasonKind, matched, whole);
  }
}

/**
 * The selections that make a condition come out as it did, and whether any is left out of
 * it: under a `not`, what is there counts for nothing and what is not there is an exception.
 */
function walk(
  node: ConditionNode,
  results: ReadonlyMap<string, boolean>,
  outcome: boolean,
  found: { needed: Set<string>; exceptions: boolean },
): void {
  switch (node.op) {
    case 'ref':
      if (outcome) found.needed.add(node.name);
      else found.exceptions = true;
      return;
    case 'not':
      walk(node.arg, results, !outcome, found);
      return;
    case 'and':
    case 'or': {
      // Every part of an `and` that holds is needed; of an `or`, those that hold are enough.
      const all = (node.op === 'and') === outcome;
      for (const arg of node.args) {
        if (all || evaluate(arg, results) === outcome) walk(arg, results, outcome, found);
      }
    }
  }
}

/** The first of its alternatives that matches; null when none does. */
function hitOf(selection: RuleSelection, view: EventView): readonly RuleItem[] | null {
  return selection.alternatives.find((items) => items.every((item) => item.test(view))) ?? null;
}

/** Null when the detection, taken apart by `ruleParts`, does not match the event. */
export function whyMatched(
  { tree, selections }: RuleParts,
  event: MatchableEvent,
): MatchWhy | null {
  const view = new EventView(event);
  const hits = new Map(selections.map((selection) => [selection.name, hitOf(selection, view)]));
  const results = new Map([...hits].map(([name, hit]) => [name, hit !== null]));
  if (!evaluate(tree, results)) return null;

  const found = { needed: new Set<string>(), exceptions: false };
  walk(tree, results, true, found);
  const reasons = new Map<string, MatchReason>();
  // In the order of the rule, which is how its author thought of it.
  for (const [name, hit] of hits) {
    if (hit === null || !found.needed.has(name)) continue;
    for (const reason of hit.flatMap((item) => reasonsOf(item, view))) {
      reasons.set(JSON.stringify([reason.field, reason.kind, reason.wanted]), reason);
    }
  }
  return { reasons: [...reasons.values()], exceptions: found.exceptions };
}

// ---- alerts ----------------------------------------------------------------------------------------

function detectionOf({ source }: RuleRecord): Record<string, unknown> | null {
  const parsed = parseRuleYaml(source);
  if ('error' in parsed || !isPlainObject(parsed.doc)) return null;
  const { detection } = parsed.doc;
  return isPlainObject(detection) ? detection : null;
}

function correlationWhy(
  rule: CompiledCorrelation,
  titleOf: (id: string) => string | undefined,
  last: MatchableEvent | undefined,
): AlertWhy {
  const view = last === undefined ? null : new EventView(last);
  /** The value of a field that is the same one in the events of every rule. */
  const valueOf = (field: string, i: number): string | null => {
    const names = new Set([...rule.fieldsOf.values()].map(({ groupBy }) => groupBy[i]));
    const [name = field] = names;
    return names.size > 1 ? null : (view?.text(name) ?? null);
  };
  return {
    type: 'correlation',
    counts: rule.type,
    limits: LIMITS.flatMap((is) => {
      const number = rule.limits[is];
      return number === undefined ? [] : [{ is, number }];
    }),
    percentile: rule.percentile,
    valueField: rule.valueFields.length === 0 ? null : rule.valueFields.join(' + '),
    withinMs: rule.timespanMs,
    silence: rule.decidedBy === 'silence',
    same: rule.groupBy.map((field, i) => ({ field, value: valueOf(field, i) })),
    rules: rule.refs.flatMap((id) => {
      const title = titleOf(id);
      return title === undefined ? [] : [{ id, title }];
    }),
  };
}

/**
 * Why a rule raised an alert, about its newest event that the rule matches; null when it
 * matches none of them any more, because the rule changed since.
 */
export function whyAlert(
  record: RuleRecord,
  /** Oldest first, as the alert has them. */
  events: ReadonlyArray<MatchableEvent & { readonly id: string }>,
  titleOf: (id: string) => string | undefined,
): AlertWhy | null {
  const { compiled } = record;
  if (compiled === null) return null;
  if (compiled.kind === 'correlation') return correlationWhy(compiled, titleOf, events.at(-1));
  const detection = detectionOf(record);
  if (detection === null) return null;
  try {
    const parts = ruleParts(detection);
    for (const event of events.toReversed()) {
      const why = whyMatched(parts, event);
      if (why !== null) return { type: 'sigma', eventId: event.id, ...why };
    }
  } catch (err) {
    if (!(err instanceof UnsupportedRuleError)) throw err;
  }
  return null;
}
