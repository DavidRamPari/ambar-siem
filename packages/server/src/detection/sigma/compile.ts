/**
 * Compile a Sigma `detection` block (ARCHITECTURE §5.3–§5.4) into a predicate:
 *
 * - a map is the AND of its detection items;
 * - a list of maps is the OR of the maps;
 * - a list of plain values (or a single value) is a keyword search on `message`;
 * - `condition` combines the search identifiers; a list of conditions is their OR.
 *
 * With a `CompileCache` (one per rule set):
 *
 * - identical selections and detection items across rules are compiled once and
 *   evaluated at most once per event (each gets a slot in `EventView.memo`);
 * - simple literal patterns go to the rule set's `LiteralIndex`;
 * - every predicate carries `requires`: literal ids of which at least one must match for
 *   the predicate to be true (`requirement.ts`; NOT, and an item of which nothing can be
 *   told, give none). The engine skips a rule whose required literals did not match
 *   (`prefilter.ts`).
 */
import { UnsupportedRuleError } from '../errors.js';
import { MEMO_FALSE, MEMO_TRUE, MEMO_UNKNOWN, type EventView } from '../event-view.js';
import { compileCondition, parseCondition, type ConditionNode } from './condition.js';
import { LiteralIndex } from './literal-index.js';
import {
  compileDetectionItem,
  saidByAll,
  saidByAny,
  saidByItem,
  splitDetectionKey,
  type Said,
} from './modifiers.js';
import { requireAll, requireAny, type Requirement } from './requirement.js';

export type ViewPredicate = (view: EventView) => boolean;

interface Compiled {
  test: ViewPredicate;
  requires: Requirement;
}

export interface CompiledDetection {
  matches: ViewPredicate;
  /** Literal ids of which at least one must match for the rule to match; null if unknown. */
  requires: Requirement;
  /** Search identifiers in declaration order. */
  identifiers: readonly string[];
  /** The fields that it asks for, each once, as they are written. */
  fields: readonly string[];
  /** Result of each search identifier for an event (used to explain golden-test failures). */
  explain(view: EventView): Array<{ name: string; matched: boolean }>;
}

/**
 * Shared state of a rule set's compilation: memoized predicates (`slots` is the size
 * `EventView.memo` needs) and the index of simple literal patterns.
 */
export interface CompileCache {
  slots: number;
  readonly predicates: Map<string, Compiled>;
  readonly literals: LiteralIndex;
}

/** `from` is what other rules took already, for the ones that are added to those. */
export function createCompileCache(
  from: Pick<CompileCache, 'slots' | 'literals'> = { slots: 0, literals: new LiteralIndex() },
): CompileCache {
  return { ...from, predicates: new Map() };
}

function memoized(
  cache: CompileCache | undefined,
  key: () => string,
  build: () => Compiled,
): Compiled {
  if (cache === undefined) return build();
  const id = key();
  const existing = cache.predicates.get(id);
  if (existing) return existing;
  const inner = build();
  const slot = cache.slots;
  cache.slots += 1;
  const test: ViewPredicate = (view) => {
    const memo = view.memo;
    if (memo === null || slot >= memo.length) return inner.test(view);
    const state = memo[slot];
    if (state !== MEMO_UNKNOWN) return state === MEMO_TRUE;
    const result = inner.test(view);
    memo[slot] = result ? MEMO_TRUE : MEMO_FALSE;
    return result;
  };
  const compiled = { test, requires: inner.requires };
  cache.predicates.set(id, compiled);
  return compiled;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isScalar(value: unknown): boolean {
  return (
    value === null ||
    typeof value === 'string' ||
    typeof value === 'number' ||
    typeof value === 'boolean'
  );
}

function all(parts: Compiled[], cache: CompileCache | undefined): Compiled {
  if (parts.length === 1 && parts[0]) return parts[0];
  const tests = parts.map((p) => p.test);
  return {
    test: (view) => {
      for (let i = 0; i < tests.length; i += 1) if (!tests[i]?.(view)) return false;
      return true;
    },
    requires: requireAll(
      parts.map((p) => p.requires),
      cache?.literals,
    ),
  };
}

function any(parts: Compiled[]): Compiled {
  if (parts.length === 1 && parts[0]) return parts[0];
  const tests = parts.map((p) => p.test);
  return {
    test: (view) => {
      for (let i = 0; i < tests.length; i += 1) if (tests[i]?.(view)) return true;
      return false;
    },
    requires: requireAny(parts.map((p) => p.requires)),
  };
}

function compileItem(
  field: string | null,
  modifiers: string[],
  value: unknown,
  cache: CompileCache | undefined,
): Compiled {
  return memoized(
    cache,
    () => `item:${JSON.stringify([field, modifiers, value])}`,
    () => {
      const item = compileDetectionItem(field, modifiers, value, cache?.literals);
      return { test: (view) => item.test(view), requires: item.requires };
    },
  );
}

/** The fields whose `null` does not take the empty text (`nullApartIn`), in lower case. */
export type NullApart = ReadonlySet<string>;

/** What `null` asks of a field of those; undefined when it is another item. */
export function absentTest(key: string, value: unknown, apart: NullApart) {
  if (value !== null || !apart.has(key.toLowerCase())) return undefined;
  return (view: EventView) => !view.has(key);
}

function compileMap(
  map: Record<string, unknown>,
  cache: CompileCache | undefined,
  apart: NullApart,
): Compiled {
  const entries = Object.entries(map);
  if (entries.length === 0) throw new UnsupportedRuleError('detection:empty-selection');
  return all(
    entries.map(([key, value]) => {
      const absent = absentTest(key, value, apart);
      if (absent !== undefined) return { test: absent, requires: null };
      const { field, modifiers } = splitDetectionKey(key);
      return compileItem(field, modifiers, value, cache);
    }),
    cache,
  );
}

function compileSelection(
  value: unknown,
  cache: CompileCache | undefined,
  apart: NullApart,
): Compiled {
  return memoized(
    cache,
    () =>
      `selection ${apart.size === 0 ? '' : JSON.stringify([...apart])}:${JSON.stringify(value)}`,
    () => compileSelectionUncached(value, cache, apart),
  );
}

function compileSelectionUncached(
  value: unknown,
  cache: CompileCache | undefined,
  apart: NullApart,
): Compiled {
  if (isPlainObject(value)) return compileMap(value, cache, apart);
  if (Array.isArray(value)) {
    const list = value as unknown[];
    if (list.length === 0) throw new UnsupportedRuleError('detection:empty-selection');
    const keywords = list.filter(isScalar);
    const maps = list.filter(isPlainObject);
    if (keywords.length + maps.length !== list.length) {
      throw new UnsupportedRuleError('detection:invalid-selection', 'nested list');
    }
    const parts: Compiled[] = [];
    if (keywords.length > 0) parts.push(compileItem(null, [], keywords, cache));
    for (const map of maps) parts.push(compileMap(map, cache, apart));
    return any(parts);
  }
  if (typeof value === 'string' || typeof value === 'number') {
    return compileItem(null, [], value, cache);
  }
  throw new UnsupportedRuleError(
    'detection:invalid-selection',
    value === null ? 'null' : typeof value,
  );
}

function conditionRequirement(
  node: ConditionNode,
  selection: (name: string) => Requirement,
  literals: LiteralIndex | undefined,
): Requirement {
  const ofArgs = (args: readonly ConditionNode[]) =>
    args.map((arg) => conditionRequirement(arg, selection, literals));
  switch (node.op) {
    case 'ref':
      return selection(node.name);
    case 'not':
      return null;
    case 'and':
      return requireAll(ofArgs(node.args), literals);
    case 'or':
      return requireAny(ofArgs(node.args));
  }
}

/** The maps of a selection, which are what names fields. */
const mapsOf = (selection: unknown): Array<Record<string, unknown>> =>
  (Array.isArray(selection) ? (selection as unknown[]) : [selection]).filter(isPlainObject);

function fieldsOf(selections: readonly unknown[]): string[] {
  const keys = selections.flatMap(mapsOf).flatMap((map) => Object.keys(map));
  return [...new Set(keys.flatMap((key) => splitDetectionKey(key).field ?? []))];
}

/** Whether an item is `field: ''`, or has the empty text in its list. */
const asksForEmpty = (value: unknown): boolean =>
  value === '' || (Array.isArray(value) && (value as unknown[]).includes(''));

/**
 * The fields whose `null` and whose empty text are two things in this rule. `null` is a field that
 * is not there, and most of who write it mean one that says nothing, so it also takes the empty
 * text (S30b-05). But a rule that has both for one field tells them apart (S57).
 */
export function nullApartIn(detection: Record<string, unknown>): NullApart {
  const maps = Object.values(detection).flatMap(mapsOf);
  const fieldsWith = (holds: (value: unknown) => boolean) =>
    maps.flatMap((map) =>
      Object.keys(map)
        .filter((key) => holds(map[key]))
        .map((key) => key.toLowerCase()),
    );
  const empty = new Set(fieldsWith(asksForEmpty));
  return new Set(fieldsWith((value) => value === null).filter((field) => empty.has(field)));
}

export function compileDetection(
  detection: Record<string, unknown>,
  cache?: CompileCache,
): CompiledDetection {
  if (Object.hasOwn(detection, 'timeframe')) {
    throw new UnsupportedRuleError('detection:timeframe');
  }
  const rawCondition = detection['condition'];
  const conditions = Array.isArray(rawCondition) ? (rawCondition as unknown[]) : [rawCondition];
  const texts = conditions.filter((c): c is string => typeof c === 'string' && c.trim() !== '');
  if (texts.length === 0 || texts.length !== conditions.length) {
    throw new UnsupportedRuleError('condition:missing');
  }

  const identifiers = Object.keys(detection).filter((key) => key !== 'condition');
  const trees: ConditionNode[] = texts.map((text) => parseCondition(text, identifiers));
  const selections = new Map<string, Compiled>();
  const apart = nullApartIn(detection);
  for (const name of identifiers) {
    selections.set(name, compileSelection(detection[name], cache, apart));
  }

  const lookup = (name: string): Compiled => {
    const compiled = selections.get(name);
    if (!compiled) throw new UnsupportedRuleError('condition:unknown-identifier', name);
    return compiled;
  };
  const matches = any(
    trees.map((tree) => ({
      test: compileCondition(tree, (name) => lookup(name).test),
      requires: conditionRequirement(tree, (name) => lookup(name).requires, cache?.literals),
    })),
  );

  return {
    matches: matches.test,
    requires: matches.requires,
    identifiers,
    fields: fieldsOf(identifiers.map((name) => detection[name])),
    explain: (view) =>
      identifiers.map((name) => ({ name, matched: selections.get(name)?.test(view) ?? false })),
  };
}

// ---- what the events of a rule say -----------------------------------------------------

function saidByMap(map: Record<string, unknown>): Said | null {
  return saidByAll(
    Object.entries(map).map(([key, value]) => {
      const { field, modifiers } = splitDetectionKey(key);
      return saidByItem(field, modifiers, value);
    }),
  );
}

function saidBySelection(value: unknown): Said | null {
  if (isPlainObject(value)) return saidByMap(value);
  const list = Array.isArray(value) ? (value as unknown[]) : [value];
  const keywords = list.filter(isScalar);
  return saidByAny([
    ...(keywords.length > 0 ? [saidByItem(null, [], keywords)] : []),
    ...list.filter(isPlainObject).map(saidByMap),
  ]);
}

function saidByCondition(
  node: ConditionNode,
  selection: (name: string) => Said | null,
): Said | null {
  switch (node.op) {
    case 'ref':
      return selection(node.name);
    case 'not':
      return null;
    case 'and':
      return saidByAll(node.args.map((arg) => saidByCondition(arg, selection)));
    case 'or':
      return saidByAny(node.args.map((arg) => saidByCondition(arg, selection)));
  }
}

/**
 * What every event that matches a detection says; null when nothing can be told. For a rule
 * that compiles: this reads the same block and finds no fault in it.
 */
export function saidByDetection(detection: Record<string, unknown>): Said | null {
  const identifiers = Object.keys(detection).filter((key) => key !== 'condition');
  const selection = (name: string) => saidBySelection(detection[name]);
  const { condition } = detection;
  const texts = (Array.isArray(condition) ? condition : [condition]) as string[];
  return saidByAny(
    texts.map((text) => saidByCondition(parseCondition(text, identifiers), selection)),
  );
}
