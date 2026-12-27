/**
 * Build the rule set: parse each rule file, extract `RuleMeta`, compile Sigma rules,
 * resolve and order correlation rules, mark building blocks and index rules by
 * logsource. The rules of the repository are read once, at start-up; the ones that are written
 * in the dashboard are added to those each time that one changes (`addRules`, S30). A rule set
 * is never changed: another takes its place.
 *
 * Files that are not rules at all (invalid YAML, no title, id or level, duplicate id) are
 * load errors. Rules that are valid but use unsupported constructs stay in `rules` with
 * `supported: false` and a machine-readable `unsupportedReason` (ARCHITECTURE §5.5).
 */
import type { AttackIndex, RuleMeta } from '@centinela/shared';
import { parseAllDocuments } from 'yaml';
import { UnsupportedRuleError } from '../errors.js';
import { parseCorrelationSettings } from '../correlation/settings.js';
import { createLogsourceRouter, type LogsourceRouter } from '../routing.js';
import { compileDetection, createCompileCache, type CompileCache } from '../sigma/compile.js';
import type {
  CompiledCorrelation,
  CompiledRule,
  CompiledSigmaRule,
  CorrelationSettings,
  MatchFields,
} from '../types.js';
import { LiteralIndex } from '../sigma/literal-index.js';
import type { RuleSource } from './loader.js';
import { MAX_YAML_VALUES, valuesIn } from './expanded.js';
import { alertRuleInfo, buildRuleMeta } from './meta.js';
import { describeIssue, ruleHeaderSchema, type RuleHeader } from './schema.js';
import { RULE_YAML } from './yaml.js';

export interface RuleRecord {
  readonly meta: RuleMeta;
  /** The YAML text of the rule file. */
  readonly source: string;
  /** The compiled rule, when supported. */
  compiled: CompiledRule | null;
}

export interface LoadError {
  /** Repository-relative path. */
  path: string;
  reason: string;
}

export interface RuleSet {
  /** Every rule, supported or not, in path order. */
  readonly rules: readonly RuleRecord[];
  /** Files that could not be read as rules. */
  readonly errors: readonly LoadError[];
  /** Supported Sigma rules in path order. */
  readonly sigma: readonly CompiledSigmaRule[];
  /** Supported correlation rules in dependency order (inner rules first). */
  readonly correlations: readonly CompiledCorrelation[];
  readonly router: LogsourceRouter<CompiledSigmaRule>;
  /** Size of `EventView.memo` for this rule set's shared predicates. */
  readonly memoSlots: number;
  /** Simple literal patterns of every Sigma rule (see `sigma/literal-index.ts`). */
  readonly literals: LiteralIndex;
  /** Rule by id (case-insensitive). */
  rule(id: string): RuleRecord | undefined;
  /** Rule by its name or its id, as a correlation refers to it. */
  named(ref: string): RuleRecord | undefined;
  /** What it was built with, for the rules that are added. */
  readonly options: RuleSetOptions;
}

export interface RuleSetOptions {
  sigmaCommit: string | null;
  attack: AttackIndex;
}

type ParsedYaml = { doc: unknown; multiDocument: boolean } | { error: string };

function firstLine(text: string): string {
  return text.split('\n')[0] ?? text;
}

/** One YAML document per file, unique keys (ARCHITECTURE §5.1). */
export function parseRuleYaml(text: string): ParsedYaml {
  const docs = parseAllDocuments(text, RULE_YAML);
  if (!Array.isArray(docs) || docs.length === 0) return { error: 'yaml:empty' };
  for (const doc of docs) {
    const [error] = doc.errors;
    if (error) {
      const code = error.code === 'DUPLICATE_KEY' ? 'yaml:duplicate-key' : 'yaml:invalid';
      return { error: `${code} (${firstLine(error.message)})` };
    }
  }
  const first = docs[0];
  if (!first) return { error: 'yaml:empty' };
  if (valuesIn(first) > MAX_YAML_VALUES) return { error: 'yaml:too-many-values' };
  return { doc: first.toJS({ maxAliasCount: 100 }) as unknown, multiDocument: docs.length > 1 };
}

interface Pending {
  record: RuleRecord;
  header: RuleHeader;
  /** Reason found before compiling (status, multi-document file, duplicate name). */
  reason: string | null;
}

function markUnsupported(record: RuleRecord, reason: string): void {
  record.meta.supported = false;
  record.meta.unsupportedReason = reason;
  record.compiled = null;
}

function reasonOf(error: unknown): string {
  if (error instanceof UnsupportedRuleError) return error.reason;
  throw error;
}

/** The rules by what others can call them. */
class Names {
  private readonly byId = new Map<string, RuleRecord>();
  private readonly byName = new Map<string, RuleRecord>();

  add(record: RuleRecord): void {
    this.byId.set(record.meta.id.toLowerCase(), record);
    const { name } = record.meta;
    if (name !== null && !this.byName.has(name)) this.byName.set(name, record);
  }

  id(id: string): RuleRecord | undefined {
    return this.byId.get(id.toLowerCase());
  }

  name(name: string): RuleRecord | undefined {
    return this.byName.get(name);
  }

  /** An id first, as pySigma: a rule that is called as the id of another does not take its place. */
  find(ref: string): RuleRecord | undefined {
    return this.id(ref) ?? this.name(ref);
  }
}

/** Read a text as a rule, before anything is known of the others. */
function readRule(source: RuleSource, options: RuleSetOptions): Pending | { error: string } {
  if (source.error !== undefined) return { error: source.error };
  const parsed = parseRuleYaml(source.text);
  if ('error' in parsed) return parsed;
  const header = ruleHeaderSchema.safeParse(parsed.doc);
  if (!header.success) return { error: `schema (${describeIssue(header.error)})` };
  const meta = buildRuleMeta(header.data, {
    relPath: source.relPath,
    sigmaCommit: options.sigmaCommit,
    attack: options.attack,
  });
  const status = meta.status?.toLowerCase();
  let reason: string | null = null;
  if (status === 'deprecated' || status === 'unsupported') reason = `status:${status}`;
  else if (parsed.multiDocument) reason = 'yaml:multi-document';
  return { record: { meta, source: source.text, compiled: null }, header: header.data, reason };
}

/** Read each text as a rule, with a name and an id that no other has. */
function readRules(
  sources: readonly RuleSource[],
  options: RuleSetOptions,
  names: Names,
  errors: LoadError[],
): Pending[] {
  return sources.flatMap((source) => {
    const path = `rules/${source.relPath}`;
    const read = readRule(source, options);
    if ('error' in read) {
      errors.push({ path, reason: read.error });
      return [];
    }
    const existing = names.id(read.record.meta.id);
    if (existing) {
      errors.push({ path, reason: duplicateId(existing.meta) });
      return [];
    }
    enter(read, names);
    return [read];
  });
}

const duplicateId = ({ id, path }: RuleMeta) => `rule:duplicate-id (${id} is ${path})`;

/** The first rule with a name has it. */
function enter(entry: Pending, names: Names): void {
  const { name } = entry.record.meta;
  const named = name === null ? undefined : names.name(name);
  if (named) entry.reason ??= `rule:duplicate-name (${name} is ${named.meta.path})`;
  names.add(entry.record);
}

/** What is known of every rule but how the correlations fit together. */
interface Parts {
  readonly records: readonly RuleRecord[];
  readonly errors: readonly LoadError[];
  readonly names: Names;
  readonly sigma: readonly CompiledSigmaRule[];
  readonly correlations: readonly Pending[];
  readonly memoSlots: number;
  readonly literals: LiteralIndex;
}

function assemble(parts: Parts, options: RuleSetOptions): RuleSet {
  const { records, errors, names, sigma, memoSlots, literals } = parts;
  const correlations = compileCorrelations(parts.correlations, (ref) => names.find(ref));
  wireConsumers(correlations, (id) => names.id(id)?.compiled ?? null);
  for (const rule of sigma) {
    // One that is written here only counts while it is on, which the engine knows (S30).
    const consumers = rule.consumers.filter(({ meta }) => meta.origin !== 'own');
    rule.meta.buildingBlock =
      consumers.length > 0 && consumers.every((consumer) => !consumer.generate);
  }
  return {
    rules: records,
    errors,
    sigma,
    correlations,
    router: createLogsourceRouter(sigma.map((rule) => ({ logsource: rule.logsource, rule }))),
    memoSlots,
    literals,
    rule: (id) => names.id(id),
    named: (ref) => names.find(ref),
    options,
  };
}

const isCorrelation = ({ record }: Pending) => record.meta.type === 'correlation';

export function buildRuleSet(sources: readonly RuleSource[], options: RuleSetOptions): RuleSet {
  const errors: LoadError[] = [];
  const names = new Names();
  const pending = readRules(sources, options, names, errors);
  const cache = createCompileCache();
  const sigma = compileSigmaRules(pending, cache);
  const parts: Parts = {
    records: pending.map(({ record }) => record),
    errors,
    names,
    sigma,
    correlations: pending.filter(isCorrelation),
    memoSlots: cache.slots,
    literals: cache.literals,
  };
  return assemble(parts, options);
}

/** The same Sigma rule, that no correlation refers to yet. */
function copyOf(old: RuleMeta, source: string, compiled: CompiledRule | null): RuleRecord {
  const meta = { ...old };
  return {
    meta,
    source,
    compiled: compiled?.kind === 'sigma' ? { ...compiled, meta, consumers: [] } : null,
  };
}

/**
 * A rule set with some rules more, in the time that it takes to compile those: reading the three
 * thousand of the repository again takes two seconds. It is what `buildRuleSet` would give with
 * all of them. `base` is left as it was, its index of literals too: those of the rules that are
 * added go in one of their own, which is gone with them.
 *
 * An update can bring a rule with the id of one that somebody had already added here. What was
 * running goes on, and the new one is left out.
 */
export function addRules(base: RuleSet, sources: readonly RuleSource[]): RuleSet {
  if (sources.length === 0) return base;
  const { options } = base;
  const literals = new LiteralIndex(base.literals);
  const errors = [...base.errors];
  const ids = new Names();
  const added = readRules(sources, options, ids, errors);

  const names = new Names();
  const correlations: Pending[] = [];
  const records = base.rules.flatMap(({ meta, source, compiled }): RuleRecord[] => {
    const own = ids.id(meta.id);
    if (own !== undefined) {
      errors.push({ path: meta.path, reason: duplicateId(own.meta) });
      return [];
    }
    if (meta.type === 'correlation') {
      const relPath = meta.path.replace(/^rules\//, '');
      const read = readRules([{ relPath, text: source }], options, names, errors);
      correlations.push(...read);
      return read.map(({ record }) => record);
    }
    const copy = copyOf(meta, source, compiled);
    names.add(copy);
    return [copy];
  });
  for (const entry of added) enter(entry, names);

  // Predicates of its own, in the slots of those that were added before and are no more.
  const cache = createCompileCache({ slots: base.memoSlots, literals });
  const compiled = compileSigmaRules(added, cache);
  const parts: Parts = {
    records: [...records, ...added.map(({ record }) => record)],
    errors,
    names,
    sigma: [
      ...records.flatMap(({ compiled }) => (compiled?.kind === 'sigma' ? [compiled] : [])),
      ...compiled,
    ],
    correlations: [...correlations, ...added.filter(isCorrelation)],
    memoSlots: cache.slots,
    literals,
  };
  return assemble(parts, options);
}

function compileSigmaRules(pending: readonly Pending[], cache: CompileCache): CompiledSigmaRule[] {
  const compiled: CompiledSigmaRule[] = [];
  for (const { record, header, reason } of pending) {
    if (record.meta.type !== 'sigma') continue;
    if (reason !== null) {
      markUnsupported(record, reason);
      continue;
    }
    const logsource = record.meta.logsource;
    if (logsource === null) {
      markUnsupported(record, 'rule:missing-logsource');
      continue;
    }
    if (header.detection === undefined) {
      markUnsupported(record, 'rule:missing-detection');
      continue;
    }
    try {
      const rule: CompiledSigmaRule = {
        kind: 'sigma',
        meta: record.meta,
        info: alertRuleInfo(record.meta),
        logsource,
        detection: compileDetection(header.detection, cache),
        consumers: [],
      };
      record.compiled = rule;
      compiled.push(rule);
    } catch (error) {
      markUnsupported(record, reasonOf(error));
    }
  }
  return compiled;
}

/**
 * What the matches of each rule call what a correlation asks for (§6). An alias has another
 * name in the events of each one, and it has to say it for all of them: a rule whose name is
 * misspelled there would never take part, and nobody would know.
 */
function fieldsByRule(
  { groupBy, valueFields, aliases }: CorrelationSettings,
  targets: ReadonlyArray<{ ref: string; id: string }>,
  idOf: (ref: string) => string | undefined,
): Map<string, MatchFields> {
  const wrong = (detail: string) => new UnsupportedRuleError('correlation:aliases', detail);
  const known = new Set(targets.map(({ id }) => id));
  const byAlias = new Map(
    [...aliases].map(([alias, fields]) => {
      if (!groupBy.includes(alias) && !valueFields.includes(alias)) throw wrong(`${alias} unused`);
      const byRule = [...fields].map(([ref, field]): [string, string] => {
        const id = idOf(ref);
        if (id === undefined || !known.has(id)) throw wrong(`${alias} names ${ref}`);
        return [id, field];
      });
      return [alias, new Map(byRule)];
    }),
  );
  return new Map(
    targets.map(({ ref, id }) => {
      const own = (field: string): string => {
        const name = byAlias.has(field) ? byAlias.get(field)?.get(id) : field;
        if (name === undefined) throw wrong(`${field} lacks ${ref}`);
        return name;
      };
      return [id, { groupBy: groupBy.map(own), values: valueFields.map(own) }];
    }),
  );
}

/**
 * Resolve references and compile correlations depth-first, so a correlation is compiled
 * after the correlations it chains on. Unknown references, references to unsupported
 * rules, cycles and incompatible `group-by` make a correlation unsupported.
 */
function compileCorrelations(
  pending: readonly Pending[],
  resolve: (ref: string) => RuleRecord | undefined,
): CompiledCorrelation[] {
  const ordered: CompiledCorrelation[] = [];
  const byRecord = new Map(pending.map((p) => [p.record, p]));
  const done = new Set<RuleRecord>();
  const stack: RuleRecord[] = [];
  const inCycle = new Set<RuleRecord>();

  function compileOne(entry: Pending): void {
    const { record, header } = entry;
    if (entry.reason !== null) throw new UnsupportedRuleError(entry.reason);
    const settings: CorrelationSettings = parseCorrelationSettings(
      header.correlation,
      header.generate,
    );
    const targets = settings.ruleRefs.map((ref) => {
      const target = resolve(ref);
      if (!target) throw new UnsupportedRuleError('correlation:unknown-reference', ref);
      return { ref, target };
    });
    for (const { ref, target } of targets) {
      if (target.meta.type === 'correlation') visit(target);
      if (inCycle.has(record)) throw new UnsupportedRuleError('correlation:cycle', ref);
      if (!target.meta.supported) {
        throw new UnsupportedRuleError('correlation:unsupported-reference', ref);
      }
    }
    const fieldsOf = fieldsByRule(
      settings,
      targets.map(({ ref, target }) => ({ ref, id: target.meta.id })),
      (ref) => resolve(ref)?.meta.id,
    );
    for (const { ref, target } of targets) {
      if (target.compiled?.kind !== 'correlation') continue;
      // A firing of an inner correlation only says the values of its group.
      const inner = target.compiled.groupBy;
      const { groupBy, values } = fieldsOf.get(target.meta.id) ?? { groupBy: [], values: [] };
      const missing = [...groupBy, ...values].filter((field) => !inner.includes(field));
      if (missing.length > 0) {
        throw new UnsupportedRuleError('correlation:group-by', `${ref} lacks ${missing.join(', ')}`);
      }
    }
    const { ruleRefs: _refs, aliases: _aliases, ...rest } = settings;
    const compiled: CompiledCorrelation = {
      ...rest,
      kind: 'correlation',
      meta: record.meta,
      info: alertRuleInfo(record.meta),
      refs: targets.map(({ target }) => target.meta.id),
      fieldsOf,
      consumers: [],
      order: ordered.length,
    };
    record.compiled = compiled;
    ordered.push(compiled);
  }

  function visit(record: RuleRecord): void {
    if (done.has(record)) return;
    const position = stack.indexOf(record);
    if (position !== -1) {
      for (const member of stack.slice(position)) inCycle.add(member);
      return;
    }
    const entry = byRecord.get(record);
    if (!entry) return;
    stack.push(record);
    try {
      compileOne(entry);
    } catch (error) {
      markUnsupported(record, reasonOf(error));
    }
    stack.pop();
    done.add(record);
  }

  for (const entry of pending) {
    if (entry.record.meta.type === 'correlation') visit(entry.record);
  }
  return ordered;
}

function wireConsumers(
  correlations: readonly CompiledCorrelation[],
  compiledById: (id: string) => CompiledRule | null,
): void {
  for (const correlation of correlations) {
    for (const id of new Set(correlation.refs)) {
      compiledById(id)?.consumers.push(correlation);
    }
  }
}
