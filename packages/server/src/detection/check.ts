/**
 * What is wrong with a rule that somebody writes (S30, ARCHITECTURE §5.12). Everything at once and
 * each thing with its line, where the loader of the engine stops at the first one and says it for a
 * programmer. The loader has the last word all the same: with nothing found here, the rule is
 * loaded as it would be among the others, and what it says is one more thing that is wrong.
 */
import {
  LEVELS,
  MAX_RULE_TITLE_LENGTH,
  type LogSource,
  type RuleProblem,
  type RuleProblemCode,
} from '@centinela/shared';
import { z } from 'zod';
import { feedsFor, givenLogsources } from '../parsers/given.js';
import { readText, type Path, type ReadText } from './check-text.js';
import { parseCorrelationSettings } from './correlation/settings.js';
import { UnsupportedRuleError } from './errors.js';
import { asciiLower, slotsApart } from './event-view.js';
import { lintRuleDocument } from './lint.js';
import { MAPPINGS } from './mapping.js';
import { logsourceKey } from './routing.js';
import { OWN_FOLDER } from './rules/meta.js';
import { buildRuleSet, type RuleRecord, type RuleSet } from './rules/ruleset.js';
import { parseCondition, type ConditionNode } from './sigma/condition.js';
import { hostileTexts } from './sigma/hostile.js';
import {
  compileDetectionItem,
  MODIFIERS,
  planModifiers,
  splitDetectionKey,
  toValueList,
} from './sigma/modifiers.js';
import { isPlainObject } from './sigma/parts.js';
import { memoryApart, TooMuchError } from './sigma/re2.js';
import { compileRegex, type CompiledRegex, type RegexFlags } from './sigma/regex.js';
import { suggest } from './suggest.js';
import { CORRELATION_TYPES } from './types.js';

export interface CheckContext {
  /** Every rule there is: those that this one can refer to, and whose id and name are taken. */
  readonly ruleSet: RuleSet;
  /** Of the rule that is being changed, which keeps it. */
  readonly id?: string | undefined;
  /** The fields that the last events of its logs have (`logsourceIn`). */
  readonly seen?: readonly string[] | undefined;
}

export interface CheckedRule {
  /** In the order of the text. */
  readonly problems: RuleProblem[];
  /** The rule and those that it refers to, on their own; null when it has an error. */
  readonly loaded: { readonly record: RuleRecord; readonly ruleSet: RuleSet } | null;
}

/** More than these say that it is something else than a rule. */
const MAX_PROBLEMS = 50;
/** Of a value that is wrong, enough to know which one it is. */
const MAX_DETAIL_LENGTH = 200;
/**
 * What the expressions of one rule can need to be compiled. No rule of SigmaHQ takes more memory,
 * and the slowest one takes a tenth of this time.
 */
const COMPILE_LIMITS = { bytes: 2 * 1024 * 1024, ms: 500 };
/** How long those can take with the worst texts that are known: the slowest of SigmaHQ takes a fifth. */
const MAX_EXPRESSION_MS = 1_000;
/** One that is longer takes too long when it matches. The longest of SigmaHQ has 130 characters. */
const MAX_EXPRESSION_LENGTH = 2_000;

/** The keys of a rule in the Sigma specification 2.1.0, and those that SigmaHQ adds. */
const KEYS = [
  'title',
  'id',
  'name',
  'related',
  'taxonomy',
  'status',
  'description',
  'license',
  'references',
  'author',
  'date',
  'modified',
  'tags',
  'scope',
  'logsource',
  'detection',
  'correlation',
  'fields',
  'falsepositives',
  'level',
  'regression_tests_path',
  'simulation',
] as const;

/** How the engine calls what it cannot run, and how it is said here. */
const CODES: ReadonlyMap<string, RuleProblemCode> = new Map([
  ['detection:empty-selection', 'selection-empty'],
  ['detection:invalid-selection', 'selection'],
  ['detection:empty-value', 'value-empty'],
  ['detection:empty-literal', 'value-empty'],
  ['detection:null-with-modifier', 'value-null'],
  ['detection:timeframe', 'timeframe'],
  ['modifier:unknown', 'modifier'],
  ['modifier:incompatible', 'modifier-together'],
  ['modifier:expand', 'modifier-expand'],
  ['modifier:keyword', 'modifier-keyword'],
  ['modifier:wildcard-encoding', 'modifier-wildcard'],
  ['modifier:cidr-value', 'network'],
  ['modifier:exists-value', 'exists'],
  ['modifier:numeric-value', 'number'],
  ['modifier:time-value', 'time'],
  ['regex:not-re2', 'regex'],
  ['condition:missing', 'missing'],
  ['condition:syntax', 'condition'],
  ['condition:unknown-identifier', 'condition-name'],
  ['condition:empty-quantifier', 'condition-names'],
  ['condition:aggregation', 'condition-old'],
  ['condition:near', 'condition-old'],
  ['correlation:invalid', 'correlation'],
  ['correlation:type', 'correlation-type'],
  ['correlation:timespan', 'correlation-timespan'],
  ['correlation:condition', 'correlation-condition'],
  ['correlation:unknown-reference', 'correlation-rule'],
  ['correlation:unsupported-reference', 'correlation-rule-broken'],
  ['correlation:cycle', 'correlation-cycle'],
  ['correlation:group-by', 'correlation-group'],
  ['correlation:aliases', 'correlation-alias'],
]);

/** Those whose detail is a word that somebody can have misspelled. */
const WORDS: ReadonlySet<RuleProblemCode> = new Set([
  'modifier',
  'condition-name',
  'correlation-type',
]);

/** Where in a correlation is what each one is about. */
const CORRELATION_KEYS: ReadonlyMap<RuleProblemCode, string> = new Map([
  ['correlation-type', 'type'],
  ['correlation-timespan', 'timespan'],
  ['correlation-condition', 'condition'],
  ['correlation-group', 'group-by'],
  ['correlation-alias', 'aliases'],
]);

const guidSchema = z.guid();

/** The problems of one text. */
class Findings {
  private readonly found = new Map<string, RuleProblem>();

  constructor(private readonly lineOf: ReadText['lineOf']) {}

  private add(severity: RuleProblem['severity'], problem: Omit<RuleProblem, 'severity'>): void {
    const { code, detail, line } = problem;
    const key = JSON.stringify([code, detail, line]);
    if (!this.found.has(key)) this.found.set(key, { severity, ...problem });
  }

  error(
    code: RuleProblemCode,
    path: Path | null,
    detail: string | null = null,
    suggestion: string | null = null,
  ): void {
    const line = path === null ? null : this.lineOf(path);
    this.add('error', { code, detail, suggestion, line });
  }

  warn(
    code: RuleProblemCode,
    path: Path,
    detail: string | null = null,
    suggestion: string | null = null,
  ): void {
    this.add('warning', { code, detail, suggestion, line: this.lineOf(path) });
  }

  /**
   * Runs something of the engine; what it cannot run is an error of what is in `path`. `words`
   * are the ones that could have been meant, when it is about a word.
   */
  run<T>(path: Path, look: () => T, words: readonly string[] = []): T | undefined {
    try {
      return look();
    } catch (error) {
      if (!(error instanceof UnsupportedRuleError)) throw error;
      this.refused(path, error.code, error.detail, words);
      return undefined;
    }
  }

  /** What the engine says that it cannot run. */
  refused(path: Path, code: string, detail: string | null, words: readonly string[] = []): void {
    const known = CODES.get(code) ?? 'value';
    const meant = WORDS.has(known) && detail !== null ? suggest(detail, words) : null;
    const within = path[0] === 'correlation' ? CORRELATION_KEYS.get(known) : undefined;
    this.error(
      known,
      within === undefined ? path : ['correlation', within],
      known === 'missing' ? 'condition' : detail,
      meant,
    );
  }

  get hasError(): boolean {
    return [...this.found.values()].some(({ severity }) => severity === 'error');
  }

  list(): RuleProblem[] {
    return sorted([...this.found.values()]);
  }
}

/** What is missing first, and then in the order of the text. */
const sorted = (problems: readonly RuleProblem[]): RuleProblem[] =>
  problems
    .toSorted((a, b) => (a.line ?? 0) - (b.line ?? 0))
    .slice(0, MAX_PROBLEMS)
    .map((problem) => ({
      ...problem,
      detail: problem.detail?.slice(0, MAX_DETAIL_LENGTH) ?? null,
    }));

const textOf = (value: unknown): string | null => {
  if (typeof value !== 'string' && typeof value !== 'number') return null;
  const text = String(value).trim();
  return text === '' ? null : text;
};

// ---- what it says of itself ------------------------------------------------------------------

function checkHeader(
  doc: Record<string, unknown>,
  findings: Findings,
  { ruleSet, id: ownId }: CheckContext,
): void {
  const isOwn = ({ meta }: RuleRecord) => meta.id.toLowerCase() === ownId?.toLowerCase();
  for (const key of Object.keys(doc)) {
    if ((KEYS as readonly string[]).includes(key)) continue;
    // Any key is allowed, so only one that looks like another is a mistake.
    const meant = suggest(key, KEYS);
    if (meant !== null) findings.warn('key', [key], key, meant);
  }

  const title = textOf(doc['title']);
  if (title === null) findings.error('missing', 'title' in doc ? ['title'] : null, 'title');
  else if (title.length > MAX_RULE_TITLE_LENGTH) findings.error('title-long', ['title']);

  const id = textOf(doc['id']);
  if (id === null) findings.error('missing', 'id' in doc ? ['id'] : null, 'id');
  else if (!guidSchema.safeParse(id).success) findings.error('id', ['id'], id);
  else if (ownId !== undefined && id.toLowerCase() !== ownId.toLowerCase()) {
    findings.error('id-changed', ['id'], ownId);
  } else {
    const other = ruleSet.rule(id);
    if (other && !isOwn(other)) findings.error('id-taken', ['id'], other.meta.title);
  }

  const level = textOf(doc['level']);
  if (level === null) findings.error('missing', 'level' in doc ? ['level'] : null, 'level');
  else if (!(LEVELS as readonly string[]).includes(level)) {
    findings.error('level', ['level'], level, suggest(level, LEVELS));
  }

  const name = textOf(doc['name']);
  const named = name === null ? undefined : ruleSet.named(name);
  if (named?.meta.name === name && named && !isOwn(named)) {
    findings.error('name-taken', ['name'], named.meta.title);
  }

  const status = textOf(doc['status'])?.toLowerCase();
  if (status === 'deprecated' || status === 'unsupported') {
    findings.error('status', ['status'], status);
  }
}

/** The first rule of SigmaHQ that this one says that it is made from. */
function originalOf(doc: Record<string, unknown>, ruleSet: RuleSet): RuleRecord | undefined {
  const related = Array.isArray(doc['related']) ? (doc['related'] as unknown[]) : [];
  return related
    .filter(isPlainObject)
    .filter((entry) => entry['type'] === 'derived')
    .flatMap((entry) => ruleSet.rule(String(entry['id'])) ?? [])
    .find(({ meta }) => meta.origin === 'sigmahq');
}

/**
 * Who shares or uses a rule of SigmaHQ that was changed has to say who wrote it, where it is and
 * under which licence, and so do its alerts (DRL 1.1).
 */
function checkAttribution(
  doc: Record<string, unknown>,
  record: RuleRecord,
  findings: Findings,
  ruleSet: RuleSet,
): void {
  const original = originalOf(doc, ruleSet)?.meta;
  if (original === undefined) return;
  const { author, license, url } = record.meta;
  if (original.author !== null && !(author ?? '').includes(original.author)) {
    findings.error('attribution', ['author'], `author: ${original.author}`);
  }
  if (license !== 'DRL-1.1') findings.error('attribution', ['license'], 'license: DRL-1.1');
  if (original.url !== null && url === null) {
    findings.error('attribution', ['references'], `references: ${original.url}`);
  }
}

// ---- where it looks --------------------------------------------------------------------------

function logsourceOf(doc: Record<string, unknown>, findings: Findings): LogSource | null {
  const block = doc['logsource'];
  if (block === undefined || block === null) {
    findings.error('missing', 'logsource' in doc ? ['logsource'] : null, 'logsource');
    return null;
  }
  const logsource: LogSource = {};
  for (const key of ['product', 'service', 'category'] as const) {
    const value = isPlainObject(block) ? block[key] : undefined;
    if (value === undefined) continue;
    const text = textOf(value);
    if (text === null) findings.error('value', ['logsource', key], `logsource.${key}`);
    else logsource[key] = text;
  }
  if (Object.keys(logsource).length > 0) return logsource;
  if (!findings.hasError) findings.error('missing', ['logsource'], 'logsource');
  return null;
}

/** Nothing that Ámbar reads has these logs, or not with this name. */
function checkLogs(logsource: LogSource, findings: Findings): void {
  if (feedsFor(logsource).length > 0) return;
  const given = givenLogsources();
  for (const key of ['product', 'service', 'category'] as const) {
    const value = logsource[key];
    const known = [...new Set(given.flatMap((other) => other[key] ?? []))];
    if (value === undefined || known.includes(value.toLowerCase())) continue;
    findings.warn('logsource', ['logsource', key], value, suggest(value, known));
    return;
  }
  findings.warn('logsource', ['logsource'], Object.values(logsource).join(', '));
}

/** The fields of the events of a logsource, those that more rules ask for first. */
export function fieldsFor(ruleSet: RuleSet, logsource: LogSource, except?: string): string[] {
  const wanted = logsourceKey(logsource);
  const rules = new Map<string, number>();
  const spelled = new Map<string, string>();
  for (const { meta, logsource: other, detection } of ruleSet.sigma) {
    if (logsourceKey(other) !== wanted || meta.id.toLowerCase() === except?.toLowerCase()) continue;
    for (const field of detection.fields) {
      const key = asciiLower(field);
      rules.set(key, (rules.get(key) ?? 0) + 1);
      if (!spelled.has(key)) spelled.set(key, field);
    }
  }
  const byRules = ([a, one]: [string, number], [b, other]: [string, number]) =>
    other - one || (a < b ? -1 : 1);
  return [...rules].sort(byRules).map(([key]) => spelled.get(key) ?? key);
}

/** The names that the events of a source answer to for a category of rules (S25). */
const mappedFields = ({ category }: LogSource): string[] =>
  MAPPINGS.filter((mapping) => mapping.category === category?.toLowerCase()).flatMap(
    ({ fields, same }) => [...fields.keys(), ...same],
  );

// ---- what it looks for -----------------------------------------------------------------------

interface ExpressionItem {
  readonly path: Path;
  readonly modifiers: readonly string[];
  readonly value: unknown;
}

/** What the parts of a detection ask for, once each can be run. */
interface Asked {
  readonly fields: Array<{ readonly field: string; readonly path: Path }>;
  readonly expressions: ExpressionItem[];
}

function checkItem(
  key: string,
  value: unknown,
  path: Path,
  findings: Findings,
  asked: Asked,
): void {
  const { field, modifiers } = splitDetectionKey(key);
  const compiled = findings.run(
    path,
    () => compileDetectionItem(field, modifiers, value),
    MODIFIERS,
  );
  if (field !== null) asked.fields.push({ field, path });
  if (compiled !== undefined && modifiers.includes('re')) {
    asked.expressions.push({ path, modifiers, value });
  }
}

function checkSelection(name: string, body: unknown, findings: Findings, asked: Asked): void {
  const path = ['detection', name];
  const checkMap = (map: Record<string, unknown>, at: Path) => {
    const entries = Object.entries(map);
    if (entries.length === 0) findings.error('selection-empty', at, name);
    for (const [key, value] of entries) checkItem(key, value, [...at, key], findings, asked);
  };
  if (isPlainObject(body)) {
    checkMap(body, path);
    return;
  }
  const list = Array.isArray(body) ? (body as unknown[]) : [body];
  if (list.length === 0 || body === null || body === undefined) {
    findings.error('selection-empty', path, name);
    return;
  }
  for (const [i, entry] of list.entries()) {
    const at = Array.isArray(body) ? [...path, i] : path;
    if (isPlainObject(entry)) checkMap(entry, at);
    else if (Array.isArray(entry) || entry === null) findings.error('selection', at, name);
    else findings.run(at, () => compileDetectionItem(null, [], entry));
  }
}

function namesIn(node: ConditionNode): string[] {
  switch (node.op) {
    case 'ref':
      return [node.name];
    case 'not':
      return namesIn(node.arg);
    case 'and':
    case 'or':
      return node.args.flatMap(namesIn);
  }
}

function checkCondition(
  detection: Record<string, unknown>,
  names: readonly string[],
  findings: Findings,
): void {
  const path = ['detection', 'condition'];
  const { condition } = detection;
  const list = Array.isArray(condition) ? (condition as unknown[]) : [condition];
  const used = new Set<string>();
  let whole = true;
  for (const [i, entry] of list.entries()) {
    const at = Array.isArray(condition) ? [...path, i] : path;
    if (typeof entry !== 'string' || entry.trim() === '') {
      findings.error('missing', 'condition' in detection ? at : ['detection'], 'condition');
      whole = false;
      continue;
    }
    const tree = findings.run(at, () => parseCondition(entry, names), names);
    if (tree === undefined) whole = false;
    else for (const name of namesIn(tree)) used.add(name);
  }
  // With a condition that cannot be read, any of them could be the one that it is about.
  if (!whole) return;
  for (const name of names) {
    if (!used.has(name)) findings.warn('selection-unused', ['detection', name], name);
  }
}

/** What no log ever says, which leaves a rule without one of its parts (`lint.ts`). */
function checkLint(doc: Record<string, unknown>, findings: Findings): void {
  const detection = isPlainObject(doc['detection']) ? doc['detection'] : {};
  for (const { selection, key, value, check } of lintRuleDocument(doc, '')) {
    const body = detection[selection];
    const holds = (map: unknown): map is Record<string, unknown> =>
      isPlainObject(map) && Object.hasOwn(map, key) && (indexIn(map[key], value) ?? -1) !== -1;
    const at: Array<string | number> = ['detection', selection];
    if (Array.isArray(body)) at.push(Math.max(0, body.findIndex(holds)));
    const map: unknown = Array.isArray(body) ? body.find(holds) : body;
    at.push(key);
    const index = isPlainObject(map) ? indexIn(map[key], value) : null;
    if (index !== null) at.push(index);
    findings.warn(`lint-${check}`, at, value);
  }
}

/** Which of the values of a list one is, -1 when it is none; null when they are not a list. */
const indexIn = (values: unknown, value: string): number | null =>
  Array.isArray(values) ? (values as unknown[]).indexOf(value) : null;

function checkFields(
  { fields }: Asked,
  logsource: LogSource,
  findings: Findings,
  { ruleSet, id, seen = [] }: CheckContext,
): void {
  const known = [...fieldsFor(ruleSet, logsource, id), ...seen];
  // Nothing is known of the events that no rule looks at and that have never arrived.
  if (known.length === 0) return;
  const all = [...known, ...mappedFields(logsource)];
  const names = new Set(all.map(asciiLower));
  for (const { field, path } of fields) {
    if (!names.has(asciiLower(field))) findings.warn('field', path, field, suggest(field, all));
  }
}

/**
 * Looks with each expression at the texts that make it work the most. What a rule finds in a log
 * is not known, and one that needs too much would make all the others wait.
 */
function measure({ expressions }: Asked, findings: Findings): void {
  let left = MAX_EXPRESSION_MS;
  for (const { path, modifiers, value } of expressions) {
    const { regexFlags } = planModifiers(modifiers);
    for (const pattern of toValueList(value).map(String)) {
      left -= costOf(pattern, regexFlags);
      if (left > 0) continue;
      findings.error('too-much', path, pattern);
      return;
    }
  }
}

/** What each one took, for those of a text that is being written not to be looked at again. */
const costs = new Map<string, number>();
const MAX_COSTS = 500;

/** The milliseconds that an expression takes with its worst text; without end when it is over. */
function costOf(pattern: string, flags: RegexFlags): number {
  const key = `${JSON.stringify(flags)}${pattern}`;
  let cost = costs.get(key);
  if (cost === undefined) {
    cost = pattern.length > MAX_EXPRESSION_LENGTH ? OVER : lookAtWorst(pattern, flags);
    const [oldest] = costs.keys();
    if (costs.size >= MAX_COSTS && oldest !== undefined) costs.delete(oldest);
    costs.set(key, cost);
  }
  return cost;
}

const OVER = Number.POSITIVE_INFINITY;

function lookAtWorst(pattern: string, flags: RegexFlags): number {
  const regex = compileRegex(pattern, flags);
  let worst = 0;
  let all = 0;
  for (const text of hostileTexts(pattern)) {
    const took = timeOf(regex, text);
    worst = Math.max(worst, took);
    all += took;
    // Slow with one after another: there is no need to see them all.
    if (all > 2 * MAX_EXPRESSION_MS) return OVER;
  }
  return worst;
}

/** The shortest beginning of a text to look at. */
const FIRST_LENGTH = 512;

/**
 * How long an expression takes with a text. Nothing can stop it once it looks at one, so it looks
 * first at the beginning and then at twice as much each time, as long as it would end in time: it
 * takes twice as long, or a bit more.
 */
function timeOf(regex: CompiledRegex, text: string): number {
  for (let length = FIRST_LENGTH; ; length *= 2) {
    const start = performance.now();
    regex.test(text.slice(0, length));
    const took = performance.now() - start;
    if (length >= text.length) return took;
    if (took * 2 > MAX_EXPRESSION_MS) return OVER;
  }
}

function checkDetection(
  doc: Record<string, unknown>,
  findings: Findings,
  context: CheckContext,
): Asked {
  const asked: Asked = { fields: [], expressions: [] };
  const logsource = logsourceOf(doc, findings);
  if (logsource !== null) checkLogs(logsource, findings);
  const { detection } = doc;
  if (!isPlainObject(detection)) {
    findings.error('missing', 'detection' in doc ? ['detection'] : null, 'detection');
    return asked;
  }
  if ('timeframe' in detection) findings.error('timeframe', ['detection', 'timeframe']);
  const names = Object.keys(detection).filter((key) => key !== 'condition' && key !== 'timeframe');
  if (names.length === 0) findings.error('missing', ['detection'], 'selection');
  for (const name of names) checkSelection(name, detection[name], findings, asked);
  checkCondition(detection, names, findings);
  checkLint(doc, findings);
  if (logsource !== null) checkFields(asked, logsource, findings, context);
  return asked;
}

// ---- a correlation ---------------------------------------------------------------------------

function checkCorrelation(
  doc: Record<string, unknown>,
  findings: Findings,
  { ruleSet }: CheckContext,
): RuleRecord[] {
  if (doc['detection'] !== undefined) findings.error('correlation', ['detection'], 'detection');
  const settings = findings.run(
    ['correlation'],
    () => parseCorrelationSettings(doc['correlation']),
    CORRELATION_TYPES,
  );
  return (settings?.ruleRefs ?? []).flatMap((ref, i) => {
    const path = ['correlation', 'rules', i];
    const record = ruleSet.named(ref);
    if (record === undefined) {
      // Many write the title, which is what the pages show.
      const titled = ruleSet.rules.find(({ meta }) => meta.title === ref)?.meta;
      const names = ruleSet.rules.flatMap(({ meta }) => meta.name ?? []);
      const meant = titled ? (titled.name ?? titled.id) : suggest(ref, names);
      if (ref !== doc['name'] && ref !== doc['id']) {
        findings.error('correlation-rule', path, ref, meant);
      }
      return [];
    }
    if (!record.meta.supported) {
      findings.error('correlation-rule-broken', path, record.meta.title);
    }
    return [record];
  });
}

/** These rules and the ones that they refer to, directly or not, each once. */
function withReferences(records: readonly RuleRecord[], ruleSet: RuleSet): RuleRecord[] {
  const found = new Set<RuleRecord>();
  const visit = (record: RuleRecord | undefined): void => {
    if (record === undefined || found.has(record)) return;
    found.add(record);
    if (record.compiled?.kind === 'correlation') {
      for (const id of record.compiled.refs) visit(ruleSet.rule(id));
    }
  };
  for (const record of records) visit(record);
  return [...found];
}

// ---- all of it -------------------------------------------------------------------------------

const REASON = /^([a-z0-9:-]+)(?: \((.*)\))?$/s;

/** The rule as the engine loads it, or what it says that is wrong. */
function load(
  text: string,
  id: string,
  others: readonly RuleRecord[],
  findings: Findings,
  { options }: RuleSet,
): CheckedRule['loaded'] {
  const relPath = `${OWN_FOLDER}${id}.yml`;
  const ruleSet = buildRuleSet(
    [
      ...others
        .filter(({ meta }) => meta.id.toLowerCase() !== id.toLowerCase())
        .map(({ meta, source }) => ({ relPath: meta.path.replace(/^rules\//, ''), text: source })),
      { relPath, text },
    ],
    options,
  );
  const record = ruleSet.rule(id);
  const refused = ruleSet.errors.find(({ path }) => path === `rules/${relPath}`)?.reason;
  const reason = refused ?? record?.meta.unsupportedReason ?? null;
  if (reason !== null) {
    const [, code = 'schema', detail = reason] = REASON.exec(reason) ?? [];
    const path = record?.meta.type === 'correlation' ? ['correlation'] : [];
    findings.refused(path, code, detail);
  }
  return record?.compiled ? { record, ruleSet } : null;
}

function read(text: string, context: CheckContext): CheckedRule {
  const said = readText(text);
  if ('problems' in said) {
    const problems = said.problems.map((problem) => ({ severity: 'error' as const, ...problem }));
    return { problems: sorted(problems), loaded: null };
  }
  const { doc, lineOf } = said;
  const findings = new Findings(lineOf);
  checkHeader(doc, findings, context);
  let others: RuleRecord[] = [];
  if (doc['correlation'] === undefined) {
    const asked = checkDetection(doc, findings, context);
    if (!findings.hasError) measure(asked, findings);
  } else {
    others = withReferences(checkCorrelation(doc, findings, context), context.ruleSet);
  }
  if (findings.hasError) return { problems: findings.list(), loaded: null };
  const loaded = load(text, String(doc['id']).trim(), others, findings, context.ruleSet);
  if (loaded !== null) checkAttribution(doc, loaded.record, findings, context.ruleSet);
  return { problems: findings.list(), loaded: findings.hasError ? null : loaded };
}

/** Where rules that nobody has kept are read, compiled and tried: nothing of them stays. */
export interface Room {
  /** What is compiled in a room can only be used in it. */
  run<T>(run: () => T): T;
}

export function createRoom(): Room {
  const memory = memoryApart(COMPILE_LIMITS);
  const inSlots = slotsApart();
  return { run: (run) => memory.run(() => inSlots(run)) };
}

/** What is wrong with the text of a rule. What is loaded can be used in that room only. */
export function checkRule(text: string, context: CheckContext, room = createRoom()): CheckedRule {
  try {
    return room.run(() => read(text, context));
  } catch (error) {
    if (!(error instanceof TooMuchError)) throw error;
    return { problems: [tooManyExpressions(text)], loaded: null };
  }
}

/** Where the first one is: which of them is too much depends on all the others. */
function tooManyExpressions(text: string): RuleProblem {
  const line = text.split('\n').findIndex((written) => /\|re\b/.test(written)) + 1;
  return {
    severity: 'error',
    code: 'too-much',
    detail: null,
    suggestion: null,
    line: line === 0 ? null : line,
  };
}

/** The logs that a rule looks at, when as much as that can be read. */
export function logsourceIn(text: string): LogSource | null {
  const said = readText(text);
  if ('problems' in said || said.doc['correlation'] !== undefined) return null;
  return logsourceOf(said.doc, new Findings(said.lineOf));
}
