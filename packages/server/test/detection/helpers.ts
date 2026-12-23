/** Builders shared by the detection tests: rules from objects, events, compiled detections. */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { FieldValue, LogSource, NormalizedEvent } from '@centinela/shared';
import { loadAttackIndexSync } from '@centinela/shared/node';
import { expect } from 'vitest';
import { stringify } from 'yaml';
import { EventView, type MatchableEvent } from '../../src/detection/event-view.js';
import { buildRuleSet, type RuleSet } from '../../src/detection/rules/ruleset.js';
import { compileDetection, createCompileCache } from '../../src/detection/sigma/compile.js';
import type { LiteralIndex } from '../../src/detection/sigma/literal-index.js';
import type { Requirement } from '../../src/detection/sigma/requirement.js';
import { repoRoot } from '../../src/paths.js';

export const TEST_COMMIT = '05d1031f537e830b76da53bae2400c5814c89165';
export const attack = loadAttackIndexSync();

const vendored = readFileSync(join(repoRoot, 'rules', 'sigma', 'README.md'), 'utf8');

/**
 * What `rules/sigma/README.md` says there is, which `npm run rules:update` writes: the rules of
 * a folder below it, all of them without one, and the rules that have samples.
 */
export function vendoredRules(folder?: string): number {
  const row = folder === undefined ? '| **Total** | | **' : `| \`${folder}/\` | `;
  const line = vendored.split('\n').find((text) => text.startsWith(row)) ?? '';
  return numberIn(folder === undefined ? line : (line.split(' | ')[2] ?? ''));
}
export const vendoredSamples = (): number =>
  numberIn(/^Rules with samples: ([\d,]+)/m.exec(vendored)?.[1] ?? '');

function numberIn(text: string): number {
  const found = /\d[\d,]*/.exec(text)?.[0];
  if (found === undefined) throw new Error('rules/sigma/README.md does not say how many');
  return Number(found.replaceAll(',', ''));
}

export interface MatchInput {
  fields?: Record<string, FieldValue>;
  message?: string;
}

/**
 * Evaluate a detection block against one event, compiled both on its own and with a
 * rule-set cache (memoization, literal index); both paths must agree, and what the prefilter
 * asks of a rule must be in every event that the rule matches.
 */
export function matches(detection: Record<string, unknown>, input: MatchInput): boolean {
  return matchesEvent(detection, { message: input.message ?? '', fields: input.fields ?? {} });
}

/** The same for an event as a parser gives it, whose fields the rules may call otherwise. */
export function matchesEvent(detection: Record<string, unknown>, event: MatchableEvent): boolean {
  const plain = compileDetection(detection).matches(new EventView(event));
  const cache = createCompileCache();
  const compiled = compileDetection(detection, cache);
  const view = new EventView(event, cache.slots);
  expect(compiled.matches(view), 'cached and uncached compilation agree').toBe(plain);
  if (plain) {
    expect(meetsRequirement(compiled.requires, view, cache.literals), 'the prefilter').toBe(true);
  }
  return plain;
}

function meetsRequirement(requires: Requirement, view: EventView, index: LiteralIndex): boolean {
  if (requires === null) return true;
  return [...requires].some((id) => {
    const owner = index.fieldOf(id);
    if (owner === undefined) return false;
    const { slot, field } = owner;
    const each = (field === null ? null : view.each(slot, field)) ?? [view];
    return each.some((one) => one.literals(index, slot, field).has(id));
  });
}

/** `selection: {key: value}` with `condition: selection`. */
export function fieldMatches(key: string, value: unknown, input: MatchInput): boolean {
  return matches({ selection: { [key]: value }, condition: 'selection' }, input);
}

/** A rule set from in-memory files (`relPath` below `rules/` → YAML text). */
export function ruleSetFrom(files: Record<string, string>): RuleSet {
  const sources = Object.entries(files)
    .map(([relPath, text]) => ({ relPath, text }))
    .sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));
  return buildRuleSet(sources, { sigmaCommit: TEST_COMMIT, attack });
}

let idCounter = 0;

/** A UUID-shaped id that is unique within the test run. */
export function testId(prefix = '0f6c3f5e'): string {
  idCounter += 1;
  return `${prefix}-1d2b-4c3a-9e8f-${idCounter.toString(16).padStart(12, '0')}`;
}

export interface SigmaRuleSpec {
  id?: string;
  name?: string;
  title?: string;
  status?: string;
  level?: string;
  author?: string;
  tags?: string[];
  logsource?: LogSource;
  detection: Record<string, unknown>;
}

export function sigmaRule(spec: SigmaRuleSpec): string {
  return stringify({
    title: spec.title ?? `Test rule ${spec.name ?? ''}`.trim(),
    id: spec.id ?? testId(),
    ...(spec.name !== undefined && { name: spec.name }),
    status: spec.status ?? 'test',
    author: spec.author ?? 'Test Author',
    tags: spec.tags ?? ['attack.credential-access', 'attack.t1110'],
    logsource: spec.logsource ?? { product: 'linux', service: 'sshd' },
    detection: spec.detection,
    level: spec.level ?? 'low',
  });
}

export interface CorrelationSpec {
  id?: string;
  name: string;
  level?: string;
  tags?: string[];
  correlation: Record<string, unknown>;
}

export function correlationRule(spec: CorrelationSpec): string {
  return stringify({
    title: `Correlation ${spec.name}`,
    id: spec.id ?? testId('6c1f0b6e'),
    name: spec.name,
    status: 'experimental',
    author: 'DavidRamPari',
    correlation: spec.correlation,
    level: spec.level ?? 'high',
    tags: spec.tags ?? ['attack.credential-access', 'attack.t1110.001'],
  });
}

let eventCounter = 0;

export interface EventSpec {
  ts: string;
  fields?: Record<string, FieldValue>;
  host?: string;
  srcIp?: string;
  user?: string;
  message?: string;
  logsources?: LogSource[];
}

/** A normalized event; `fields` gets the ECS base keys from `host`, `srcIp` and `user`. */
export function makeEvent(spec: EventSpec): NormalizedEvent {
  eventCounter += 1;
  const host = spec.host ?? 'bastion-01';
  return {
    id: `01930f6e-8a4b-7c2d-9e1f-${eventCounter.toString(16).padStart(12, '0')}`,
    ts: new Date(spec.ts).toISOString(),
    ingestedAt: '2026-10-26T00:00:00.000Z',
    source: 'linux_auth',
    host,
    logsources: spec.logsources ?? [
      { product: 'linux', service: 'sshd' },
      { product: 'linux', service: 'auth' },
    ],
    category: 'authentication',
    action: 'ssh_login',
    outcome: 'failure',
    ...(spec.user !== undefined && { user: spec.user }),
    ...(spec.srcIp !== undefined && { srcIp: spec.srcIp }),
    message: spec.message ?? '',
    fields: {
      'host.name': host,
      ...(spec.user !== undefined && { 'user.name': spec.user }),
      ...(spec.srcIp !== undefined && { 'source.ip': spec.srcIp }),
      ...spec.fields,
    },
  };
}

/** `2026-10-21T03:00:00Z` plus `seconds`. */
export function at(seconds: number): string {
  return new Date(Date.parse('2026-10-21T03:00:00Z') + seconds * 1000).toISOString();
}
