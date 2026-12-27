/**
 * Detection items: one `field|modifier|...: value(s)` entry of a selection, or a keyword
 * list (field `null`, matched against `message`). Modifiers apply left to right, as in
 * pySigma (ARCHITECTURE §5.3):
 *
 * - string transforms (`contains`, `startswith`, `endswith`, `windash`, the UTF-16
 *   encoders, `base64`, `base64offset`) rewrite the value pattern;
 * - type modifiers (`re`, `cidr`, `exists`, `lt`/`lte`/`gt`/`gte`, `fieldref`, the parts of a
 *   date) change what the value means and must come before any transform;
 * - `all` (every value must match), `cased` (case-sensitive) and `neq` (the opposite) are flags.
 */
import ipaddr from 'ipaddr.js';
import { UnsupportedRuleError } from '../errors.js';
import { fieldSlot, type EventView } from '../event-view.js';
import {
  encodeBase64,
  encodeBase64Offsets,
  encodeUtf16,
  encodeUtf16be,
  encodeUtf16le,
  type EncodedValue,
} from './encoding.js';
import {
  applyWindash,
  compilePattern,
  isPlain,
  lowerTokens,
  normalizeTokens,
  parseSigmaString,
  plainText,
  wrapContains,
  wrapEnd,
  wrapStart,
  type PatternToken,
  type StringMatcher,
} from './pattern.js';
import type { LiteralIndex, LiteralShape } from './literal-index.js';
import { piecesOfPattern, piecesOfRegex, type Pieces } from './pieces.js';
import { compileRegex, type RegexFlags } from './regex.js';
import { isTimeUnit, TIME_LIMITS, TIME_UNITS, timePart, type TimeUnit } from './time-part.js';
import { requireAll, requireAny, type Requirement } from './requirement.js';

export type RuleScalar = string | number | boolean | null;

export interface DetectionItem {
  /** `null` for keyword items. */
  readonly field: string | null;
  readonly test: (view: EventView) => boolean;
  readonly requires: Requirement;
}

const STRING_TRANSFORMS = new Set([
  'contains',
  'startswith',
  'endswith',
  'windash',
  'wide',
  'utf16le',
  'utf16be',
  'utf16',
  'base64',
  'base64offset',
]);

const NUMERIC_OPERATORS = new Set(['lt', 'lte', 'gt', 'gte']);
/** How the value of another field can be in this one. */
const OF_REFERENCE = new Set(['contains', 'startswith', 'endswith']);
const REGEX_FLAGS: Readonly<Record<string, keyof RegexFlags>> = {
  i: 'ignoreCase',
  ignorecase: 'ignoreCase',
  m: 'multiline',
  multiline: 'multiline',
  s: 'dotAll',
  dotall: 'dotAll',
};

/** All that a rule can write after the name of a field. */
export const MODIFIERS: readonly string[] = [
  ...STRING_TRANSFORMS,
  ...NUMERIC_OPERATORS,
  ...Object.keys(REGEX_FLAGS),
  ...TIME_UNITS,
  ...['re', 'cidr', 'exists', 'fieldref', 'all', 'cased', 'neq'],
];

type ValueType = 'string' | 're' | 'cidr' | 'exists' | 'numeric' | 'fieldref' | 'time';

export interface ModifierPlan {
  type: ValueType;
  numericOperator: string | null;
  /** Which part of a date is compared. */
  timeUnit: TimeUnit | null;
  transforms: string[];
  all: boolean;
  /** The item passes when all of the rest does not. */
  negated: boolean;
  cased: boolean;
  regexFlags: RegexFlags;
}

/** Validate and classify the modifier chain of a detection key. */
export function planModifiers(modifiers: readonly string[]): ModifierPlan {
  const plan: ModifierPlan = {
    type: 'string',
    numericOperator: null,
    timeUnit: null,
    transforms: [],
    all: false,
    negated: false,
    cased: false,
    regexFlags: { ignoreCase: false, multiline: false, dotAll: false },
  };
  for (const modifier of modifiers) {
    if (modifier === 'expand') throw new UnsupportedRuleError('modifier:expand');
    if (modifier === 'all') {
      plan.all = true;
    } else if (modifier === 'cased') {
      plan.cased = true;
    } else if (modifier === 'neq') {
      plan.negated = true;
    } else if (STRING_TRANSFORMS.has(modifier)) {
      const inReference =
        plan.type === 'fieldref' && OF_REFERENCE.has(modifier) && plan.transforms.length === 0;
      if (plan.type !== 'string' && !inReference) {
        throw new UnsupportedRuleError('modifier:incompatible', `${plan.type}|${modifier}`);
      }
      plan.transforms.push(modifier);
    } else if (plan.type === 'time' && NUMERIC_OPERATORS.has(modifier)) {
      if (plan.numericOperator !== null) {
        throw new UnsupportedRuleError(
          'modifier:incompatible',
          `${plan.numericOperator}|${modifier}`,
        );
      }
      plan.numericOperator = modifier;
    } else if (Object.hasOwn(REGEX_FLAGS, modifier) && plan.type === 're') {
      const flag = REGEX_FLAGS[modifier];
      if (flag !== undefined) plan.regexFlags[flag] = true;
    } else if (
      modifier === 're' ||
      modifier === 'cidr' ||
      modifier === 'exists' ||
      modifier === 'fieldref' ||
      isTimeUnit(modifier) ||
      NUMERIC_OPERATORS.has(modifier)
    ) {
      if (plan.type !== 'string' || plan.transforms.length > 0) {
        const previous = plan.type === 'string' ? plan.transforms.join('|') : plan.type;
        throw new UnsupportedRuleError('modifier:incompatible', `${previous}|${modifier}`);
      }
      if (NUMERIC_OPERATORS.has(modifier)) {
        plan.type = 'numeric';
        plan.numericOperator = modifier;
      } else if (isTimeUnit(modifier)) {
        plan.type = 'time';
        plan.timeUnit = modifier;
      } else {
        plan.type = modifier as ValueType;
      }
    } else {
      throw new UnsupportedRuleError('modifier:unknown', modifier === '' ? '(empty)' : modifier);
    }
  }
  if (plan.cased && plan.type !== 'string') {
    throw new UnsupportedRuleError('modifier:incompatible', `${plan.type}|cased`);
  }
  return plan;
}

/** Normalize a YAML value into a list of scalars. */
export function toValueList(value: unknown): RuleScalar[] {
  const list = Array.isArray(value) ? (value as unknown[]) : [value];
  if (list.length === 0) throw new UnsupportedRuleError('detection:empty-value');
  return list.map((item) => {
    if (
      item === null ||
      typeof item === 'string' ||
      typeof item === 'boolean' ||
      (typeof item === 'number' && Number.isFinite(item))
    ) {
      return item;
    }
    throw new UnsupportedRuleError('detection:invalid-value', typeof item);
  });
}

export interface PatternVariant {
  tokens: PatternToken[];
  binary: boolean;
  cased: boolean;
}

function encodeOnce(
  transform: string,
  variant: PatternVariant,
  encode: (value: EncodedValue) => EncodedValue,
): PatternVariant {
  if (!isPlain(variant.tokens)) {
    throw new UnsupportedRuleError('modifier:wildcard-encoding', transform);
  }
  const encoded = encode({ text: plainText(variant.tokens), binary: variant.binary });
  return { ...variant, tokens: [{ kind: 'text', text: encoded.text }], binary: true };
}

function applyTransform(transform: string, variant: PatternVariant): PatternVariant[] {
  switch (transform) {
    case 'contains':
      return [{ ...variant, tokens: wrapContains(variant.tokens) }];
    case 'startswith':
      return [{ ...variant, tokens: wrapEnd(variant.tokens) }];
    case 'endswith':
      return [{ ...variant, tokens: wrapStart(variant.tokens) }];
    case 'windash':
      return [{ ...variant, tokens: applyWindash(variant.tokens) }];
    case 'wide':
    case 'utf16le':
      return [encodeOnce(transform, variant, encodeUtf16le)];
    case 'utf16be':
      return [encodeOnce(transform, variant, encodeUtf16be)];
    case 'utf16':
      return [encodeOnce(transform, variant, encodeUtf16)];
    case 'base64':
    case 'base64offset': {
      if (!isPlain(variant.tokens)) {
        throw new UnsupportedRuleError('modifier:wildcard-encoding', transform);
      }
      const value = { text: plainText(variant.tokens), binary: variant.binary };
      const texts = transform === 'base64' ? [encodeBase64(value)] : encodeBase64Offsets(value);
      // Base64 text is case-significant, so encoded values always match case-sensitively.
      return texts.map((text) => ({
        tokens: [{ kind: 'text', text }],
        binary: false,
        cased: true,
      }));
    }
    default:
      throw new UnsupportedRuleError('modifier:unknown', transform);
  }
}

type Getter = (view: EventView) => string | undefined;

interface StringValue {
  isNull: boolean;
  sensitive: StringMatcher[];
  insensitive: StringMatcher[];
  /** Ids in the rule set's literal index (simple case-insensitive patterns). */
  literalIds: number[];
  /** Literals of the index of which a value has one when it matches. */
  requires: Requirement;
}

/** Where a detection item registers its simple patterns (see `literal-index.ts`). */
interface LiteralContext {
  index: LiteralIndex;
  slot: number;
  field: string | null;
}

/** The pieces of a pattern that the index does not decide, as literals of the index. */
function requirementOf(pieces: Pieces, literals: LiteralContext | null): Requirement {
  if (pieces === null || literals === null) return null;
  const { index, slot, field } = literals;
  return new Set(pieces.map((piece) => index.register(slot, field, 'contains', piece)));
}

/** `v`, `v*`, `*v` or `*v*` with a literal `v`; null for any other pattern. */
export function literalShape(
  tokens: readonly PatternToken[],
): { shape: LiteralShape; literal: string } | null {
  const [a, b, c, ...rest] = tokens;
  if (rest.length > 0) return null;
  if (a?.kind === 'text' && b === undefined) return { shape: 'equals', literal: a.text };
  if (a?.kind === 'text' && b?.kind === 'any' && c === undefined) {
    return { shape: 'prefix', literal: a.text };
  }
  if (a?.kind === 'any' && b?.kind === 'text' && c === undefined) {
    return { shape: 'suffix', literal: b.text };
  }
  if (a?.kind === 'any' && b?.kind === 'text' && c?.kind === 'any') {
    return { shape: 'contains', literal: b.text };
  }
  return null;
}

/** The patterns a value stands for once its modifiers are applied, in the case it is written. */
export function variantsOf(
  value: Exclude<RuleScalar, null>,
  plan: ModifierPlan,
  keyword: boolean,
): PatternVariant[] {
  let variants: PatternVariant[] = [
    { tokens: parseSigmaString(String(value)), binary: false, cased: plan.cased },
  ];
  for (const transform of plan.transforms) {
    variants = variants.flatMap((variant) => applyTransform(transform, variant));
  }
  return variants.map((variant) => ({
    ...variant,
    tokens: normalizeTokens(keyword ? wrapContains(variant.tokens) : variant.tokens),
  }));
}

/**
 * What an event says when a rule matches it (S21): somewhere in it, a value that looks like a
 * pattern, or several. It is less than the rule asks, which also cares for the field and for
 * what must not be there, so it is good for leaving events out and never for a match.
 */
export type Said =
  | { readonly kind: 'like'; readonly pattern: readonly PatternToken[] }
  | { readonly kind: 'and' | 'or'; readonly parts: readonly Said[] };

/** All of the parts hold, so what is known of any of them holds; null when nothing is known. */
export function saidByAll(parts: readonly (Said | null)[]): Said | null {
  const known = parts.filter((part) => part !== null);
  return known.length < 2 ? (known[0] ?? null) : { kind: 'and', parts: known };
}

/** One of the parts holds, so something is known only when it is of every one. */
export function saidByAny(parts: readonly (Said | null)[]): Said | null {
  const known = parts.filter((part) => part !== null);
  if (known.length === 0 || known.length < parts.length) return null;
  return known.length === 1 ? (known[0] ?? null) : { kind: 'or', parts: known };
}

/** What an event says when it passes a detection item; null when that cannot be told. */
export function saidByItem(
  field: string | null,
  modifiers: readonly string[],
  rawValue: unknown,
): Said | null {
  const plan = planModifiers(modifiers);
  if (plan.type !== 'string' || plan.negated) return null;
  const parts = toValueList(rawValue).map((value) =>
    value === null
      ? null
      : saidByAny(
          variantsOf(value, plan, field === null).map(({ tokens, binary }): Said | null =>
            binary ? null : { kind: 'like', pattern: tokens },
          ),
        ),
  );
  return plan.all ? saidByAll(parts) : saidByAny(parts);
}

function compileStringValue(
  value: RuleScalar,
  plan: ModifierPlan,
  keyword: boolean,
  literals: LiteralContext | null,
): StringValue {
  const result: StringValue = {
    isNull: false,
    sensitive: [],
    insensitive: [],
    literalIds: [],
    requires: null,
  };
  if (value === null) {
    if (plan.transforms.length > 0 || keyword) {
      throw new UnsupportedRuleError('detection:null-with-modifier');
    }
    return { ...result, isNull: true };
  }
  const requirements: Requirement[] = [];
  for (const { tokens, cased } of variantsOf(value, plan, keyword)) {
    if (cased) {
      result.sensitive.push(compilePattern(tokens));
      requirements.push(requirementOf(piecesOfPattern(tokens, true), literals));
      continue;
    }
    const lowered = lowerTokens(tokens);
    const simple = literals === null ? null : literalShape(lowered);
    if (literals !== null && simple !== null) {
      const { index, slot, field } = literals;
      const id = index.register(slot, field, simple.shape, simple.literal);
      result.literalIds.push(id);
      requirements.push(new Set([id]));
    } else {
      result.insensitive.push(compilePattern(lowered));
      requirements.push(requirementOf(piecesOfPattern(lowered, false), literals));
    }
  }
  return { ...result, requires: requireAny(requirements) };
}

type LiteralLookup = (view: EventView) => ReadonlySet<number>;

function matchesString(
  value: StringValue,
  raw: string,
  view: EventView,
  lower: Getter,
  literalsOf: LiteralLookup | null,
): boolean {
  const { sensitive, insensitive, literalIds } = value;
  for (let i = 0; i < sensitive.length; i += 1) if (sensitive[i]?.(raw)) return true;
  if (literalIds.length > 0 && literalsOf !== null) {
    const found = literalsOf(view);
    if (found.size > 0) {
      for (let i = 0; i < literalIds.length; i += 1)
        if (found.has(literalIds[i] ?? -1)) return true;
    }
  }
  if (insensitive.length === 0) return false;
  const folded = lower(view) ?? '';
  for (let i = 0; i < insensitive.length; i += 1) if (insensitive[i]?.(folded)) return true;
  return false;
}

function stringTest(
  values: StringValue[],
  all: boolean,
  raw: Getter,
  lower: Getter,
  literalsOf: LiteralLookup | null,
): (view: EventView) => boolean {
  if (!all) {
    const merged: StringValue = {
      isNull: values.some((v) => v.isNull),
      sensitive: values.flatMap((v) => v.sensitive),
      insensitive: values.flatMap((v) => v.insensitive),
      literalIds: values.flatMap((v) => v.literalIds),
      requires: null,
    };
    return (view) => {
      const text = raw(view);
      if (text === undefined) return merged.isNull;
      if (merged.isNull && text === '') return true;
      return matchesString(merged, text, view, lower, literalsOf);
    };
  }
  return (view) => {
    const text = raw(view);
    for (const value of values) {
      if (value.isNull) {
        if (text !== undefined && text !== '') return false;
      } else if (text === undefined || !matchesString(value, text, view, lower, literalsOf)) {
        return false;
      }
    }
    return true;
  };
}

function combine<T>(items: T[], all: boolean, test: (item: T) => boolean): boolean {
  return all ? items.every(test) : items.some(test);
}

function requireStrings(values: RuleScalar[], modifier: string): string[] {
  return values.map((value) => {
    if (typeof value === 'string') return value;
    if (typeof value === 'number' && modifier === 're') return String(value);
    throw new UnsupportedRuleError(`modifier:${modifier}-value`, String(value));
  });
}

/** The address a text is, an IPv4 one when it is that one written as IPv6. */
export function parseIp(text: string | undefined): ipaddr.IPv4 | ipaddr.IPv6 | undefined {
  if (text === undefined) return undefined;
  const trimmed = text.trim();
  if (ipaddr.IPv4.isValidFourPartDecimal(trimmed)) return ipaddr.IPv4.parse(trimmed);
  if (!ipaddr.IPv6.isValid(trimmed)) return undefined;
  const v6 = ipaddr.IPv6.parse(trimmed);
  return v6.isIPv4MappedAddress() ? v6.toIPv4Address() : v6;
}

export type Network = [ipaddr.IPv4 | ipaddr.IPv6, number];

export function inNetwork(address: ipaddr.IPv4 | ipaddr.IPv6, [base, bits]: Network): boolean {
  return address.kind() === base.kind() && address.match(base, bits);
}

/** The bits of `::ffff:0:0/96`, where IPv6 has the addresses of IPv4. */
const MAPPED_BITS = 96;

/**
 * The network that a rule names; throws when it is none. Its address has to be written as the
 * ones of the events are. The library also reads `010.0.0.0` (in octal, so 8.0.0.0), `10` and
 * `0x0a.0.0.0`, and the rule would look in another network than the one its author wrote.
 */
function ruleNetwork(text: string): Network {
  const written = text.trim();
  const [address = ''] = written.split('/', 1);
  const isIpv4 = ipaddr.IPv4.isValidFourPartDecimal(address);
  if (!isIpv4 && !ipaddr.IPv6.isValid(address)) throw new Error('not an address');
  // An address alone is the network that has only that one, as in pySigma.
  const network = address === written ? `${address}/${isIpv4 ? 32 : 128}` : written;
  const [base, bits] = ipaddr.parseCIDR(network);
  // One of IPv4 written as IPv6 is looked for as the ones of the events are (`parseIp`).
  return base instanceof ipaddr.IPv6 && base.isIPv4MappedAddress() && bits >= MAPPED_BITS
    ? [base.toIPv4Address(), bits - MAPPED_BITS]
    : [base, bits];
}

const NUMERIC_TEXT = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/;

function toNumber(value: unknown): number | undefined {
  if (typeof value === 'number') return Number.isFinite(value) ? value : undefined;
  if (typeof value === 'string' && value.length <= 64 && NUMERIC_TEXT.test(value.trim())) {
    return Number(value.trim());
  }
  return undefined;
}

function compare(operator: string, left: number, right: number): boolean {
  switch (operator) {
    case 'lt':
      return left < right;
    case 'lte':
      return left <= right;
    case 'gt':
      return left > right;
    default:
      return left >= right;
  }
}

/** Whether what another field says is in this one, where the rule asks for it. */
function isIn(other: string | undefined, own: string, where: string | undefined): boolean {
  if (where === undefined) return other === own;
  // Nothing is in everything.
  if (other === undefined || other === '') return false;
  if (where === 'startswith') return own.startsWith(other);
  return where === 'endswith' ? own.endsWith(other) : own.includes(other);
}

/**
 * Compile one detection item. `key` is `field|mod|...`; an empty field (`'|all'`) or
 * `field: null` means a keyword item matched against `message`. A field with several values
 * (`EventView.each`) passes when one of them does.
 */
export function compileDetectionItem(
  field: string | null,
  modifiers: readonly string[],
  rawValue: unknown,
  literalIndex?: LiteralIndex,
): DetectionItem {
  const { negated } = planModifiers(modifiers);
  // What is not there tells nothing of an event that passes.
  const index = negated ? undefined : literalIndex;
  const item = compileForOneValue(field, modifiers, rawValue, index);
  if (field === null) return item;
  const slot = fieldSlot(field);
  const { test } = item;
  const passes = (view: EventView): boolean => {
    const each = view.mapped ? view.each(slot, field) : null;
    return each === null ? test(view) : each.some(test);
  };
  // As in pySigma, the opposite of all of it: a field that is not there is different too.
  return negated ? { ...item, test: (view) => !passes(view) } : { ...item, test: passes };
}

function compileForOneValue(
  field: string | null,
  modifiers: readonly string[],
  rawValue: unknown,
  literalIndex?: LiteralIndex,
): DetectionItem {
  const plan = planModifiers(modifiers);
  const values = toValueList(rawValue);
  const keyword = field === null;
  const slot = field === null ? -1 : fieldSlot(field);
  const raw: Getter = field === null ? (view) => view.message : (view) => view.textAt(slot, field);
  const lower: Getter =
    field === null ? (view) => view.lowerMessage : (view) => view.lowerAt(slot, field);

  if (keyword && plan.type !== 'string' && plan.type !== 're') {
    throw new UnsupportedRuleError('modifier:keyword', plan.type);
  }
  if (keyword && plan.negated) throw new UnsupportedRuleError('modifier:keyword', 'neq');

  const literals = literalIndex === undefined ? null : { index: literalIndex, slot, field };
  const requirement = (ofValues: readonly Requirement[]) =>
    plan.all ? requireAll(ofValues, literalIndex) : requireAny(ofValues);

  switch (plan.type) {
    case 'string': {
      const compiled = values.map((value) => compileStringValue(value, plan, keyword, literals));
      const literalsOf: LiteralLookup | null =
        literalIndex === undefined ? null : (view) => view.literals(literalIndex, slot, field);
      return {
        field,
        test: stringTest(compiled, plan.all, raw, lower, literalsOf),
        requires: requirement(compiled.map((value) => value.requires)),
      };
    }
    case 're': {
      const regexes = requireStrings(values, 're').map((pattern) =>
        compileRegex(pattern, plan.regexFlags),
      );
      return {
        field,
        test: (view) => {
          const text = raw(view);
          return text !== undefined && combine(regexes, plan.all, (re) => re.test(text));
        },
        requires: requirement(
          regexes.map(({ tree }) => requirementOf(piecesOfRegex(tree), literals)),
        ),
      };
    }
    case 'cidr': {
      const networks: Network[] = requireStrings(values, 'cidr').map((text) => {
        try {
          return ruleNetwork(text);
        } catch {
          throw new UnsupportedRuleError('modifier:cidr-value', text);
        }
      });
      return {
        field,
        test: (view) => {
          const address = parseIp(raw(view));
          return address !== undefined && combine(networks, plan.all, (n) => inNetwork(address, n));
        },
        requires: null,
      };
    }
    case 'exists': {
      const [expected] = values;
      if (values.length !== 1 || typeof expected !== 'boolean') {
        throw new UnsupportedRuleError('modifier:exists-value', String(expected));
      }
      const name = field ?? '';
      // Whatever it has, also nothing: the specification asks only whether it is there.
      return {
        field,
        test: (view) => (view.value(name) !== undefined) === expected,
        requires: null,
      };
    }
    case 'numeric': {
      const operator = plan.numericOperator ?? 'gte';
      const limits = values.map((value) => {
        const limit = toNumber(value);
        if (limit === undefined) {
          throw new UnsupportedRuleError('modifier:numeric-value', String(value));
        }
        return limit;
      });
      const name = field ?? '';
      return {
        field,
        test: (view) => {
          const number = toNumber(view.value(name));
          return (
            number !== undefined &&
            combine(limits, plan.all, (limit) => compare(operator, number, limit))
          );
        },
        requires: null,
      };
    }
    case 'fieldref': {
      const refs = requireStrings(values, 'fieldref');
      return {
        field,
        test: (view) => {
          const own = lower(view);
          if (own === undefined) return false;
          return combine(refs, plan.all, (ref) => isIn(view.lower(ref), own, plan.transforms[0]));
        },
        requires: null,
      };
    }
    case 'time': {
      const unit = plan.timeUnit ?? 'hour';
      const operator = plan.numericOperator;
      const [least, most] = TIME_LIMITS[unit];
      const wanted = values.map((value) => {
        const number = toNumber(value);
        if (number === undefined || !Number.isInteger(number) || number < least || number > most) {
          throw new UnsupportedRuleError('modifier:time-value', `${unit}: ${String(value)}`);
        }
        return number;
      });
      return {
        field,
        test: (view) => {
          const part = timePart(raw(view), unit);
          return (
            part !== undefined &&
            combine(wanted, plan.all, (number) =>
              operator === null ? part === number : compare(operator, part, number),
            )
          );
        },
        requires: null,
      };
    }
  }
}

/** Split `field|mod|mod` into the field (`null` for `''`) and its modifiers. */
export function splitDetectionKey(key: string): { field: string | null; modifiers: string[] } {
  const [field = '', ...modifiers] = key.split('|');
  return { field: field === '' ? null : field, modifiers };
}
