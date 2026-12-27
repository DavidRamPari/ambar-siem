/**
 * What an event has that can be in a list (S27, ARCHITECTURE §5.13): addresses, names and hashes
 * of files, with the field that says each one. They are in the order in which they matter: a file
 * that is here says more than an address that was asked for, and where a machine goes says more
 * than who knocked on its door.
 */
import {
  MAX_ASKED_VALUES,
  THREAT_FIELDS,
  THREAT_INDICATOR_CATEGORY,
  type IndicatorKind,
  type LogSource,
  type NormalizedEvent,
} from '@centinela/shared';
import { normalizeIp } from '../parsers/common.js';
import { readDomain, readHash } from './read-value.js';

export interface EventValue {
  readonly kind: IndicatorKind;
  readonly value: string;
  readonly field: string;
}

type Event = Pick<NormalizedEvent, 'fields' | 'srcIp'>;

/** Every hash that Sysmon wrote of a file, `MD5=...,SHA256=...,IMPHASH=...`, or one alone. */
const HASHES = ['Hashes', 'analyticscksum', 'filehash'] as const;
/** The name that was asked for, or the one of whom the machine talked to. */
const DOMAINS = ['dns.question.name', 'destination.domain', 'hostname', 'qname'] as const;
/** What Sysmon writes that a name led to: `type:  5 other.example;::ffff:203.0.113.9;`. */
const ANSWERS = 'QueryResults';
/** Enough for any real answer. Whoever answers a question chooses how long it is. */
const MAX_ANSWERS = 50;

/** The fields that a value can be in, for whoever looks at many events at once. */
export const VALUE_FIELDS = [...HASHES, ...DOMAINS, ANSWERS, 'destination.ip'] as const;

/** The same with who asked, together those that say as much, and first those that say most. */
const BY_WEIGHT: ReadonlyArray<readonly string[]> = [
  HASHES,
  DOMAINS,
  [ANSWERS],
  ['destination.ip'],
  ['source.ip'],
];

/**
 * The fields that say less than this one. An event has one mark, and one of them gives its place
 * to what a newer list says of this field (S55).
 */
export const saysLessThan = (field: string): string[] =>
  BY_WEIGHT.slice(BY_WEIGHT.findIndex((those) => those.includes(field)) + 1).flat();

const textOf = ({ fields }: Event, field: string): string | undefined => {
  const value = fields[field];
  return typeof value === 'string' && value !== '' && value !== '-' ? value : undefined;
};

export function valuesOf(event: Event): EventValue[] {
  const found: EventValue[] = [];
  const add = (kind: IndicatorKind, value: string | undefined, field: string) => {
    if (value === undefined) return;
    if (!found.some((other) => other.kind === kind && other.value === value)) {
      found.push({ kind, value, field });
    }
  };
  for (const field of HASHES) {
    for (const part of (textOf(event, field) ?? '').split(',')) {
      // The hash of what a program imports is not the one of its file, and many files share it.
      if (!/^\s*imphash=/i.test(part)) {
        add('file', readHash(part.slice(part.indexOf('=') + 1)), field);
      }
    }
  }
  for (const field of DOMAINS) add('domain', readDomain(textOf(event, field) ?? ''), field);
  const answers = (textOf(event, ANSWERS) ?? '').split(';', MAX_ANSWERS);
  for (const answer of answers) {
    const other = /^type: +\d+ (.+)$/.exec(answer.trim())?.[1];
    if (other !== undefined) add('domain', readDomain(other), ANSWERS);
    else if (answer.trim() !== '') add('address', normalizeIp(answer), ANSWERS);
  }
  // The parsers write these two in the one way that the lists do.
  add('address', textOf(event, 'destination.ip'), 'destination.ip');
  add('address', event.srcIp, 'source.ip');
  return found;
}

/** The first `MAX_ASKED_VALUES` that are different. */
export function differentValues(values: readonly EventValue[]): EventValue[] {
  const byName = new Map<string, EventValue>();
  for (const value of values) {
    const name = `${value.kind} ${value.value}`;
    if (!byName.has(name) && byName.size < MAX_ASKED_VALUES) byName.set(name, value);
  }
  return [...byName.values()];
}

/** What makes the rules for indicators look at an event. */
const LOGSOURCE: LogSource = { category: THREAT_INDICATOR_CATEGORY };

/** The logsources of an event, with the one that says that it has something of a list. */
export function withIndicatorLogsource(
  logsources: LogSource[],
  fields: NormalizedEvent['fields'],
): LogSource[] {
  const has = fields[THREAT_FIELDS.value] !== undefined;
  const says = logsources.some(({ category }) => category === LOGSOURCE.category);
  return has && !says ? [...logsources, LOGSOURCE] : logsources;
}
