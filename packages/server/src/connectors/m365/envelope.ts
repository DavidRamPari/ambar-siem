/**
 * The line a record becomes for the `m365_audit` parser (ARCHITECTURE §4.9): the envelope
 * `{"domains": [...], "m365": <record>}` with the organization's mail domains from the
 * connector's settings.
 *
 * The parser reads at most a megabyte of a line, and keeps at most 32,767 characters of a value
 * and 256 entries of a collection. A record longer than the line limit is fitted first: strings
 * past 32,767 characters and arrays past 256 entries are cut, and nesting deeper than eight levels
 * is dropped. That loses nothing the parser keeps. One that is still too long, which somebody can
 * make with the words of a rule of their mailbox, is read up to there, and the domains come first
 * so that they are always read (S69).
 *
 * A record can also be nested deeper than `JSON.stringify` can write: parsing takes any
 * depth, writing is recursive and throws once the stack is used up, at a few thousand
 * levels. Such a record is fitted too, so writing never throws: one record no line can
 * hold must not fail its blob on every run until Microsoft drops it (S17-R04).
 */
import { MAX_FIELD_LENGTH } from '../../parsers/common.js';
import { MAX_JSON_LINE_LENGTH } from '../../parsers/json-line.js';

const MAX_ENTRIES = 256;
const MAX_DEPTH = 8;

function fit(value: unknown, depth: number): unknown {
  if (typeof value === 'string')
    return value.length > MAX_FIELD_LENGTH ? value.slice(0, MAX_FIELD_LENGTH) : value;
  if (typeof value !== 'object' || value === null) return value;
  if (depth >= MAX_DEPTH) return null;
  if (Array.isArray(value))
    return value.slice(0, MAX_ENTRIES).map((entry) => fit(entry, depth + 1));
  // The first properties only, without listing the rest: an object can hold millions.
  const kept: Array<[string, unknown]> = [];
  const object = value as Record<string, unknown>;
  for (const key in object) {
    if (!Object.hasOwn(object, key)) continue;
    kept.push([key, fit(object[key], depth + 1)]);
    if (kept.length >= MAX_ENTRIES) break;
  }
  // `fromEntries` defines each key as its own property, `__proto__` included, as JSON.parse did.
  return Object.fromEntries(kept);
}

/** `JSON.stringify`, or undefined for a value nested too deep to write. */
function written(value: unknown): string | undefined {
  try {
    return JSON.stringify(value);
  } catch {
    return undefined;
  }
}

/** The record as JSON text; one nested too deep to write whole is written fitted. */
export function recordText(record: Record<string, unknown>): string {
  return written(record) ?? JSON.stringify(fit(record, 0));
}

export function envelopeLine(record: Record<string, unknown>, domains: readonly string[]): string {
  const line = written({ domains, m365: record });
  return line !== undefined && line.length <= MAX_JSON_LINE_LENGTH
    ? line
    : JSON.stringify({ domains, m365: fit(record, 0) });
}
