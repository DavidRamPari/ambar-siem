/**
 * Helpers shared by the parsers: input sanitizing, length caps, IP normalization and the
 * construction of a `NormalizedEvent` with its ECS-style base fields (ARCHITECTURE §3.1).
 */
import {
  MAX_MESSAGE_LENGTH,
  type EventCategory,
  type FieldValue,
  type LogSource,
  type Outcome,
  type SourceType,
} from '@centinela/shared';
import ipaddr from 'ipaddr.js';
import type { ParseResult } from '../pipeline/types.js';

/**
 * Longest line a parser looks at. Longer input is cut before parsing, which bounds the
 * work per line; `message` and every string field are cut further.
 */
export const MAX_LINE_LENGTH = 65_536;

/**
 * Longest text stored in a field (S70, ARCHITECTURE §5.6). Whoever is watched writes it and can put
 * anything before what a rule looks for, so past the cut nobody sees what they do. Windows takes no
 * longer command, and PowerShell logs a script in pieces of up to 20,000 characters. `message` is
 * the line, whose parts are in the fields, and keeps 8,192.
 */
export const MAX_FIELD_LENGTH = 32_767;

/**
 * Longest `user` (and `user.name`) an event keeps. `events.user_name` has a btree index,
 * and PostgreSQL refuses an index entry over 2,704 bytes: a longer name that does not
 * compress failed the insert of its whole batch, and a shipper that sends the batch again
 * failed again, forever (S16-R01). 512 UTF-16 code units are at most 1,536 bytes of UTF-8;
 * real account names are far shorter.
 */
export const MAX_USER_LENGTH = 512;

/**
 * The most text that an event keeps in all its fields together (S69). It is what one could have
 * when a line had 65,536 characters at most: what it says, and most of that again under its ECS
 * names. A line can now have a megabyte, and somebody else writes it. An event of Windows has half
 * of this at most, counted twice, so none loses anything.
 */
export const MAX_FIELDS_LENGTH = 131_072;

/** The field and the value of an event that has not all that its line said (S15-R01, S70). */
export const LOG_FLAGS_FIELD = 'log.flags';
export const TRUNCATED_FLAG = 'truncated';

/**
 * Make an attacker-controlled line safe to store: cap its length, replace NUL characters
 * (PostgreSQL `text` and `jsonb` reject them) and lone surrogates with U+FFFD.
 */
export function sanitizeLine(line: string, max: number = MAX_LINE_LENGTH): string {
  const capped = line.length > max ? line.slice(0, max) : line;
  return toWellFormed(capped.replaceAll('\u0000', '\uFFFD'));
}

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

/** `String.prototype.toWellFormed` (ES2024; the repository targets ES2023 typings). */
export function toWellFormed(value: string): string {
  return value.replace(LONE_SURROGATE, '\uFFFD');
}

/**
 * A text without the NUL character, which PostgreSQL takes neither in `text` nor in `jsonb`.
 * `sanitizeLine` takes it out of a line, and a parser that decodes something of that line, as the
 * query of a web request (`%00`), can make one again. PostgreSQL then refuses the event, and an
 * event that it refuses is never evaluated: the line of whoever wrote it would not be there.
 */
export function withoutNul(value: string): string {
  return value.includes('\u0000') ? value.replaceAll('\u0000', '\uFFFD') : value;
}

/** Any half of a surrogate pair, alone or not. Most texts have none, and are not looked at twice. */
const HALF_OF_A_PAIR = /[\uD800-\uDFFF]/;

/**
 * A text as PostgreSQL keeps it: without the NUL character and without half a surrogate pair,
 * which it refuses in `jsonb`. JSON writes both as escapes (`\u0000`, `\ud800`), so a parser that
 * reads a line of JSON makes them out of a line that has neither (unseen review, R08).
 */
export function storable(value: string): string {
  const text = withoutNul(value);
  return HALF_OF_A_PAIR.test(text) ? toWellFormed(text) : text;
}

/** Cut a string to `max` characters without leaving half a surrogate pair. */
export function truncate(value: string, max: number = MAX_FIELD_LENGTH): string {
  return value.length > max ? toWellFormed(value.slice(0, max)) : value;
}

/**
 * How long each of some texts may be, for all of them to fit in `room`. Those that are longer
 * than their share are cut to the same length and the others are whole, so a long one never
 * leaves another without what it says.
 */
export function fairLength(lengths: readonly number[], room: number): number {
  const ascending = [...lengths].sort((a, b) => a - b);
  let left = room;
  for (const [i, length] of ascending.entries()) {
    const share = Math.floor(left / (ascending.length - i));
    if (length > share) return share;
    left -= length;
  }
  return Infinity;
}

/** Cuts the texts of an event that has more than it can keep. */
function fitFields(fields: Record<string, FieldValue>): void {
  const texts = Object.entries(fields).flatMap(([name, value]) =>
    typeof value === 'string' ? [{ name, value }] : [],
  );
  const most = fairLength(
    texts.map(({ value }) => value.length),
    MAX_FIELDS_LENGTH,
  );
  for (const { name, value } of texts) fields[name] = truncate(value, most);
}

/**
 * Normalize an IPv4 or IPv6 address: strip brackets and zone, convert IPv4-mapped IPv6 to
 * IPv4, compress IPv6 (RFC 5952). Returns undefined for anything that is not an address
 * (for example a host name in `rhost=`).
 */
export function normalizeIp(raw: string): string | undefined {
  let text = raw.trim();
  if (text.startsWith('[') && text.endsWith(']')) text = text.slice(1, -1);
  const zone = text.indexOf('%');
  if (zone !== -1) text = text.slice(0, zone);
  if (text === '' || text.length > 64) return undefined;
  if (ipaddr.IPv4.isValidFourPartDecimal(text)) return ipaddr.IPv4.parse(text).toString();
  if (!ipaddr.IPv6.isValid(text)) return undefined;
  const parsed = ipaddr.IPv6.parse(text);
  return parsed.isIPv4MappedAddress()
    ? parsed.toIPv4Address().toString()
    : parsed.toRFC5952String();
}

/** A TCP/UDP port number, or undefined. */
export function parsePort(raw: string | undefined): number | undefined {
  if (raw === undefined || !/^\d{1,5}$/.test(raw)) return undefined;
  const port = Number(raw);
  return port <= 65535 ? port : undefined;
}

/** Non-negative integer from a digit string, or undefined. */
export function parseCount(raw: string | undefined): number | undefined {
  if (raw === undefined || !/^\d{1,15}$/.test(raw)) return undefined;
  return Number(raw);
}

export interface EventDraft {
  ts: number;
  source: SourceType;
  host: string;
  logsources: LogSource[];
  category: EventCategory;
  action: string;
  outcome: Outcome;
  user?: string | undefined;
  srcIp?: string | undefined;
  srcPort?: number | undefined;
  /** The sanitized line; cut to `MAX_MESSAGE_LENGTH` here. */
  message: string;
  /** Source-specific fields; `undefined` values are dropped, strings are cut. */
  fields: Record<string, FieldValue | undefined>;
}

/**
 * The logs whose line is what a program wrote, and not a list of fields. What a line says after
 * its first `MAX_MESSAGE_LENGTH` characters was in nothing that a rule looks at, and nothing said
 * so: a command behind 8,300 spaces passed unseen (unseen review). So a longer one is a field too,
 * as much of it as of any other, and one that does not fit there is marked as cut (S77). An event
 * of Sysmon has all that it says in its fields.
 */
const WRITTEN_BY_PROGRAMS: ReadonlySet<SourceType> = new Set([
  'linux_auth',
  'journald',
  'syslog',
  'mikrotik',
]);
export const WHOLE_LINE_FIELD = 'event.original';

/**
 * Build a successful parse result. Adds the ECS-style base fields (`event.*`, `host.name`,
 * `user.name`, `source.ip`, `source.port`) so rules can rely on them for every source.
 */
export function buildEvent(draft: EventDraft): ParseResult {
  const given =
    draft.message.length > MAX_MESSAGE_LENGTH &&
    WRITTEN_BY_PROGRAMS.has(draft.source) &&
    draft.fields['event.code'] === undefined
      ? { ...draft.fields, [WHOLE_LINE_FIELD]: draft.message }
      : draft.fields;
  // Whatever a parser did with its line, nothing of the event has what the database refuses.
  const host = truncate(storable(draft.host), 255);
  const user =
    draft.user === undefined || draft.user === ''
      ? undefined
      : truncate(storable(draft.user), MAX_USER_LENGTH);
  const fields: Record<string, FieldValue> = {
    'event.action': draft.action,
    'event.outcome': draft.outcome,
    'event.category': draft.category,
    'host.name': host,
  };
  if (user !== undefined) fields['user.name'] = user;
  if (draft.srcIp !== undefined) fields['source.ip'] = draft.srcIp;
  if (draft.srcPort !== undefined) fields['source.port'] = draft.srcPort;
  let length = 0;
  let cut = false;
  for (const [key, value] of Object.entries(given)) {
    if (typeof value === 'string') {
      const kept = truncate(storable(value));
      length += kept.length;
      cut ||= kept.length < value.length;
      fields[key] = kept;
    } else if (value !== undefined) fields[key] = value;
  }
  if (length > MAX_FIELDS_LENGTH) {
    fitFields(fields);
    cut = true;
  }
  if (cut) fields[LOG_FLAGS_FIELD] = TRUNCATED_FLAG;
  return {
    ok: true,
    event: {
      ts: new Date(draft.ts).toISOString(),
      source: draft.source,
      host,
      logsources: draft.logsources,
      category: draft.category,
      action: draft.action,
      outcome: draft.outcome,
      ...(user === undefined ? {} : { user }),
      ...(draft.srcIp === undefined ? {} : { srcIp: draft.srcIp }),
      ...(draft.srcPort === undefined ? {} : { srcPort: draft.srcPort }),
      message: truncate(storable(draft.message), MAX_MESSAGE_LENGTH),
      fields,
    },
  };
}

export function reject(reason: string): ParseResult {
  return { ok: false, reason };
}
