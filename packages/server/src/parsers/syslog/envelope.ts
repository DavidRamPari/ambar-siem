/**
 * What the `syslog` and `fortigate` parsers read (ARCHITECTURE §4.5): either a syslog
 * message as text, from a file or a shipper, or the envelope the collector wraps each
 * message in, one JSON object per line:
 *
 *   {"message":"<38>Oct 21 14:03:12 ...","product":"linux","transport":"udp",
 *    "peer":"10.0.4.7","received":"2026-10-21T14:03:12.481Z","hosts":["web-*"]}
 *
 * The envelope carries what only the collector knows: the product configured for the
 * sender, how the message arrived (`udp` can be forged, `mtls` is the only transport that
 * authenticates the sender), the sender's address, when the message was received, so a
 * message that waited in the collector's spool keeps its receive time, and the hosts the
 * sender's messages may name. Other keys are ignored, so a newer collector can add some.
 *
 * `hosts` is how one sender is kept from writing events for another's host (S16-R08): all
 * senders share the collector's token, so the token's scope cannot tell them apart. The
 * collector writes the list from its configuration; a sender controls only the text of
 * `message`, a JSON string, and cannot add or change a key. The two parsers check the host
 * they take from a message against it (`hostOf`), where the host is read.
 *
 * `host` is for a sender that is one host whatever its messages say (S65): many devices write
 * their address for a name, or none at all. Its events are of that host, and the name that a
 * message gives stays in its fields.
 */
import { z } from 'zod';
import { hostMatches } from '../../ingest/scope.js';
import { normalizeIp, sanitizeLine } from '../common.js';
import { MAX_JSON_LINE_LENGTH } from '../json-line.js';
import { parseRfc3339Time } from '../time.js';

export const SYSLOG_TRANSPORTS = ['udp', 'tcp', 'tls', 'mtls'] as const;
export type SyslogTransport = (typeof SYSLOG_TRANSPORTS)[number];

/** A Sigma `product`: lower-case, as SigmaHQ writes them (`linux`, `fortigate`). */
export const PRODUCT_NAME = /^[a-z][a-z0-9_-]{0,31}$/;

/** Most host patterns an envelope may carry; the collector allows a sender as many. */
export const MAX_ENVELOPE_HOSTS = 32;

/**
 * A host a sender's messages may name: a host name as a syslog header writes it (`:` for
 * an IPv6 address), or the start of one followed by `*`. The patterns of a token's hosts
 * (ARCHITECTURE §9), compared the same way: as text, never compiled as a regex.
 */
const HOST_PATTERN = /^[A-Za-z0-9._:-]*\*?$/;
const HOST_NAME = /^[A-Za-z0-9._:-]+$/;

/** A message names a host its sender may not write for (S16-R08, `SyslogMeta.hosts`). */
export const HOST_NOT_ALLOWED_FOR_SENDER_REASON = 'host not allowed for this sender';

const envelopeSchema = z.object({
  message: z.string().min(1),
  product: z.string().regex(PRODUCT_NAME).optional(),
  transport: z.enum(SYSLOG_TRANSPORTS).optional(),
  peer: z.string().max(64).optional(),
  received: z.string().max(40).optional(),
  host: z.string().max(255).regex(HOST_NAME).optional(),
  hosts: z
    .array(z.string().min(1).max(256).regex(HOST_PATTERN))
    .min(1)
    .max(MAX_ENVELOPE_HOSTS)
    .optional(),
});

export interface SyslogMeta {
  product?: string;
  transport?: SyslogTransport;
  /** The sender's address as the collector saw it, normalized. */
  peer?: string;
  /** When the collector received the message. */
  received?: Date;
  /**
   * The hosts the sender's messages may name, lower-cased: exact names or prefixes ending
   * in `*`. Absent for a line that is not an envelope and for an envelope without the key
   * (a shipper's own, an older collector's): only the token's scope applies then.
   */
  hosts?: readonly string[];
  /** The one host that the sender is, whatever name its messages give (S65). */
  host?: string;
}

/**
 * Whose event a message is: the host that its sender is, when the collector says that it is one;
 * else the one that the message names (`named`), which its sender's `hosts` have to allow; else
 * the request's, which is the collector's own word. Undefined for a name that is not allowed.
 */
export function hostOf(
  meta: SyslogMeta,
  named: string | undefined,
  requested: string,
): string | undefined {
  if (meta.host !== undefined) return meta.host;
  if (named === undefined) return requested;
  const allowed =
    meta.hosts === undefined || meta.hosts.some((pattern) => hostMatches(pattern, named));
  return allowed ? named : undefined;
}

export interface SyslogInput {
  /** The syslog message, sanitized: no NUL, no lone surrogate, no trailing CR or LF. */
  text: string;
  meta: SyslogMeta;
}

/** Read one input line: an envelope when it starts with `{`, a syslog message otherwise. */
export function readSyslogInput(raw: string): SyslogInput | string {
  if (!raw.trimStart().startsWith('{')) {
    // A text line is cut like every other line (`sanitizeLine`); half an envelope is not JSON.
    const text = trimEnd(sanitizeLine(raw));
    return text.trim() === '' ? 'empty line' : { text, meta: {} };
  }
  // The collector takes messages of up to 64 KB, and a control character is six as JSON. Whose
  // hosts it may name comes after the message, so what was cut of one is not read (S69).
  if (raw.length > MAX_JSON_LINE_LENGTH) return 'line too long';
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return 'invalid JSON';
  }
  const parsed = envelopeSchema.safeParse(value);
  if (!parsed.success) return 'invalid syslog envelope';
  const { message, product, transport, peer, received, hosts, host } = parsed.data;
  const text = trimEnd(sanitizeLine(message));
  if (text.trim() === '') return 'empty line';
  const meta: SyslogMeta = {};
  if (product !== undefined) meta.product = product;
  if (transport !== undefined) meta.transport = transport;
  // The pattern allows ASCII only, so this is the lower case hosts are compared in.
  if (hosts !== undefined) meta.hosts = hosts.map((pattern) => pattern.toLowerCase());
  if (host !== undefined) meta.host = host;
  if (peer !== undefined) {
    const address = normalizeIp(peer);
    if (address === undefined) return 'invalid syslog envelope';
    meta.peer = address;
  }
  if (received !== undefined) {
    // Only a full timestamp with its offset: the collector writes `toISOString()`.
    const ms = /[Zz]$|[+-]\d{2}:\d{2}$/.test(received)
      ? parseRfc3339Time(received, 'UTC')
      : undefined;
    if (ms === undefined) return 'invalid syslog envelope';
    meta.received = new Date(ms);
  }
  return { text, meta };
}

/**
 * Senders end messages with LF, CRLF or NUL (the last is already U+FFFD). A loop, not a
 * regex: `[\r\n]+$` would rescan a long run of them in the middle of a line at every start.
 */
function trimEnd(text: string): string {
  let end = text.length;
  while (end > 0) {
    const code = text.charCodeAt(end - 1);
    if (code !== 0x0d && code !== 0x0a && code !== 0xfffd) break;
    end -= 1;
  }
  return end === text.length ? text : text.slice(0, end);
}
