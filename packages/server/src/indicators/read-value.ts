/**
 * What a list calls dangerous, written in one way (S27, ARCHITECTURE §5.13): an address, a
 * network, a domain, or the hash of a file. The values of an event are written the same way, so
 * looking for one in the lists is looking for a text.
 */
import type { IndicatorKind, IndicatorProblemCode } from '@centinela/shared';
import ipaddr from 'ipaddr.js';
import { networkOf } from '../context/addresses.js';
import { normalizeIp } from '../parsers/common.js';

export interface IndicatorValue {
  readonly kind: IndicatorKind;
  readonly value: string;
}

export type ReadValue = IndicatorValue | { readonly problem: IndicatorProblemCode };

const wrong = (problem: IndicatorProblemCode): ReadValue => ({ problem });

/** One with more addresses would be of half of the internet. */
export const WIDEST_NETWORK = { 4: 8, 6: 16 } as const;

const BITS = { ipv4: 32, ipv6: 128 } as const;

/**
 * Whether nobody on the internet has it: one of a home, of a carrier, of the machine itself. Those
 * of documentation are nobody's either and do no harm: the demo and the tests are written with them.
 */
function isNotPublic(address: string): boolean {
  const network = networkOf(address);
  return network !== 'public' && network !== 'documentation';
}

/** An address, alone or with the length of its network. */
function readNetwork(text: string): ReadValue | undefined {
  const [written = '', length, more] = text.split('/');
  const address = normalizeIp(written);
  if (address === undefined || more !== undefined) return undefined;
  const kind = ipaddr.parse(address).kind();
  const bits = BITS[kind];
  if (length === undefined) {
    return isNotPublic(address) ? wrong('not-public') : { kind: 'address', value: address };
  }
  if (!/^\d{1,3}$/.test(length) || Number(length) > bits) return undefined;
  const wanted = Number(length);
  if (wanted < WIDEST_NETWORK[kind === 'ipv4' ? 4 : 6]) return wrong('wide');
  const first = firstOf(address, wanted);
  if (isNotPublic(first)) return wrong('not-public');
  return { kind: 'address', value: wanted === bits ? first : `${first}/${wanted}` };
}

/** The first address of the network of so many bits that an address is in. */
export function firstOf(address: string, length: number): string {
  const parsed = ipaddr.parse(address);
  const bytes = parsed.toByteArray().map((byte, i) => {
    const kept = Math.min(8, Math.max(0, length - i * 8));
    return byte & (0xff << (8 - kept)) & 0xff;
  });
  const first = ipaddr.fromByteArray(bytes);
  return first instanceof ipaddr.IPv6 ? first.toRFC5952String() : first.toString();
}

const HASH = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/;
/** The hash of nothing, by each of the three: every empty file has it. */
const EMPTY_FILE: ReadonlySet<string> = new Set([
  'd41d8cd98f00b204e9800998ecf8427e',
  'da39a3ee5e6b4b0d3255bfef95601890afd80709',
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
]);

export function readHash(text: string): string | undefined {
  const hash = text.trim().toLowerCase();
  return HASH.test(hash) ? hash : undefined;
}

const LABEL = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;
const MAX_DOMAIN_LENGTH = 253;

/**
 * A name of the internet, in lower case, without the dot that ends it and in the letters that DNS
 * has. Undefined when it is something else: a name of one word, or an address.
 */
export function readDomain(text: string): string | undefined {
  let name = text.trim().toLowerCase();
  if (name.endsWith('.')) name = name.slice(0, -1);
  if (name.length === 0 || name.length > 2 * MAX_DOMAIN_LENGTH) return undefined;
  if (/[^\x21-\x7e]/.test(name)) {
    // `url.domainToASCII` in the browser's own terms, and nothing that is not a name passes it.
    if (/[\s/\\?#@:%[\]]/.test(name)) return undefined;
    try {
      name = new URL(`http://${name}/`).hostname;
    } catch {
      return undefined;
    }
  }
  if (name.length > MAX_DOMAIN_LENGTH) return undefined;
  const labels = name.split('.');
  const last = labels.at(-1) ?? '';
  // The last word of a name is never a number: this is what tells it from a wrong address.
  if (labels.length < 2 || /^\d+$/.test(last) || last.length < 2) return undefined;
  return labels.every((label) => LABEL.test(label)) ? name : undefined;
}

/** `com.pe`, `co.uk`: under these there is a whole country. */
const COUNTRY_WIDE =
  /^(?:com?|net|org|gob|gov|gub|edu|ac|mil|nom|ne|or|go|gen|info|biz|sch|id)\.[a-z]{2}$/;

/** What people do to an address so that nobody opens it by mistake: `evil[.]example`. */
const unmasked = (text: string): string =>
  text.replace(/\[\.\]|\(\.\)|\[dot\]/gi, '.').replace(/^hxxp/i, 'http');

const PORT = /^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/;
const BRACKETED = /^\[([0-9a-f:.]+)\](?::\d{1,5})?$/i;

/** What one entry of a list says, or why it cannot be used. */
export function readIndicator(written: string): ReadValue {
  const text = unmasked(written.trim());
  if (text === '') return wrong('unknown');
  // A whole address of the web is often a page of a site that does no harm.
  if (/^[a-z][a-z0-9+.-]{1,20}:\/\//i.test(text)) return wrong('url');
  const hash = readHash(text);
  if (hash !== undefined) {
    return EMPTY_FILE.has(hash) ? wrong('empty-file') : { kind: 'file', value: hash };
  }
  const alone = PORT.exec(text)?.[1] ?? BRACKETED.exec(text)?.[1] ?? text;
  const network = readNetwork(alone);
  if (network !== undefined) return network;
  if (alone.includes('/')) return wrong(/^[\d.:a-f]+(?:\/\d+)+$/i.test(alone) ? 'unknown' : 'url');
  const domain = readDomain(text.startsWith('*.') ? text.slice(2) : text);
  if (domain === undefined) {
    return wrong(/^\*?\.?[a-z0-9-]{1,63}\.?$/i.test(text) ? 'one-word' : 'unknown');
  }
  return COUNTRY_WIDE.test(domain) ? wrong('wide') : { kind: 'domain', value: domain };
}
