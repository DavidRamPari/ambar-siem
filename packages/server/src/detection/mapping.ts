/**
 * The names that the rules use for what a log calls otherwise (S25, ARCHITECTURE §5.10).
 *
 * SigmaHQ's rules for a proxy, for DNS, for an antivirus and for a firewall are for no product:
 * they ask for `c-useragent` or `query`, and FortiOS writes `agent` and `qname`. pySigma has a
 * processing pipeline for each product, which writes the rule again with its names. Here a rule
 * is read once and looks at the events of every source, so it is the event that answers to both
 * names, and only to a rule: it is stored, searched and shown with those of its log. What was
 * stored before this answers too.
 *
 * What a rule asks for can be in the log in another form. A rule is written for the whole
 * address or for the path alone, so a field can have more than one value, and what a rule looks
 * for has to be in one of them. No value says more than the log does: when it does not name
 * something, neither does this.
 */
import type { FieldValue, LogSource, SourceType } from '@centinela/shared';
import { MAX_FIELD_LENGTH } from '../parsers/common.js';

/** What one of the rules' fields is in an event. */
export interface Reading {
  /** At least one. The first is the one to show. */
  readonly values: readonly FieldValue[];
  /** The fields of the log that they come from. */
  readonly from: readonly string[];
}

/** The value of a field of the log, by its own name. */
type Own = (name: string) => FieldValue | undefined;
/** Null when the log does not say it. */
export type FieldReader = (own: Own) => Reading | null;

/** By the name that the rules use, in lower case. */
export type FieldMapping = ReadonlyMap<string, FieldReader>;

export interface Mapping {
  readonly source: SourceType;
  /** The category of the rules, which the parser gives to the events that have these fields. */
  readonly category: string;
  readonly fields: FieldMapping;
  /** The names that the log and the rules share, in lower case: nothing has to be done. */
  readonly same: readonly string[];
}

/** Of a text that is a list, how many of its values are taken. */
const MAX_VALUES = 100;

/** FortiOS writes a field that it knows nothing about as an empty one. It says nothing either. */
function textOf(value: FieldValue | undefined): string | undefined {
  if (value === undefined || value === null) return undefined;
  const text = String(value);
  return text === '' || text === 'N/A' ? undefined : text;
}

/** A field of the log, as it is: the first of these that says something. */
const named =
  (...names: string[]): FieldReader =>
  (own) => {
    for (const name of names) {
      const text = textOf(own(name));
      if (text !== undefined) return { values: [text], from: [name] };
    }
    return null;
  };

/** A field of the log that is a list written as one text, of which as much is read as of any. */
const listed =
  (name: string, split: (text: string) => string[]): FieldReader =>
  (own) => {
    const text = textOf(own(name));
    if (text === undefined) return null;
    const values = [...new Set(split(text.slice(0, MAX_FIELD_LENGTH)))]
      .filter((value) => value !== '')
      .slice(0, MAX_VALUES);
    return values.length === 0 ? null : { values, from: [name] };
  };

const mapping = (fields: Readonly<Record<string, FieldReader>>): FieldMapping =>
  new Map(Object.entries(fields));

// ---- the web filter of a FortiGate ------------------------------------------------------------

interface Address {
  /** With the scheme and the host. */
  readonly whole: string;
  /** From the first slash on, with what is asked. */
  readonly path: string;
  readonly from: readonly string[];
}

const WITH_SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;

/**
 * FortiOS writes the whole address in `url`, and its older versions only the path, with the
 * host in `hostname`. A `HTTPS` in `service` is what tells one scheme from the other there.
 */
function addressOf(own: Own): Address | null {
  const url = textOf(own('url'));
  if (url === undefined) return null;
  const scheme = WITH_SCHEME.exec(url)?.[0];
  if (scheme !== undefined) {
    const start = url.slice(scheme.length).search(/[/?#]/);
    const path = start === -1 ? '/' : url.slice(scheme.length + start);
    return { whole: url, path: path.startsWith('/') ? path : `/${path}`, from: ['url'] };
  }
  const path = url.startsWith('/') ? url : `/${url}`;
  const host = textOf(own('hostname'));
  if (host === undefined) return { whole: path, path, from: ['url'] };
  const secure = textOf(own('service'))?.toLowerCase() === 'https';
  return {
    whole: `${secure ? 'https' : 'http'}://${host}${path}`,
    path,
    from: ['hostname', 'url'],
  };
}

/** Some rules ask for the whole address and some for the path, under the same name. */
const address: FieldReader = (own) => {
  const found = addressOf(own);
  if (found === null) return null;
  const { whole, path, from } = found;
  return { values: whole === path ? [whole] : [whole, path], from };
};

/** A part of the path, when it has it. */
const ofPath =
  (part: (path: string) => string | undefined): FieldReader =>
  (own) => {
    const path = addressOf(own)?.path;
    const value = path === undefined ? undefined : part(path);
    return value === undefined || value === '' ? null : { values: [value], from: ['url'] };
  };
const stemOf = (path: string) => /^[^?#]*/.exec(path)?.[0];
const stem = ofPath(stemOf);
const query = ofPath((path) => /^[^?#]*\?([^#]*)/.exec(path)?.[1]);
const extension = ofPath((path) => /\.([a-z0-9]{1,16})$/i.exec(stemOf(path) ?? '')?.[1]);

const FORTIGATE_ADDRESSES = {
  src_ip: named('srcip'),
  src_port: named('srcport'),
  dst_ip: named('dstip'),
  dst_port: named('dstport'),
};

/** `webfilter`, and `http-transaction`, which also has what the server answered. */
const FORTIGATE_WEB = mapping({
  ...FORTIGATE_ADDRESSES,
  'c-uri': address,
  'c-uri-stem': stem,
  'c-uri-query': query,
  'c-uri-extension': extension,
  'cs-uri': address,
  'cs-uri-stem': stem,
  'cs-uri-query': query,
  'cs-host': named('hostname'),
  // The same, under a name that the taxonomy keeps and asks not to use.
  'r-dns': named('hostname'),
  'cs-method': named('httpmethod'),
  'c-useragent': named('agent', 'useragent'),
  'cs-referrer': named('referralurl'),
  'sc-status': named('statuscode'),
  // `cs` is what the client sends to the server and `sc` what it gets, as the W3C defines them.
  'cs-bytes': named('sentbyte'),
  'sc-bytes': named('rcvdbyte'),
});

/** `unauthuser` is who the device saw at that address without asking them to sign in. */
const FORTIGATE_TRAFFIC = mapping({
  ...FORTIGATE_ADDRESSES,
  username: named('user', 'unauthuser'),
});

// ---- DNS --------------------------------------------------------------------------------------

/** `192.0.2.1, 192.0.2.2, +7 more not shown`: only the addresses of the answer are in the log. */
const FORTIGATE_DNS = mapping({
  ...FORTIGATE_ADDRESSES,
  query: named('qname'),
  record_type: named('qtype'),
  answer: listed('ipaddr', (text) =>
    text
      .split(',')
      .map((part) => part.trim())
      .filter((part) => !part.startsWith('+')),
  ),
});

/** Sysmon's event 22 says neither the type of the record nor, but for its addresses, the answer. */
const SYSMON_DNS = mapping({ query: named('QueryName') });

// ---- antivirus -------------------------------------------------------------------------------

const FORTIGATE_ANTIVIRUS = mapping({ ...FORTIGATE_ADDRESSES, signature: named('virus') });

/**
 * Where Microsoft Defender found it, each thing with its kind in front and the file inside a
 * container behind an arrow: `containerfile:_C:\a.zip; file:_C:\a.zip->b.exe`. A `;` can be in
 * the name of a file, so it only separates when another kind follows. What was downloaded has
 * the address and the process behind a bar, which no name of a file has.
 */
const placesOf = (text: string): string[] =>
  text.split(/; ?(?=[A-Za-z]{1,32}:_)/).map((part) => {
    const [, kind, place] = /^([A-Za-z]{1,32}):_(.*)$/s.exec(part.trim()) ?? [];
    if (kind === undefined || place === undefined) return part.trim();
    return kind.toLowerCase() === 'webfile' ? (place.split('|')[0] ?? '') : place;
  });

const DEFENDER = mapping({
  signature: named('ThreatName'),
  action: named('ActionName'),
  filename: listed('Path', placesOf),
});

// ---- all of them ------------------------------------------------------------------------------

const entry = (
  source: SourceType,
  category: string,
  fields: FieldMapping,
  same: readonly string[] = [],
): Mapping => ({ source, category, fields, same });

export const MAPPINGS: readonly Mapping[] = [
  entry('fortigate', 'proxy', FORTIGATE_WEB, ['action']),
  entry('fortigate', 'dns', FORTIGATE_DNS, ['action']),
  entry('fortigate', 'antivirus', FORTIGATE_ANTIVIRUS, ['action', 'filename']),
  entry('fortigate', 'firewall', FORTIGATE_TRAFFIC, ['action']),
  entry('windows_event', 'antivirus', DEFENDER),
  entry('windows_event', 'dns', SYSMON_DNS),
  entry('sysmon', 'dns', SYSMON_DNS),
];

const BY_SOURCE: ReadonlyMap<SourceType, readonly Mapping[]> = new Map(
  MAPPINGS.map(({ source }) => [source, MAPPINGS.filter((other) => other.source === source)]),
);

/** The names that an event answers to besides its own; null when it has no others. */
export function mappingOf(event: {
  readonly source?: SourceType | undefined;
  readonly logsources?: readonly LogSource[] | undefined;
}): FieldMapping | null {
  const { source, logsources } = event;
  const ofSource = source === undefined ? undefined : BY_SOURCE.get(source);
  if (ofSource === undefined || logsources === undefined) return null;
  return (
    ofSource.find(({ category }) => logsources.some((logsource) => logsource.category === category))
      ?.fields ?? null
  );
}
