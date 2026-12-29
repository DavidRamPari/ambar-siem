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
import {
  WEB_LOG_SOURCES,
  type FieldValue,
  type LogSource,
  type SourceType,
} from '@centinela/shared';
import { MAX_FIELD_LENGTH } from '../parsers/common.js';
import { addressOf, type Address } from '../parsers/web/address.js';

/** What one of the rules' fields is in an event. */
export interface Reading {
  /** At least one. The first is the one to show. */
  readonly values: readonly FieldValue[];
  /** The fields of the log that they come from; none when it is only the one of that name. */
  readonly from: readonly string[];
  /** The first is what the log says, and the others only what it is as good as for a rule. */
  readonly countsAs?: true;
  /** The address that the values are of, for whoever has to say which of them the log has. */
  readonly address?: Address;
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

// ---- the log of a web server --------------------------------------------------------------------

/** The last address that was read: the fields of a rule and its line ask for the same one. */
let last: { path: string; query: string | undefined; address: Address } | undefined;

/** The address that a request asked for; null in a line that has no request. */
export function requestAddress(own: Own): Address | null {
  const [path, query] = [own('cs-uri-stem'), own('cs-uri-query')];
  if (typeof path !== 'string') return null;
  const asked = typeof query === 'string' ? query : undefined;
  if (last?.path !== path || last.query !== asked) {
    last = { path, query: asked, address: addressOf(path, asked) };
  }
  return last.address;
}

const ofRequest =
  (from: readonly string[], pick: (address: Address) => readonly FieldValue[]): FieldReader =>
  (own) => {
    const address = requestAddress(own);
    return address === null ? null : { values: pick(address), from, address };
  };

const GET = 'GET';

/**
 * 33 of SigmaHQ's rules for the web ask for a `GET`, the ones for an SQL injection and for a script
 * among them. What they look for is in the address, and an application reads that whatever the
 * method is: PHP has it in `$_GET` when it is posted, and nginx and Apache pass on a method that
 * nobody has heard of. So a request that asks for something after its `?` counts as a `GET` too
 * (S77). The other way round there is nothing to say: a `GET` has no body.
 */
const requestMethod: FieldReader = (own) => {
  const [method, query] = [own('cs-method'), own('cs-uri-query')];
  if (typeof method !== 'string') return null;
  const asks = typeof query === 'string' && query !== '';
  return asks && method.toUpperCase() !== GET
    ? { values: [method, GET], from: [], countsAs: true }
    : { values: [method], from: [] };
};

/**
 * For the W3C `cs-uri-query` is what comes after the `?`, and so it is for some rules. For most of
 * SigmaHQ's it is all that was asked for: 49 of its 87 rules for a web server look for a path in
 * it, and hardly any of them ever matched a log (S75). So it is both, and of an address that
 * asks for nothing also nothing, which some rules leave out.
 *
 * It is the path alone too. Six of those rules say how the address ends, or all that it is, and
 * for five of them that is the path. A server answers the same to `/mgmt/tm/util/bash?x=1`, and
 * with anything asked after the path none of the five saw it (before-next review, R05).
 */
const WEB_SERVER = mapping({
  'cs-method': requestMethod,
  'cs-uri': ofRequest(['url.original'], ({ wholes }) => wholes),
  'cs-uri-stem': ofRequest([], ({ paths }) => paths),
  'cs-uri-query': ofRequest(['url.original'], ({ queries, wholes, paths }) =>
    queries.length === 0 ? [null, ...wholes] : [...queries, ...wholes, ...paths],
  ),
  'cs-referrer': named('cs-referer'),
});
/** Those that the parsers write with the name that the rules use (ARCHITECTURE §3.1). */
const WEB_SERVER_SAME = [
  ...['c-ip', 'cs-host', 'cs-referer', 'cs-user-agent', 'cs-username'],
  ...['cs-version', 'sc-bytes', 'sc-status', 'http.response.status_code', 'log.flags'],
];

// ---- the web filter of a FortiGate ------------------------------------------------------------

interface FilteredAddress {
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
function filteredAddress(own: Own): FilteredAddress | null {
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

const stemOf = (path: string): string => /^[^?#]*/.exec(path)?.[0] ?? '';
const queryOf = (path: string) => /^[^?#]*\?([^#]*)/.exec(path)?.[1];

/** The address as it is in the log, and as whoever answers it reads it (S75). */
const filteredReadings = (path: string): Address => addressOf(stemOf(path), queryOf(path));

/** Some rules ask for the whole address and some for the path, under the same name. */
const address: FieldReader = (own) => {
  const found = filteredAddress(own);
  if (found === null) return null;
  const { whole, path, from } = found;
  const readings = filteredReadings(path);
  const values = [...new Set([whole, path, ...readings.wholes.slice(1)])];
  return { values, from, address: readings };
};

/** A part of the path, when it has it. */
const ofPath =
  (part: (path: string) => readonly string[]): FieldReader =>
  (own) => {
    const path = filteredAddress(own)?.path;
    const values = path === undefined ? [] : part(path).filter((value) => value !== '');
    return values.length === 0 ? null : { values, from: ['url'] };
  };
/** The same, as it is in the log and as whoever answers it reads it. */
const ofReadings =
  (part: (address: Address) => readonly string[]): FieldReader =>
  (own) => {
    const path = filteredAddress(own)?.path;
    if (path === undefined) return null;
    const readings = filteredReadings(path);
    const values = part(readings).filter((value) => value !== '');
    return values.length === 0 ? null : { values, from: ['url'], address: readings };
  };
const stem = ofReadings(({ paths }) => paths);
const query = ofReadings(({ queries }) => queries);
const extension = ofPath((path) => {
  const name = /\.([a-z0-9]{1,16})$/i.exec(stemOf(path))?.[1];
  return name === undefined ? [] : [name];
});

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

// ---- sudo ------------------------------------------------------------------------------------

/**
 * What sudo itself calls the parts of its line, `USER=root ; COMMAND=/usr/bin/id`, which is how
 * SigmaHQ's rule for it asks for them (S76). It is the only rule of theirs that names a field of
 * what a program of Linux says, so it goes by the service of the rule and has no category.
 */
export const SUDO = mapping({
  user: named('sudo.target_user'),
  command: named('sudo.command'),
  pwd: named('sudo.pwd'),
  tty: named('sudo.tty'),
});
export const SUDO_SERVICE = 'sudo';
/** The logs that a line of sudo comes in. */
const WITH_SUDO: ReadonlySet<SourceType> = new Set(['linux_auth', 'journald', 'syslog']);

// ---- all of them ------------------------------------------------------------------------------

const entry = (
  source: SourceType,
  category: string,
  fields: FieldMapping,
  same: readonly string[] = [],
): Mapping => ({ source, category, fields, same });

export const MAPPINGS: readonly Mapping[] = [
  ...WEB_LOG_SOURCES.map((source) => entry(source, 'webserver', WEB_SERVER, WEB_SERVER_SAME)),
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
  if (source === undefined || logsources === undefined) return null;
  if (WITH_SUDO.has(source)) {
    return logsources.some(({ service }) => service === SUDO_SERVICE) ? SUDO : null;
  }
  const ofSource = BY_SOURCE.get(source);
  if (ofSource === undefined) return null;
  return (
    ofSource.find(({ category }) => logsources.some((logsource) => logsource.category === category))
      ?.fields ?? null
  );
}
