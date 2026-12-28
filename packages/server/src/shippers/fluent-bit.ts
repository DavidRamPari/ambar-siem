/**
 * The Fluent Bit configuration of a host (S14, ARCHITECTURE §2.5): one pure function from
 * validated options to the text of `fluent-bit.yaml`, so a snapshot test covers every
 * combination of system and sources.
 *
 * - Linux: `tail` of the auth log and the web logs, the raw line under `message` and the file
 *   of a web log under `file` (what a `line` source reads from an NDJSON object, §9); or, in
 *   place of the auth log, the systemd journal with the `systemd` input, each entry as journald
 *   names its fields, which the `journald` parser reads (§4.8). The journal's own time of an
 *   entry is not among its fields: Fluent Bit carries it as the record's time, so the output for
 *   the journal writes it under `date`, where the parser looks for it. A `grep` filter leaves
 *   out the entries Fluent Bit itself wrote (`JOURNAL_OWN_ENTRIES`).
 * - Windows: `winevtlog` of the channels chosen (Security, System, PowerShell, Microsoft
 *   Defender, Sysmon), with the event data as a map of named fields (`event_data_as_map`),
 *   which the `windows_event` parser reads (§4.4).
 * - One `http` output per source, since a request carries one source: NDJSON with gzip,
 *   `ack=stored`, the host's token, TLS checking the certificate and the name it was
 *   issued for, against the authority of the installation when it has its own, unlimited retries (Fluent Bit waits out `429` and `503`), and a
 *   filesystem buffer that survives restarts.
 *
 * Nothing a user typed reaches the file unchecked: the host name and the server address
 * are checked against allowlists of characters first, and every value is written as a
 * double-quoted YAML scalar, so no value can start a new key or a new list item.
 */
import {
  AUTHORITY_FILE,
  FLUENT_BIT_LINUX_PROGRAM,
  FLUENT_BIT_STATE_DIR,
  SHIPPER_SOURCES,
  WEB_LOG_PATHS,
  logPathSchema,
  sameEventsMessage,
  sourcesWithSameEvents,
  type ShipperConfig,
  type ShipperSystem,
  type SourceType,
  type WebLogSource,
  type WindowsChannel,
} from '@centinela/shared';

export interface FluentBitOptions {
  system: ShipperSystem;
  sources: readonly SourceType[];
  /** Windows only. */
  channels?: readonly WindowsChannel[] | undefined;
  /** Where the web logs are, when it is not `WEB_LOG_PATHS` (S68). */
  paths?: Readonly<Partial<Record<WebLogSource, readonly string[]>>> | undefined;
  host: string;
  serverUrl: string;
  token: string;
  /**
   * Whether `AUTHORITY_FILE` goes with it, because nobody but this installation signed the
   * certificate of the server (S43).
   */
  ownAuthority?: boolean;
}

export class ShipperConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ShipperConfigError';
  }
}

/** The ingest endpoint's rule for `host`. */
const HOST_NAME = /^[A-Za-z0-9._-]{1,255}$/;
/** A DNS name or an IPv4 address; IPv6 literals are written in brackets. */
const SERVER_HOST =
  /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const IPV6_LITERAL = /^\[[0-9A-Fa-f:.]{2,45}\]$/;
/** A path prefix in front of `/api`, as a reverse proxy may add. */
const PATH_PREFIX = /^(?:\/[A-Za-z0-9._~-]{1,64}){0,8}\/?$/;
/** Ingest tokens are `cnt_` and base64url; the environment token may be any printable. */
const TOKEN = /^[\x21-\x7e]{8,512}$/;
const LOCAL_HOSTS: ReadonlySet<string> = new Set(['localhost', '127.0.0.1', '[::1]']);
/** `hostCreateBodySchema`'s limit. */
const MAX_SERVER_URL_LENGTH = 2048;
const WHITESPACE = /\s/u;

/** Whitespace of any kind, `\` or a control character (C0, DEL or C1). */
function hasUnsafeCharacter(text: string): boolean {
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f) || char === '\\' || WHITESPACE.test(char)) {
      return true;
    }
  }
  return false;
}

export interface ServerTarget {
  host: string;
  port: number;
  tls: boolean;
  prefix: string;
}

/**
 * Where Fluent Bit sends. HTTPS always, except to this machine itself (a local trial):
 * the configuration carries the token, which must never cross a network in clear.
 */
export function parseServerUrl(text: string): ServerTarget {
  const trimmed = text.trim();
  // The URL parser would quietly drop tabs and line breaks and read `\` as `/`: refuse
  // them instead, so what the analyst typed is what the file says.
  if (trimmed.length > MAX_SERVER_URL_LENGTH || hasUnsafeCharacter(trimmed)) {
    throw new ShipperConfigError(
      'the server address may not contain spaces, "\\" or control characters',
    );
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new ShipperConfigError('the server address is not a URL');
  }
  if (url.username !== '' || url.password !== '') {
    throw new ShipperConfigError('the server address must not carry a user or a password');
  }
  if (url.search !== '' || url.hash !== '') {
    throw new ShipperConfigError('the server address must not carry a query or a fragment');
  }
  const host = url.hostname;
  if (!SERVER_HOST.test(host) && !IPV6_LITERAL.test(host)) {
    throw new ShipperConfigError('the server host may contain letters, digits, "." and "-"');
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && LOCAL_HOSTS.has(host))) {
    throw new ShipperConfigError('use https: the configuration carries the token');
  }
  const prefix = url.pathname === '/' ? '' : url.pathname.replace(/\/$/, '');
  if (!PATH_PREFIX.test(url.pathname)) {
    throw new ShipperConfigError(
      'the server path may contain letters, digits, ".", "_", "~" and "-"',
    );
  }
  const tls = url.protocol === 'https:';
  const port = url.port === '' ? (tls ? 443 : 80) : Number(url.port);
  if (port === 0) throw new ShipperConfigError('the server port must be 1 to 65535');
  return { host: host.startsWith('[') ? host.slice(1, -1) : host, port, tls, prefix };
}

/** A double-quoted YAML scalar: JSON's string syntax is valid YAML. */
const q = (value: string | number) => JSON.stringify(String(value));

/** Where each source's log lives, on Debian and Ubuntu first, then Red Hat and its family. */
const LINUX_PATHS: Readonly<Partial<Record<SourceType, readonly string[]>>> = {
  linux_auth: ['/var/log/auth.log', '/var/log/secure'],
  ...WEB_LOG_PATHS,
};

/**
 * Apache's folder has one name on Debian and another on Red Hat, so one of the two is never there,
 * and Fluent Bit wrote four errors about it each minute: the one that matters is lost among 5,760
 * a day. With a letter in brackets the folder is a pattern, and a pattern may match nothing (S78).
 */
const mayBeMissing = (path: string): string =>
  path.replace(/^\/var\/log\/(apache|http)([2d])\//, '/var/log/$1[$2]/');

/**
 * How long a line of each log can be. A longer one than the buffer is skipped, and that request
 * would not be there (S54). Whoever sends a request decides how long its line is: nginx and
 * Apache take 8 KB of each header and nginx writes a line of 95 KB. Caddy and Traefik take a
 * megabyte, so for them it is that much, and a longer one is cut there and sent (S68).
 * `truncate_long_lines` came with Fluent Bit 4.2, and one before it says that it does not know it.
 */
const LONG_LINES = ['      buffer_max_size: 256k', '      skip_long_lines: on'];
const LONGER_LINES = [
  '      buffer_max_size: 1m',
  '      truncate_long_lines: on',
  '      skip_long_lines: on',
];
const COMPRESSED = '*.gz,*.bz2,*.xz,*.zst,*.zip';
const WITH_HEADERS: ReadonlySet<SourceType> = new Set(['caddy_access', 'traefik_access']);

/**
 * The channel of each choice, as Windows names it. `powershell` is Windows PowerShell's:
 * PowerShell 7 writes to `PowerShellCore/Operational`, which exists only where its event
 * provider was registered, and one missing channel keeps Fluent Bit from starting.
 */
const WINDOWS_CHANNEL_NAMES: Readonly<Record<WindowsChannel, string>> = {
  security: 'Security',
  system: 'System',
  powershell: 'Microsoft-Windows-PowerShell/Operational',
  defender: 'Microsoft-Windows-Windows Defender/Operational',
  sysmon: 'Microsoft-Windows-Sysmon/Operational',
};

/**
 * Disk each output may fill while Centinela cannot be reached; past it Fluent Bit drops
 * the oldest chunks, so an outage never fills the host's disk.
 */
const BUFFER_LIMIT = '500M';

const joinPath = (system: ShipperSystem, file: string) =>
  `${FLUENT_BIT_STATE_DIR[system]}${system === 'windows' ? '\\' : '/'}${file}`;

/** What the file is, for whoever finds it on the host. The steps are in the dashboard (S54). */
const header = (host: string): string[] => [
  `# What ${host} sends, and the key with which it does: only administrators should read it.`,
  `# How to install it is in Hosts, in the dashboard, until its first events arrive.`,
];

function checkOptions(options: FluentBitOptions): ServerTarget {
  if (!HOST_NAME.test(options.host)) {
    throw new ShipperConfigError('the host name may contain letters, digits, ".", "_" and "-"');
  }
  if (!TOKEN.test(options.token)) throw new ShipperConfigError('the token is not a token');
  const allowed = SHIPPER_SOURCES[options.system];
  if (options.sources.length === 0) throw new ShipperConfigError('choose at least one source');
  for (const source of options.sources) {
    if (!allowed.includes(source)) {
      throw new ShipperConfigError(`${source} is not read on ${options.system}`);
    }
  }
  const same = sourcesWithSameEvents(options.sources);
  if (same !== undefined) throw new ShipperConfigError(sameEventsMessage(same));
  if (options.system === 'windows' && (options.channels ?? []).length === 0) {
    throw new ShipperConfigError('choose at least one Windows channel');
  }
  for (const path of Object.values(options.paths ?? {}).flat()) {
    if (!logPathSchema.safeParse(path).success) {
      throw new ShipperConfigError('the path of a log is not a path');
    }
  }
  return parseServerUrl(options.serverUrl);
}

/**
 * The key the journal's output writes each record's time under (`journald` parser, §4.8).
 * No journal field can have this name: journald takes upper-case letters, digits and `_`.
 */
export const JOURNAL_TIME_KEY = 'date';

/**
 * The rule of the `grep` filter that keeps Fluent Bit's own messages out of what the
 * journal sends (S14b-R01). Its `http` output writes a line for every delivery (the
 * status, then the answer's body) and for every one that failed, and run as a service it
 * writes them to the journal, which this file reads: sent like any other entry, each
 * delivery would make the next one, every flush for as long as the host runs, and while
 * Centinela cannot be reached every failed try would add to what waits to be sent.
 *
 * Its entries are known by the program journald saw write them, `_EXE`: a name journald
 * reads from the kernel and no sender can set, unlike `SYSLOG_IDENTIFIER`, so the rule
 * hides only what that program writes about itself (what sudo or systemd log about it
 * has their `_EXE`). The rule is `KEY REGEX`. The path holds letters, `/` and `-`, so it
 * is its own expression, and `^` goes first for two reasons: the same path under another
 * folder (`/home/…/opt/fluent-bit/bin/fluent-bit`) is another program, and Fluent Bit
 * reads an expression that begins with `/` as `/expression/options` (`src/flb_regex.c`).
 * A Fluent Bit installed somewhere else is not matched: its messages are sent, and the
 * rule needs its path.
 */
export const JOURNAL_OWN_ENTRIES = `_EXE ^${FLUENT_BIT_LINUX_PROGRAM}`;

/**
 * What an entry of the journal holds at most: the bytes of each text, those of all the names and
 * texts of an entry together, and those of each text that a program wrote in an entry that is
 * still longer. Fluent Bit writes a byte as up to six characters (a control character is
 * `\u0001`), and the server reads a line of the journal of up to `MAX_JSON_LINE_LENGTH`
 * characters, a megabyte: six times `JOURNAL_ENTRY_BYTES` is under it, with room for what goes
 * between the fields. The last one is what the server keeps of a message.
 */
export const JOURNAL_TEXT_BYTES = 65_536;
export const JOURNAL_ENTRY_BYTES = 131_072;
export const JOURNAL_WRITTEN_BYTES = 8_192;

/**
 * What the parser reads of what a program writes in its entry (`parsers/journald.ts`). The fields
 * that begin with `_` are written by journald and by nobody else, and all of them stay.
 */
export const JOURNAL_WRITTEN_FIELDS = [
  'MESSAGE',
  'PRIORITY',
  'SYSLOG_FACILITY',
  'SYSLOG_IDENTIFIER',
  'SYSLOG_PID',
  'SYSLOG_TIMESTAMP',
] as const;

/**
 * What keeps an entry of the journal from being endless (S69). Any user of a machine can write one
 * of a hundred megabytes, and one that does not compress is read whole. Fluent Bit then needs ten
 * times that in memory to send it, and what others wrote beside it waits or is lost. So each text
 * goes on up to 64 KB, and a field that comes several times once, which is what the parser reads.
 * Of an entry that is still long, only what journald says of it and the fields that the parser
 * reads of what its program wrote go on; and when even those are long, only the beginning of
 * these last ones. Who wrote it, which nobody but journald can say, always stays whole.
 *
 * Until the connect-and-leave review, every field whose name begins with `SYSLOG_` stayed, and
 * any user can write a thousand of them: such an entry went on with 64 MB, and the server, which
 * reads no line of the journal of more than a megabyte, did not make an event of it. The bound was
 * also in bytes, and 180 KB of control characters are more than a megabyte once written.
 */
const SHORTEN_ENTRIES = [
  `local written = { ${JOURNAL_WRITTEN_FIELDS.map((name) => `${name} = true`).join(', ')} }`,
  'function shorten(tag, timestamp, record)',
  '  local changed, size = false, 0',
  '  for name, value in pairs(record) do',
  '    if type(value) == "table" then',
  '      value = value[1]',
  '      record[name], changed = value, true',
  '    end',
  '    if type(value) == "string" then',
  `      if #value > ${JOURNAL_TEXT_BYTES} then`,
  `        value = value:sub(1, ${JOURNAL_TEXT_BYTES})`,
  '        record[name], changed = value, true',
  '      end',
  '      size = size + #name + #value',
  '    end',
  '  end',
  `  if size > ${JOURNAL_ENTRY_BYTES} then`,
  '    size = 0',
  '    for name, value in pairs(record) do',
  '      if name:sub(1, 1) ~= "_" and not written[name] then',
  '        record[name], changed = nil, true',
  '      elseif type(value) == "string" then',
  '        size = size + #name + #value',
  '      end',
  '    end',
  '  end',
  `  if size > ${JOURNAL_ENTRY_BYTES} then`,
  '    for name, value in pairs(record) do',
  `      if written[name] and type(value) == "string" and #value > ${JOURNAL_WRITTEN_BYTES} then`,
  `        record[name], changed = value:sub(1, ${JOURNAL_WRITTEN_BYTES}), true`,
  '      end',
  '    end',
  '  end',
  '  return changed and 2 or 0, timestamp, record',
  'end',
];

function output(target: ServerTarget, options: FluentBitOptions, source: SourceType): string[] {
  const uri = `${target.prefix}/api/ingest?source=${source}&host=${options.host}&ack=stored`;
  return [
    `    - name: http`,
    `      match: ${q(`ambar.${source}`)}`,
    `      host: ${q(target.host)}`,
    `      port: ${target.port}`,
    `      uri: ${q(uri)}`,
    `      format: json_lines`,
    // A line or a Windows event carries its own time. A journal entry's is the record's.
    ...(source === 'journald'
      ? [`      json_date_key: ${q(JOURNAL_TIME_KEY)}`, `      json_date_format: iso8601`]
      : [`      json_date_key: false`]),
    `      compress: gzip`,
    `      header: ${q(`Authorization Bearer ${options.token}`)}`,
    `      tls: ${target.tls ? 'on' : 'off'}`,
    // `tls.verify` checks the certificate's chain only; Fluent Bit checks that it was issued
    // for `host` only with `tls.verify_hostname`, off by default.
    ...(target.tls ? [`      tls.verify: on`, `      tls.verify_hostname: on`] : []),
    ...(target.tls && options.ownAuthority
      ? [`      tls.ca_file: ${q(joinPath(options.system, AUTHORITY_FILE))}`]
      : []),
    `      retry_limit: no_limits`,
    `      storage.total_limit_size: ${q(BUFFER_LIMIT)}`,
  ];
}

/** The configuration text and its file name. Throws `ShipperConfigError` for bad options. */
export function fluentBitConfig(options: FluentBitOptions): ShipperConfig {
  const target = checkOptions(options);
  const windows = options.system === 'windows';
  const state = FLUENT_BIT_STATE_DIR[options.system];
  const sources = [...new Set(options.sources)].sort();
  const lines: string[] = [
    ...header(options.host),
    `service:`,
    `  flush: 5`,
    `  log_level: info`,
    `  storage.path: ${q(state)}`,
    `pipeline:`,
    `  inputs:`,
  ];
  if (windows) {
    const channels = [...new Set(options.channels ?? [])]
      .sort()
      .map((channel) => WINDOWS_CHANNEL_NAMES[channel]);
    lines.push(
      `    - name: winevtlog`,
      `      tag: ${q('ambar.windows_event')}`,
      `      channels: ${q(channels.join(','))}`,
      // As it comes, it reads some fifty events of Sysmon in a second, and a burst that is longer is
      // not left for later: a patch of Windows wrote 830 a second for a minute and 50,250 were
      // lost (docs/releases/0.2.0.md). Four times a second with the most that it takes at once,
      // which it only reads in bytes, is some seven hundred (S54).
      `      interval_sec: 0`,
      `      interval_nsec: 250000000`,
      `      read_limit_per_cycle: 1843200`,
      `      db: ${q(`${state}\\winevtlog.sqlite`)}`,
      `      event_data_as_map: on`,
      `      string_inserts: off`,
      `      read_existing_events: off`,
      `      storage.type: filesystem`,
    );
  } else {
    const said: Readonly<Partial<Record<SourceType, readonly string[]>>> = options.paths ?? {};
    for (const source of sources) {
      if (source === 'journald') {
        lines.push(
          `    - name: systemd`,
          `      tag: ${q('ambar.journald')}`,
          `      db: ${q(`${state}/journald.db`)}`,
          // From now on: without it the first start sends the whole journal the host keeps.
          `      read_from_tail: on`,
          // The parser reads journald's own field names (`_PID`, `MESSAGE`).
          `      lowercase: off`,
          `      strip_underscores: off`,
          `      storage.type: filesystem`,
        );
        continue;
      }
      const paths = said[source] ?? LINUX_PATHS[source] ?? [];
      lines.push(
        `    - name: tail`,
        `      tag: ${q(`ambar.${source}`)}`,
        `      path: ${q(paths.map(mayBeMissing).join(','))}`,
        // What was rotated and compressed is not a log to read, whatever the path says.
        ...(source in WEB_LOG_PATHS ? [`      exclude_path: ${q(COMPRESSED)}`] : []),
        `      key: message`,
        // Which of the sites it was: most formats do not say it.
        ...(source in WEB_LOG_PATHS ? [`      path_key: file`] : []),
        `      db: ${q(`${state}/${source}.db`)}`,
        ...(WITH_HEADERS.has(source) ? LONGER_LINES : LONG_LINES),
        `      storage.type: filesystem`,
      );
    }
  }
  if (sources.includes('journald')) {
    lines.push(
      `  filters:`,
      `    - name: grep`,
      `      match: ${q('ambar.journald')}`,
      `      exclude: ${q(JOURNAL_OWN_ENTRIES)}`,
      `    # Any user of this machine can write an entry of a hundred megabytes: this cuts it.`,
      `    - name: lua`,
      `      match: ${q('ambar.journald')}`,
      `      call: shorten`,
      `      code: |`,
      ...SHORTEN_ENTRIES.map((line) => `        ${line}`),
    );
  }
  lines.push(`  outputs:`);
  for (const source of sources) lines.push(...output(target, options, source));
  return { filename: 'fluent-bit.yaml', text: `${lines.join('\n')}\n` };
}
