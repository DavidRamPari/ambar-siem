/**
 * Which log a file is, by its first lines (S72). Whoever has a file knows where they took it from,
 * and not always what it is called here. Every parser reads the same lines, and the one that
 * takes most of them, and can say something of most, says what the file is. It is only a
 * proposal: whoever uploads the file sees it and can change it.
 */
import type { NormalizedEvent, RecognizedLog, SourceType } from '@centinela/shared';
import type {
  Guard,
  IngestContext,
  Parser,
  ParserRegistry,
  ParseResult,
} from '../pipeline/types.js';
import { withoutCarriageReturn } from './lines.js';

/** How many lines are looked at: the first ones may be of one program alone. */
const MAX_LINES = 200;

/** What a parser says of a line that it can read and does not know. */
const NOTHING_SAID: ReadonlySet<string> = new Set(['other', 'router_event']);

/**
 * The syslog of a device and the log of a MikroTik can be any text at all, a letter to somebody
 * included. One of their lines counts when something shows whose it is.
 */
const SHOWS: Partial<Record<SourceType, (line: string, event: Read) => boolean>> = {
  // Its parser takes any event of Windows, and no rule looks at one that is not of Sysmon (S73).
  // One that does not say of whom it is, it takes for Sysmon's.
  sysmon: (_, { fields }) => {
    const whose = fields['event.provider'] ?? fields['winlog.channel'];
    return whose === undefined || /sysmon/i.test(String(whose));
  },
  // The priority that a device writes before each message, and a file of Linux does not have.
  syslog: (line) => /^<\d{1,3}>/.test(line),
  mikrotik: (_, { fields }) => fields['mikrotik.topics'] !== undefined,
};
type Read = Pick<NormalizedEvent, 'action' | 'fields'>;

/**
 * Who goes first when two are as good. Every event of Sysmon is one of Windows too, and nginx and
 * Apache write the same line.
 */
const ORDER: readonly SourceType[] = [
  'sysmon',
  'windows_event',
  'm365_audit',
  'journald',
  'caddy_access',
  'nginx_access',
  'apache_access',
  'traefik_access',
  'fortigate',
  'sysmon_linux',
  'linux_auth',
  'mikrotik',
  'syslog',
];

/** What Apache is called where it is installed, and the logs that only it has. */
const APACHE = /apache|httpd|access_log|other_vhosts/i;

interface Reading {
  source: SourceType;
  /** How many of the lines the parser takes. */
  read: number;
  /** Of how many it can say something. */
  understood: number;
  /** When the first of them was. */
  from: string | null;
}

/** A parser that fails does not read the line, and says nothing of the others. */
function readOne(parser: Parser, line: string, ctx: IngestContext): ParseResult | null {
  try {
    return parser.parse(line, ctx);
  } catch {
    return null;
  }
}

function readWith(
  parsers: ParserRegistry,
  source: SourceType,
  lines: readonly string[],
  receivedAt: Date,
  guard: Guard | undefined,
): Reading {
  const reading: Reading = { source, read: 0, understood: 0, from: null };
  const parser = parsers.get(source);
  if (parser === undefined) return reading;
  const host = 'unknown';
  guard?.from(source, host);
  for (const line of lines) {
    if (guard?.isLineAside(source, host, line)) continue;
    guard?.line(line);
    const result = readOne(parser, line, { source, host, timezone: 'UTC', receivedAt });
    if (result === null || !result.ok) continue;
    const understood = !NOTHING_SAID.has(result.event.action);
    if (!understood && SHOWS[source]?.(line, result.event) === false) continue;
    reading.read += 1;
    if (understood) reading.understood += 1;
    const { ts } = result.event;
    if (reading.from === null || Date.parse(ts) < Date.parse(reading.from)) reading.from = ts;
  }
  return reading;
}

export function recognizeLog(
  parsers: ParserRegistry,
  text: string,
  { name = '', at, guard }: { name?: string | undefined; at: Date; guard?: Guard | undefined },
): RecognizedLog {
  const lines = text
    .split('\n')
    .map(withoutCarriageReturn)
    .filter((line) => line.trim() !== '')
    .slice(0, MAX_LINES);
  const best = ORDER.map((source) => readWith(parsers, source, lines, at, guard)).reduce(
    (most, each) => (each.read + each.understood > most.read + most.understood ? each : most),
  );
  guard?.nothing();
  // One that is mostly something else is not said to be this.
  if (best.read === 0 || best.read * 2 < lines.length) {
    return { source: null, lines: lines.length, read: 0, from: null };
  }
  const source =
    best.source === 'nginx_access' && APACHE.test(name) ? 'apache_access' : best.source;
  return { source, lines: lines.length, read: best.read, from: best.from };
}
