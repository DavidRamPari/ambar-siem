/**
 * A character that ends a line for a regular expression, or that is a space for one, in what
 * somebody chose: every log that is not auth.log nor the log of nginx or Apache (before-next
 * review).
 *
 * In a regular expression of JavaScript `.` does not match a carriage return, U+2028 nor U+2029,
 * and `\s` is those and a dozen spaces of Unicode. With U+2028 in a command the line of sudo was
 * read as nothing that a rule looks at (unseen review, R10), and with it in an address so was a
 * request to nginx (R12). `separators.test.ts` and `web/separators.test.ts` hold those two logs.
 * This one holds the kind for the others, so that a parser that comes later is asked too:
 * wherever a letter leaves a line what it was, so does each of these characters.
 *
 * Only in what somebody chooses. The marks of XML, the topics of a router and the method of a
 * request are written by the program, and a line that has such a character there was not written
 * by it.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { SourceType } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createParserRegistry } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';
import type { ParseResult } from '../../src/pipeline/types.js';
import { envelope, recordedRecords } from '../connectors/m365-records.js';
import { guideLogs } from '../samples/guide-logs.js';
import * as linux from './sysmon-linux-samples.js';

const parsers = createParserRegistry();
function read(source: SourceType, line: string): ParseResult {
  const parser = parsers.get(source);
  if (!parser) throw new Error(`no parser of ${source}`);
  const receivedAt = new Date('2026-12-28T04:00:00Z');
  return parser.parse(line, { source, host: 'host01', receivedAt, timezone: 'America/Lima' });
}
/** What a line is for a rule: what happened, how it ended and of what kind it is. */
const what = (result: ParseResult): string =>
  result.ok
    ? [result.event.action, result.event.outcome, result.event.category].join(' ')
    : `refused: ${result.reason}`;

/** What ends a line for `.`, and what `\s` takes for a space: none of them is one of ASCII. */
const ODD = ['\r', '\v', '\f', '\u0085', '\u00a0', '\u1680', '\u2003', '\u2028'];
ODD.push('\u2029', '\u202f', '\u205f', '\u3000', '\ufeff');
/** A value of JSON can have a line feed and a tab too. */
const ODD_IN_JSON = [...ODD, '\n', '\t'];
const shown = (text: string): string =>
  [...text].map((c) => (c >= ' ' && c <= '~' ? c : `\\u${c.charCodeAt(0).toString(16)}`)).join('');

const recorded = (file: string): string[] =>
  readFileSync(join(repoRoot, file), 'utf8')
    .split('\n')
    .filter((line) => line !== '');
const SYSMON = [linux.processCreate(), linux.NETWORK_CONNECT, linux.FILE_CREATE];
const LINES: ReadonlyArray<readonly [SourceType, string]> = [
  ...guideLogs().map(({ source, line }): [SourceType, string] => [source, line]),
  ...recorded('scripts/captures/fluent-bit/journald.ndjson').map((line): [SourceType, string] => [
    'journald',
    line,
  ]),
  ...recorded('scripts/captures/fluent-bit/windows-security-sysmon.ndjson').map(
    (line): [SourceType, string] => ['windows_event', line],
  ),
  ...recorded('packages/server/test/parsers/web/written/caddy.txt').map(
    (line): [SourceType, string] => ['caddy_access', line],
  ),
  ...recordedRecords().map((record): [SourceType, string] => ['m365_audit', envelope(record)]),
  ...SYSMON.map((data, i): [SourceType, string] => [
    'sysmon_linux',
    linux.syslogLine(linux.sysmonXml([1, 3, 11][i] ?? 1, data)),
  ]),
  ...SYSMON.map((data, i): [SourceType, string] => [
    'journald',
    JSON.stringify(linux.sysmonJournalEntry(linux.sysmonXml([1, 3, 11][i] ?? 1, data))),
  ]),
  [
    'fortigate',
    'date=2026-10-21 time=14:03:12 devname="fw-01" devid="FGT60FTK00000001" logid="0100032002" type="event" subtype="system" user="admin" ui="https(203.0.113.77)" action="login" status="failed"',
  ],
  [
    'traefik_access',
    '203.0.113.9 - ana [21/Dec/2026:12:00:00 +0000] "GET /a/b?q=%27%20OR%201=1 HTTP/2.0" 200 512 "https://example.org/" "Mozilla/5.0" 7 "shop@docker" "http://172.18.0.3:80" 4ms',
  ],
  [
    'traefik_access',
    '{"ClientAddr":"172.18.0.1:5000","ClientHost":"9.9.9.9, 203.0.113.9","DownstreamContentSize":0,"DownstreamStatus":401,"Duration":36124,"RequestAddr":"Shop.example:8443","RequestMethod":"POST","RequestPath":"/login","RequestProtocol":"HTTP/1.1","RouterName":"shop@docker","StartUTC":"2026-12-21T12:00:01.5Z"}',
  ],
];

/** One line of each thing that a source says, in each shape that it writes. */
function kinds(): Array<readonly [SourceType, string]> {
  const seen = new Set<string>();
  return LINES.filter(([source, line]) => {
    const result = read(source, line);
    if (!result.ok || result.event.action === 'other') return false;
    const code = String(result.event.fields['event.code'] ?? '');
    const key = [source, what(result), line.startsWith('{') ? 'json' : 'text', code].join(' ');
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/**
 * In a text that is XML, what Sysmon writes itself: between `<` and `>`, and before the event,
 * where the time and the name of the machine are.
 */
function inMarkup(text: string, at: number): boolean {
  const event = text.indexOf('<Event');
  if (event === -1) return false;
  const open = text.lastIndexOf('<', at);
  return at < event || (open !== -1 && open > text.lastIndexOf('>', at - 1));
}
/** The method of a request in a log of text: with such a character it is no request. */
function inMethod(line: string, at: number): boolean {
  const quote = line.indexOf('"');
  const end = line.indexOf(' ', quote);
  return quote !== -1 && at > quote && at <= end;
}

/** The places of a text where two letters leave the line what it was; `put` writes the line. */
function* freePlaces(
  source: SourceType,
  text: string,
  is: string,
  put: (text: string) => string,
  places: Iterable<number>,
): Generator<number> {
  for (const at of places) {
    if (inMarkup(text, at)) continue;
    const letters = ['q', 'z', 'k'].filter((letter) => letter !== text[at]?.toLowerCase());
    const withLetter = (letter: string | undefined): string =>
      what(read(source, put(text.slice(0, at) + (letter ?? 'q') + text.slice(at + 1))));
    if (withLetter(letters[0]) === is && withLetter(letters[1]) === is) yield at;
  }
}

/** Some of the places of a long text, the first ones and the last ones among them. */
function some(length: number, most: number): number[] {
  if (length <= most) return Array.from({ length }, (_, at) => at);
  const spread = Array.from({ length: most }, (_, i) => Math.floor((i * length) / most));
  return [...new Set([0, 1, 2, ...spread, length - 2, length - 1])];
}

describe('a character that a regular expression takes for the end of a line or for a space', () => {
  const tried = new Map<SourceType, number>();
  const lost: string[] = [];
  const tryAt = (
    source: SourceType,
    text: string,
    is: string,
    put: (text: string) => string,
    at: number,
    odd: readonly string[],
  ): void => {
    for (const character of odd) {
      tried.set(source, (tried.get(source) ?? 0) + 1);
      const got = what(read(source, put(text.slice(0, at) + character + text.slice(at + 1))));
      if (got === is) continue;
      const where = `${text.slice(Math.max(0, at - 20), at)}[${shown(character)}]${text.slice(at + 1, at + 16)}`;
      lost.push(`${source}: ${is} -> ${got}: ${shown(where)}`);
    }
  };

  it('leaves a line what it is with a letter there, in every log', { timeout: 120_000 }, () => {
    for (const [source, line] of kinds()) {
      const is = what(read(source, line));
      if (!line.startsWith('{')) {
        const places = some(line.length, 300).filter((at) => !inMethod(line, at));
        const same = (text: string): string => text;
        for (const at of freePlaces(source, line, is, same, places)) {
          tryAt(source, line, is, same, at, ODD);
        }
        continue;
      }
      // Each text of a line of JSON, as whoever writes the log escapes it.
      const whole: unknown = JSON.parse(line);
      // What the connector says of the organization is not of the record.
      const doc = source === 'm365_audit' ? (whole as { m365: unknown }).m365 : whole;
      const visit = (holder: Record<string, unknown>): void => {
        for (const [key, value] of Object.entries(holder)) {
          if (typeof value === 'object' && value !== null) visit(value as Record<string, unknown>);
          if (typeof value !== 'string') continue;
          const put = (text: string): string => {
            holder[key] = text;
            const written = JSON.stringify(whole);
            holder[key] = value;
            return written;
          };
          for (const at of freePlaces(source, value, is, put, some(value.length, 40))) {
            tryAt(source, value, is, put, at, ODD_IN_JSON);
          }
        }
      };
      visit(doc as Record<string, unknown>);
    }
    expect(lost).toEqual([]);
    // Every log that is here was asked, and many times.
    const sources = [...tried.keys()].sort();
    expect(sources).toEqual([
      ...['caddy_access', 'fortigate', 'journald', 'm365_audit', 'sysmon', 'sysmon_linux'],
      ...['traefik_access', 'windows_event'],
    ]);
    for (const [source, times] of tried) expect(times, source).toBeGreaterThan(200);
  });

  // RouterOS writes the topics, the service and the address itself. What somebody chooses is
  // the name of an account, of a user of the VPN, and what was changed.
  it.each([
    ['system,error,critical login failure for user ad_min from 203.0.113.77 via winbox', 'ad_min'],
    ['system,info,account user ad_min logged in from 203.0.113.77 via ssh', 'ad_min'],
    ['pptp,ppp,error <2861>: user te_st authentication failed', 'te_st'],
    ['l2tp,ppp,info,account a_na logged in, 10.99.0.5 from 203.0.113.40', 'a_na'],
    [
      'system,info user so_porte added by ssh:ana@10.20.0.15 (/user add name=so_porte group=full)',
      'so_porte',
    ],
    [
      'system,info static dns entry added by scheduler:nightly (*2 = /ip dns static add name=na_s.lan)',
      'na_s.lan',
    ],
  ])('is in a name that a router wrote: %s', (line, name) => {
    const is = what(read('mikrotik', line));
    expect(is).not.toMatch(/^refused|router_event/);
    for (const character of ODD) {
      const odd = line.replaceAll(name, name.replace('_', character));
      expect(what(read('mikrotik', odd)), shown(odd)).toBe(is);
    }
  });
});
