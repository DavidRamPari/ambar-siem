/**
 * Lines that nobody wrote a test for (S74): real ones of each log, with characters changed, cut,
 * repeated and out of their place. Whoever attacks writes a part of what Ámbar reads, so there can
 * be no line with which a reader fails, or goes on for ever.
 *
 * The same seed gives the same lines. `deformed.test.ts` reads some thousands in each run of the
 * tests, and `npm run fuzz` goes on for as long as somebody wants.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
import { generate } from '@centinela/loggen';
import type { SourceType } from '@centinela/shared';
import { decodeBody } from '../../src/ingest/body.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import type { Detector } from '../../src/pipeline/index.js';

const LINES_OF_EACH = 60;
const linesOf = (path: string): string[] =>
  readFileSync(join(import.meta.dirname, path), 'utf8')
    .split('\n')
    .filter((line) => line.trim() !== '' && !line.startsWith('#'))
    .slice(0, LINES_OF_EACH);

const RECORDED: ReadonlyArray<[SourceType, string]> = [
  ['caddy_access', 'web/written/caddy.txt'],
  ['traefik_access', 'web/written/traefik.txt'],
  ['traefik_access', 'web/written/traefik-text.txt'],
  ['nginx_access', 'web/written/npm-proxy.txt'],
  ['apache_access', 'web/written/apache-vhosts.txt'],
  ['apache_access', 'web/written/apache-common.txt'],
  ['linux_auth', 'recorded/ubuntu-24.04-auth.log'],
  ['journald', 'recorded/ubuntu-24.04-journal.ndjson'],
  ['sysmon_linux', 'recorded/ubuntu-24.04-sysmon.log'],
];

const WRITTEN: ReadonlyArray<[SourceType, readonly string[]]> = [
  [
    'fortigate',
    [
      'date=2026-12-20 time=20:00:01 devname="fw-01" devid="FGT60F0000000001" tz="-0500" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.20.0.31 srcport=51544 srcintf="internal" dstip=198.51.100.23 dstport=4444 dstintf="wan1" sessionid=88101 proto=6 action="deny" policyid=0 service="tcp/4444"',
      '<189>date=2026-12-20 time=20:01:01 devname="fw-01" devid="FGT60F0000000001" eventtime=1798246861000000000 tz="-0500" logid="0101039426" type="event" subtype="vpn" level="alert" vd="root" logdesc="SSL VPN login fail" action="ssl-login-fail" tunneltype="ssl-web" remip=203.0.113.9 user="ana" group="N/A" dst_host="N/A" reason="sslvpn_login_permission_denied" msg="SSL user failed to logged in"',
    ],
  ],
  [
    'mikrotik',
    [
      'system,info,account user admin logged in from 10.20.0.15 via web',
      'firewall,info forward: in:ether1 out:bridge, proto TCP (SYN), 203.0.113.9:51234->10.0.0.5:22, len 60',
      'dhcp,info dhcp1 assigned 10.0.0.9 to AA:BB:CC:DD:EE:FF pc',
    ],
  ],
  [
    'm365_audit',
    [
      '{"CreationTime":"2026-12-12T03:46:00","Id":"4f1c0a52-9d7e-4c1b-8a55-1b2c3d4e5f60","Operation":"New-InboxRule","OrganizationId":"0f8fad5b-d9cb-469f-a165-70867728950e","RecordType":1,"UserType":0,"UserId":"ana@corp.example","Workload":"Exchange","ClientIP":"198.51.100.7:123","Parameters":[{"Name":"ForwardTo","Value":"smtp:x@evil.example"}]}',
    ],
  ],
  [
    'syslog',
    [
      '<30>Dec 27 10:00:00 sw-01 link: port 3 up',
      '<34>1 2026-10-21T14:03:12.003Z host app 12 ID47 [x@1 a="b" c="d\\"e"] msg',
      '{"message":"<86>Oct 21 14:03:12 bastion-01 sshd[1234]: Failed password","product":"linux","transport":"tls","peer":"10.20.0.7","received":"2026-10-21T19:03:12.481Z","hosts":["bastion-01"]}',
    ],
  ],
];

/** Real lines of each log that Ámbar reads. */
export function realLines(): ReadonlyMap<SourceType, readonly string[]> {
  const all = new Map<SourceType, string[]>();
  const add = (source: SourceType, lines: readonly string[]) =>
    all.set(source, [...(all.get(source) ?? []), ...lines]);
  const startMs = Date.parse('2026-12-20T00:00:00Z');
  for (const { source, content } of generate({ seed: 7, days: 1, startMs, small: true }).files) {
    // From everywhere in the day, so that its attacks are among them.
    const lines = content.split('\n').filter((line, i) => i % 97 === 0 && line !== '');
    add(source, lines.slice(0, LINES_OF_EACH));
  }
  for (const [source, path] of RECORDED) add(source, linesOf(path));
  for (const [source, lines] of WRITTEN) add(source, lines);
  return all;
}

/** What has a meaning somewhere: for JSON, XML, a log of a web server or whoever reads a text. */
const ODD = [
  ...['\r', '\f', '\v', '\t', ' ', '  ', '\u0085', '\u00a0', '\u2028', '\u2029', '\ufeff'],
  ...['\0', '\ud800', '\udc00', '\u200b', '\u202e'],
  ...['"', "'", '\\', '\\"', '\\u', '\\ud800', '{', '}', '[', ']', ':', ',', 'null', 'true'],
  ...['<', '>', '&', '&amp;', '<Event>', '</Data>', '<!--', ']]>', '<![CDATA['],
  ...['=', '-', '%', '%00', '/', '@', '(', ')', '0', '-1', '1e999', '9999999999999999999999'],
];
const MAX_LENGTH = 200_000;

export interface Deformed {
  source: SourceType;
  line: string;
}

/** A generator of numbers that gives the same ones for the same seed. */
export function randomFrom(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), state | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
}

export function createDeformer(seed: number) {
  const random = randomFrom(seed);
  const below = (end: number): number => Math.floor(random() * end);
  const oneOf = <T>(list: readonly T[]): T => list[below(list.length)] as T;
  const lines = realLines();
  const changes: ReadonlyArray<(text: string, at: number) => string> = [
    (text, at) => text.slice(0, at) + oneOf(ODD) + text.slice(at),
    (text, at) => text.slice(0, at) + oneOf(ODD) + text.slice(at + below(6)),
    (text, at) => text.slice(0, at) + oneOf(ODD).repeat(1 + below(40)) + text.slice(at),
    (text, at) => text.slice(0, at),
    (text, at) => text.slice(0, at) + text.slice(at + below(30)),
    // A piece of it twice.
    (text, at) => text.slice(0, at) + text.slice(below(at + 1), at) + text.slice(at),
  ];
  return {
    sources: [...lines.keys()],
    next(source: SourceType): Deformed {
      let line = oneOf(lines.get(source) ?? ['']);
      for (let i = below(5); i >= 0; i -= 1) {
        line = oneOf(changes)(line, below(line.length + 1)).slice(0, MAX_LENGTH);
      }
      return { source, line };
    },
  };
}

export interface Problem extends Deformed {
  what: 'never ends' | 'fails';
  error: string;
}

const parsers = createParserRegistry();
const receivedAt = new Date('2026-12-27T00:00:00Z');
/** Some hundreds of lines take less than a second. */
const TOO_LONG_MS = 30_000;

/** Reads each line as the server does, and the rules look at its event. The first that goes wrong. */
export function readDeformed(lines: readonly Deformed[], detector?: Detector): Problem | null {
  let reading: Deformed | undefined;
  let count = 0;
  const read = () => {
    for (reading of lines) {
      const { source, line } = reading;
      const parser = parsers.get(source);
      if (parser === undefined) throw new Error(`nobody reads ${source}`);
      const context = { source, host: 'h', timezone: 'America/Lima', receivedAt };
      const result = parser.parse(line, context);
      decodeBody(line, 'ndjson', parser.input);
      count += 1;
      if (!result.ok || detector === undefined) continue;
      const id = `01930f6e-8a4b-7c2d-9e1f-${count.toString(16).padStart(12, '0')}`;
      const event = { ...result.event, id, ingestedAt: receivedAt.toISOString() };
      detector.process(event, Date.parse(event.ts));
    }
  };
  try {
    // Only the engine can stop a loop that never ends, and it does it for a script with a limit.
    runInNewContext('read()', { read }, { timeout: TOO_LONG_MS });
    return null;
  } catch (err) {
    if (reading === undefined) throw err;
    const stopped = (err as { code?: unknown }).code === 'ERR_SCRIPT_EXECUTION_TIMEOUT';
    const error = err instanceof Error ? (err.stack ?? err.message) : String(err);
    return { ...reading, what: stopped ? 'never ends' : 'fails', error };
  }
}
