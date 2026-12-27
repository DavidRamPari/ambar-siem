/**
 * Events for the tests of how fields are stored (S19b): every kind of log there is in the
 * repository, parsed, and events made of values chosen to confuse the rules.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { deliveries } from '@centinela/loggen';
import {
  SOURCE_TYPES,
  type FieldValue,
  type NormalizedEvent,
  type SourceType,
} from '@centinela/shared';
import { v7 as uuidv7 } from 'uuid';
import { mulberry32 } from '../../../loggen/src/prng.js';
import { RULES } from '../../src/db/event-fields.js';
import { readRegressionSamples } from '../../src/detection/regression.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';
import { envelope as m365Envelope, recordedRecords } from '../connectors/m365-records.js';
import * as linux from '../parsers/sysmon-linux-samples.js';
import { guideLogs, type GuideLog } from '../samples/guide-logs.js';

const RECEIVED_AT = new Date('2026-12-22T12:00:00Z');
const parsers = createParserRegistry();

function parse(source: SourceType, lines: readonly string[], host = 'web-01'): NormalizedEvent[] {
  return lines.flatMap((line) => {
    const parsed = parsers
      .get(source)
      ?.parse(line, { source, host, receivedAt: RECEIVED_AT, timezone: 'America/Lima' });
    if (!parsed?.ok) return [];
    return [{ ...parsed.event, id: uuidv7(), ingestedAt: RECEIVED_AT.toISOString() }];
  });
}

const captured = (file: string) =>
  readFileSync(join(repoRoot, 'scripts/captures/fluent-bit', file), 'utf8')
    .split('\n')
    .filter((line) => line !== '');

/** An hour of every log of the demo, which has five of the ten sources. */
function demo(): NormalizedEvent[] {
  const events: NormalizedEvent[] = [];
  const startMs = Date.parse('2026-12-20T00:00:00Z');
  for (const { source, host, lines } of deliveries({ seed: 7, days: 1, sites: 1, startMs })) {
    events.push(...parse(source, lines.slice(0, 40), host));
  }
  return events;
}

const FORTIGATE = [
  'date=2026-10-21 time=14:03:12 devname="fw-01" devid="FGT60FTK00000001" logid="0000000013" type="traffic" subtype="forward" srcip=10.20.0.50 srcport=51514 dstip=198.51.100.20 dstport=443 proto=6 action="close" user="ana" service="HTTPS"',
  'date=2026-10-21 time=14:03:12 devname="fw-01" devid="FGT60FTK00000001" logid="0100032002" type="event" subtype="system" user="admin" ui="https(203.0.113.77)" action="login" status="failed"',
  'date=2026-10-21 time=14:03:12 devname="fw-01" logid="0000000013" type="traffic" srcip=2001:db8::1 srcport=1 dstip=2001:db8:0:0:0:0:0:2 dstport=0443 proto=17 action="deny" unauthuser="N/A"',
];
const MIKROTIK = [
  'system,error,critical login failure for user admin from 203.0.113.77 via winbox',
  'system,info,account user admin logged in from 00:00:5E:00:53:01 via mac-winbox',
  'system,info user soporte added by ssh:ana@10.20.0.15 (/user add name=soporte group=full)',
  'system,info static dns entry added by scheduler:nightly (*2 = /ip dns static add name=nas.lan)',
  'pptp,ppp,error <2861>: user test authentication failed',
  'l2tp,ppp,info,account ana logged in, 10.99.0.5 from 203.0.113.40',
  'firewall,info drop input: in:ether1 out:(unknown 0), connection-state:new src-mac 00:00:5e:00:53:01, proto TCP (SYN), 203.0.113.77:59388->192.0.2.10:23, len 40',
  '<27>Oct 21 14:03:12 MikroTik login failure for user guest from 203.0.113.77 via ssh',
  'system,info router rebooted',
];
const SYSLOG = [
  '<38>Oct 21 14:03:12 bastion-01 sshd[4242]: Failed password for root from 203.0.113.45 port 50022 ssh2',
  '<34>1 2026-10-21T14:03:12.003Z app-01 billing 77 ID47 [x@1 a="b"] payment accepted',
  '<13>1 2026-10-21T14:03:12Z - - - - - nobody said who',
].map((message) => JSON.stringify({ message }));
const WEB = [
  '203.0.113.9 - ana [21/Dec/2026:07:00:00 -0500] "GET /a/b?q=%27%20OR%201=1 HTTP/1.1" 200 512 "https://example.org/" "Mozilla/5.0" 0.004',
  '2001:db8::9 - - [21/Dec/2026:07:00:01 -0500] "POST /login HTTP/2.0" 401 0 "-" "-"',
  'not-an-address - - [21/Dec/2026:07:00:02 -0500] "\\x16\\x03\\x01" 400 157 "-" "-"',
];
/** As Caddy wrote them, and as Traefik does by its code: as text and as JSON (S68). */
const CADDY = readFileSync(new URL('../parsers/web/written/caddy.txt', import.meta.url), 'utf8')
  .split('\n')
  .filter((line) => line !== '');
const TRAEFIK = [
  '203.0.113.9 - ana [21/Dec/2026:12:00:00 +0000] "GET /a/b?q=%27%20OR%201=1 HTTP/2.0" 200 512 "https://example.org/" "Mozilla/5.0" 7 "shop@docker" "http://172.18.0.3:80" 4ms',
  '{"ClientAddr":"172.18.0.1:5000","ClientHost":"9.9.9.9, 203.0.113.9","DownstreamContentSize":0,"DownstreamStatus":401,"Duration":36124,"RequestAddr":"Shop.example:8443","RequestMethod":"POST","RequestPath":"/login","RequestProtocol":"HTTP/1.1","RouterName":"shop@docker","StartUTC":"2026-12-21T12:00:01.5Z"}',
];
const LINUX = [
  linux.sysmonXml(1, linux.processCreate()),
  linux.sysmonXml(1, linux.JAVA_THREAD_CHILD),
  linux.sysmonXml(3, linux.NETWORK_CONNECT),
  linux.sysmonXml(11, linux.FILE_CREATE),
  linux.sysmonXml(23, linux.FILE_DELETE),
  linux.sysmonXml(5, linux.PROCESS_TERMINATE),
  linux.sysmonXml(16, linux.CONFIG_CHANGE),
];

/** One that matches of each rule for no product, in each of the logs that can have it (S25). */
function mapped(): NormalizedEvent[] {
  const first = new Map<string, GuideLog>();
  for (const log of guideLogs()) {
    const key = `${log.ruleId} ${log.as}`;
    if (log.matches && !first.has(key)) first.set(key, log);
  }
  return [...first.values()].flatMap(({ source, line }) => parse(source, [line], 'fw-01'));
}

/**
 * Every kind of log there is in the repository, by source; without `mapped`, only the ones that
 * there were before S25.
 */
export function corpus({ mapped: withMapped = true } = {}): Map<SourceType, NormalizedEvent[]> {
  const samples = readRegressionSamples(join(repoRoot, 'rules')).map((s) =>
    JSON.stringify(s.object),
  );
  const events = [
    ...demo(),
    ...parse('windows_event', [...samples, ...captured('windows-security-sysmon.ndjson')], 'pc-1'),
    ...parse('sysmon', samples, 'pc-1'),
    ...parse('journald', captured('journald.ndjson'), 'srv-1'),
    ...parse('linux_auth', captured('linux-auth.ndjson'), 'srv-1'),
    ...parse(
      'journald',
      LINUX.map((xml) => JSON.stringify(linux.sysmonJournalEntry(xml))),
      'app-01',
    ),
    ...parse(
      'sysmon_linux',
      LINUX.map((xml) => linux.syslogLine(xml)),
      'app-01',
    ),
    ...parse('apache_access', WEB),
    ...parse('nginx_access', WEB),
    ...parse('fortigate', FORTIGATE, 'fw-01'),
    ...(withMapped
      ? [
          ...mapped(),
          ...parse('mikrotik', MIKROTIK, 'router-01'),
          ...parse('caddy_access', CADDY, 'edge-01'),
          ...parse('traefik_access', TRAEFIK, 'edge-01'),
        ]
      : []),
    ...parse('syslog', SYSLOG),
    ...parse(
      'm365_audit',
      recordedRecords().map((record) => m365Envelope(record)),
      'm365-andes',
    ),
  ];
  const bySource = new Map<SourceType, NormalizedEvent[]>(SOURCE_TYPES.map((s) => [s, []]));
  for (const event of events) bySource.get(event.source)?.push(event);
  return bySource;
}

const VALUES: readonly FieldValue[] = [
  null,
  true,
  false,
  0,
  -1,
  7,
  22,
  1.5,
  2 ** 53,
  '',
  '0',
  '7',
  '007',
  '22',
  '-1',
  '1.5',
  '0x16',
  ' 22',
  '9007199254740993',
  'web-01',
  'WEB-01',
  'ana',
  '203.0.113.9',
  '2001:db8::1',
  '2001:DB8::1',
  '/',
  'a/b\\c',
  'C:\\Windows\\',
  'HTTP/1.1',
  '1.1',
  'TCP',
  'tcp',
  'İ',
  'i̇',
  'undefined',
  '__proto__',
];
/** Every name a rule speaks of, and some a hostile log could bring. */
const NAMES = [
  ...new Set(
    Object.values(RULES).flatMap((rules) =>
      SOURCE_TYPES.flatMap((source) =>
        rules[source].flatMap(([name, , from, onlyWith]) => [name, from, onlyWith ?? 'EventID']),
      ),
    ),
  ),
  '__proto__',
  'constructor',
  'toString',
  '',
  '@',
  'other',
  // What a code looks like (S20b).
  '~',
  '~1',
];

/** Events of every source whose fields take the names and the values above at random. */
export function* confusingEvents(count: number): Generator<NormalizedEvent> {
  const random = mulberry32(20261222);
  const pick = <T>(list: readonly T[]): T => list[Math.floor(random() * list.length)] as T;
  const text = () => String(pick(VALUES.filter((value) => typeof value === 'string')));
  for (let n = 0; n < count; n += 1) {
    const entries = Array.from({ length: Math.floor(random() * 14) }, () => {
      return [pick(NAMES), pick(VALUES)] as const;
    });
    yield {
      id: uuidv7(),
      ts: RECEIVED_AT.toISOString(),
      ingestedAt: RECEIVED_AT.toISOString(),
      source: pick(SOURCE_TYPES),
      host: text(),
      logsources: [],
      category: 'other',
      action: text(),
      outcome: 'unknown',
      ...(random() < 0.5 ? { user: text() } : {}),
      ...(random() < 0.5 ? { srcIp: pick(['203.0.113.9', '2001:db8::1']) } : {}),
      ...(random() < 0.5 ? { srcPort: pick([0, 7, 22]) } : {}),
      message: 'm',
      // As `JSON.parse` makes them: `__proto__` is a name like any other.
      fields: Object.fromEntries(entries),
    };
  }
}
