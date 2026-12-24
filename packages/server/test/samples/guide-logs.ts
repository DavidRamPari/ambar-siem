/**
 * The test events of the guides whose rules are for no product, as the logs that have them
 * (S25). A guide writes an event with the names that its rule uses. Here it is what a FortiGate,
 * Microsoft Defender or Sysmon would have written, for the parsers to read.
 */
import { join } from 'node:path';
import type { FieldValue, SourceType } from '@centinela/shared';
import { fixtureFields } from '../../src/content/schema.js';
import { readContentDir } from '../../src/content/validate.js';
import { loadRuleSet } from '../../src/detection/index.js';
import { MAPPINGS } from '../../src/detection/mapping.js';
import { repoRoot } from '../../src/paths.js';

export interface GuideLog {
  /** The file of the rule, below `rules/`. */
  readonly rule: string;
  readonly ruleId: string;
  /** Whether the rule has to match it. */
  readonly matches: boolean;
  /** Which log it is made into. */
  readonly as: LogKind;
  readonly source: SourceType;
  readonly line: string;
}

export type LogKind =
  | 'web filter'
  | 'web filter, path only'
  | 'HTTP transaction'
  | 'DNS filter'
  | 'Sysmon'
  | 'antivirus of a FortiGate'
  | 'Microsoft Defender'
  | 'traffic';

type Fields = Record<string, FieldValue>;
type Made = readonly [as: LogKind, source: SourceType, line: string];

/** A line of FortiOS. */
function fortigate(fields: Record<string, FieldValue | undefined>): string {
  const pairs = Object.entries(fields).flatMap(([key, value]) =>
    value === undefined || value === null
      ? []
      : [`${key}="${String(value).replaceAll(/["\\]/g, '\\$&')}"`],
  );
  return `<189>date=2026-12-20 time=14:03:12 tz="-0500" devname="fw-01" ${pairs.join(' ')}`;
}

const windows = (EventID: number, Channel: string, EventData: Fields): string =>
  JSON.stringify({
    Event: {
      System: {
        EventID,
        Channel,
        Computer: 'PC-07',
        TimeCreated: { '#attributes': { SystemTime: '2026-12-20T19:03:12.000Z' } },
      },
      EventData,
    },
  });

function webLogs(event: Fields): Made[] {
  const host = String(event['cs-host'] ?? '');
  const query = event['cs-uri-query'];
  const parts = `${String(event['cs-uri-stem'] ?? '/')}${query ? `?${String(query)}` : ''}`;
  const uri = String(event['c-uri'] ?? event['cs-uri'] ?? parts);
  const whole = /^[a-z]+:\/\//i.test(uri) ? uri : `https://${host}${uri}`;
  const path = whole.replace(/^[a-z]+:\/\/[^/?#]*/i, '') || '/';
  const service = /^http:/i.test(whole) ? 'HTTP' : 'HTTPS';
  const common = {
    srcip: event['src_ip'] ?? '10.20.0.15',
    dstip: event['dst_ip'] ?? '203.0.113.77',
    hostname: host,
    agent: event['c-useragent'] ?? event['cs-user-agent'],
    httpmethod: event['cs-method'],
  };
  const filter = { type: 'utm', subtype: 'webfilter', service, ...common };
  return [
    ['web filter', 'fortigate', fortigate({ ...filter, url: whole })],
    ['web filter, path only', 'fortigate', fortigate({ ...filter, url: path })],
    [
      'HTTP transaction',
      'fortigate',
      fortigate({
        ...{ type: 'traffic', subtype: 'http-transaction', ...common },
        ...{ url: whole, statuscode: event['sc-status'] },
      }),
    ],
  ];
}

const MADE: Readonly<Record<string, (event: Fields) => Made[]>> = {
  proxy: webLogs,
  dns: ({ query = null, record_type = null }) => [
    [
      'DNS filter',
      'fortigate',
      fortigate({ type: 'utm', subtype: 'dns', qname: query, qtype: record_type }),
    ],
    ['Sysmon', 'sysmon', windows(22, 'Microsoft-Windows-Sysmon/Operational', { QueryName: query })],
  ],
  antivirus: ({ Signature = null, Filename = null }) => [
    [
      'antivirus of a FortiGate',
      'fortigate',
      fortigate({ type: 'utm', subtype: 'virus', virus: Signature, filename: Filename }),
    ],
    [
      'Microsoft Defender',
      'windows_event',
      windows(1116, 'Microsoft-Windows-Windows Defender/Operational', {
        'Threat Name': Signature,
        Path: `file:_${String(Filename)}`,
      }),
    ],
  ],
  firewall: ({ src_ip = null, dst_ip = null, dst_port = null }) => [
    [
      'traffic',
      'fortigate',
      fortigate({
        ...{ type: 'traffic', subtype: 'forward', action: 'accept' },
        ...{ srcip: src_ip, dstip: dst_ip, dstport: dst_port },
      }),
    ],
  ],
};

/** Every one of them, by rule. */
export function guideLogs(): GuideLog[] {
  const { rules } = loadRuleSet(join(repoRoot, 'rules'));
  const categories = new Set(MAPPINGS.map(({ category }) => category));
  const content = new Map(
    readContentDir(join(repoRoot, 'content', 'sigma')).entries.map((entry) => [
      entry.content.rule.id.toLowerCase(),
      entry.content,
    ]),
  );
  return rules.flatMap(({ meta: { id, path, logsource } }) => {
    const { product, category = '' } = logsource ?? {};
    const made = product === undefined && categories.has(category) ? MADE[category] : undefined;
    const fixtures = content.get(id.toLowerCase())?.fixtures;
    if (made === undefined || !fixtures) return [];
    return (['positive', 'negative'] as const).flatMap((kind) =>
      fixtures[kind].flatMap(({ event }) =>
        made(fixtureFields(event)).map(([as, source, line]) => ({
          ...{ rule: path.replace(/^rules\//, ''), ruleId: id, matches: kind === 'positive' },
          ...{ as, source, line },
        })),
      ),
    );
  });
}
