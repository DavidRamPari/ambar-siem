/**
 * What every parser gives an event as its logsources (ARCHITECTURE §4), and what somebody has to
 * connect for it to arrive. A rule for any other logsource can never match here, so this decides
 * which rules of SigmaHQ are taken (S31) and what a rule without logs is waiting for (S29).
 */
import {
  THREAT_INDICATOR_CATEGORY,
  WEB_LOG_SOURCES,
  type Feed,
  type LogSource,
} from '@centinela/shared';
import type { FortigateKind } from './fortigate/index.js';
import { classify, DEFENDER_THREAT_IDS } from './windows/classify.js';
import { DEFENDER_CHANNEL, knownServices, SECURITY_CHANNEL } from './windows/channels.js';
import {
  fortigateLogsources,
  m365Logsources,
  mikrotikLogsources,
  sysmonLinuxLogsources,
  webLogsources,
} from './index.js';
import { SECURITY_EVENT_IDS, SYSMON_EVENT_IDS } from './windows/index.js';

/** The program of a syslog line or of an entry of the journal, or a topic of RouterOS. */
const ANY = '*';

/**
 * Programs whose records have a format of their own that no parser reads. A line of one of them
 * has its name, and none of the fields that its rules ask for.
 */
const NOT_READ: ReadonlySet<string> = new Set(['auditd']);

/** The events of Sysmon that the one for Linux writes too (ARCHITECTURE §4.7). */
const SYSMON_LINUX_EVENT_IDS = [1, 3, 4, 5, 9, 10, 11, 16, 23, 255] as const;

/** Event ID 12 of Sysmon is one category or another by its type. */
const REGISTRY_TYPES = [undefined, 'CreateKey', 'DeleteKey', 'DeleteValue'] as const;

/** One of each kind of log of a FortiGate that has logsources of its own. */
const FORTIGATE_LOGS: readonly FortigateKind[] = [
  { type: 'event' },
  { type: 'traffic' },
  { type: 'traffic', subtype: 'http-transaction' },
  { type: 'utm' },
  { type: 'utm', subtype: 'webfilter' },
  { type: 'utm', subtype: 'dns' },
  { type: 'utm', subtype: 'virus', virus: 'EICAR_TEST_FILE' },
];

const KEYS = ['product', 'service', 'category'] as const;

/** The logs of Windows that are connected on their own; the others go together. */
const WINDOWS_FEEDS: ReadonlyMap<string, Feed> = new Map([
  ['sysmon', 'windows_sysmon'],
  ['security', 'windows_security'],
  ['powershell', 'windows_powershell'],
  ['powershell-classic', 'windows_powershell'],
]);

/**
 * What somebody connected for an event with these logsources to arrive; null for what no rule
 * looks at, like the lines of a device that nobody named. A line that only says that it is of
 * Sysmon for Linux does not count as one: any user can write it, and only what the parser
 * accepted as an event of Sysmon has a category.
 */
export function feedOf(logsources: readonly LogSource[]): Feed | null {
  let feed: Feed | null = null;
  for (const { product, service, category } of logsources) {
    switch (product) {
      case 'windows': {
        const own = service === undefined ? undefined : WINDOWS_FEEDS.get(service);
        if (own !== undefined) return own;
        feed = 'windows_channels';
        break;
      }
      case 'linux':
        if (category !== undefined) return 'linux_sysmon';
        // The OpenSSH of a Windows is for the rules of the one of Linux too (S83).
        feed ??= 'linux_logs';
        break;
      case 'fortigate':
      case 'mikrotik':
      case 'm365':
        return product;
      case undefined:
        if (category === 'webserver') return 'web_access';
        if (category === THREAT_INDICATOR_CATEGORY) return 'threat_lists';
        break;
    }
  }
  return feed;
}

function windows(): LogSource[][] {
  const event = (eventId: number, channel: string | undefined, eventType?: string) =>
    classify(channel === undefined ? 'sysmon' : 'windows_event', {
      eventId,
      provider: undefined,
      channel,
      eventType,
    }).logsources;
  return [
    ...SYSMON_EVENT_IDS.flatMap((id) => REGISTRY_TYPES.map((type) => event(id, undefined, type))),
    ...SECURITY_EVENT_IDS.map((id) => event(id, SECURITY_CHANNEL)),
    ...[...DEFENDER_THREAT_IDS].map((id) => event(id, DEFENDER_CHANNEL)),
    event(4104, 'Microsoft-Windows-PowerShell/Operational'),
    ...knownServices().map((service) => [{ product: 'windows', service }]),
  ];
}

function linux(): LogSource[][] {
  return [
    ...SYSMON_LINUX_EVENT_IDS.map((id) => sysmonLinuxLogsources({ 'event.code': String(id) })),
    [{ product: 'linux', service: ANY }],
  ];
}

interface Given {
  readonly feed: Feed;
  readonly logsource: LogSource;
}

let given: readonly Given[] | undefined;

/** Every logsource, once for each feed that gives it. */
function all(): readonly Given[] {
  if (given === undefined) {
    const events: LogSource[][] = [
      ...WEB_LOG_SOURCES.map(webLogsources),
      ...linux(),
      ...windows(),
      ...FORTIGATE_LOGS.map(fortigateLogsources),
      // The topic of an entry is its service, and RouterOS has some eighty.
      mikrotikLogsources(ANY),
      m365Logsources(),
      // Any event, when it has something of a list (S27).
      [{ category: THREAT_INDICATOR_CATEGORY }],
    ];
    const byKey = new Map<string, Given>();
    for (const logsources of events) {
      const feed = feedOf(logsources);
      if (feed === null) continue;
      for (const logsource of logsources) {
        byKey.set([feed, ...KEYS.map((key) => logsource[key])].join('|'), { feed, logsource });
      }
    }
    given = [...byKey.values()];
  }
  return given;
}

/** One of each. A `service` of `*` is the name of a program. */
export function givenLogsources(): readonly LogSource[] {
  const once = all().map(
    ({ logsource }) => [KEYS.map((key) => logsource[key]).join('|'), logsource] as const,
  );
  return [...new Map(once).values()];
}

/** What can send what a rule asks for: an entry with every key that its logsource sets. */
export function feedsFor(wanted: LogSource): Feed[] {
  if (wanted.service !== undefined && NOT_READ.has(wanted.service.toLowerCase())) return [];
  const feeds = all().filter(({ logsource }) =>
    KEYS.every((key) => {
      const value = wanted[key]?.toLowerCase();
      if (value === undefined) return true;
      // A program of Linux, for a rule that says that it is of Linux: `apache` alone is not one.
      if (logsource[key] === ANY) return wanted.product !== undefined;
      return logsource[key]?.toLowerCase() === value;
    }),
  );
  return [...new Set(feeds.map(({ feed }) => feed))];
}

/** Whether an event can have what a rule asks for. */
export function isGiven(wanted: LogSource): boolean {
  return feedsFor(wanted).length > 0;
}
