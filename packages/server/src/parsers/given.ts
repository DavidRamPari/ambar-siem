/**
 * Every logsource that a parser gives an event (ARCHITECTURE §4). A rule for any other one can
 * never match here, so this decides which rules of SigmaHQ are taken (S31).
 */
import type { LogSource } from '@centinela/shared';
import type { FortigateKind } from './fortigate/index.js';
import { classify, DEFENDER_THREAT_IDS } from './windows/classify.js';
import { DEFENDER_CHANNEL, knownServices, SECURITY_CHANNEL } from './windows/channels.js';
import { fortigateLogsources, m365Logsources, sysmonLinuxLogsources } from './index.js';
import { SECURITY_EVENT_IDS, SYSMON_EVENT_IDS } from './windows/index.js';

/** The program of a syslog line or of an entry of the journal, whatever it is called. */
const ANY = '*';

/**
 * Programs whose records have a format of their own that no parser reads. A line of one of them
 * has its name, and none of the fields that its rules ask for.
 */
const NOT_READ: ReadonlySet<string> = new Set(['auditd']);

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

function windows(): LogSource[] {
  const event = (eventId: number, channel: string | undefined, eventType?: string) =>
    classify(channel === undefined ? 'sysmon' : 'windows_event', {
      eventId,
      provider: undefined,
      channel,
      eventType,
    }).logsources;
  return [
    ...SYSMON_EVENT_IDS.flatMap((id) =>
      REGISTRY_TYPES.flatMap((type) => event(id, undefined, type)),
    ),
    ...SECURITY_EVENT_IDS.flatMap((id) => event(id, SECURITY_CHANNEL)),
    ...[...DEFENDER_THREAT_IDS].flatMap((id) => event(id, DEFENDER_CHANNEL)),
    ...event(4104, 'Microsoft-Windows-PowerShell/Operational'),
    ...knownServices().map((service) => ({ product: 'windows', service })),
  ];
}

function linux(): LogSource[] {
  return [
    ...SYSMON_EVENT_IDS.flatMap((id) =>
      REGISTRY_TYPES.flatMap((type) =>
        sysmonLinuxLogsources({
          'event.code': String(id),
          ...(type !== undefined && { EventType: type }),
        }),
      ),
    ),
    { product: 'linux', service: ANY },
  ];
}

let given: readonly LogSource[] | undefined;

/** One of each. A `service` of `*` is the name of a program. */
export function givenLogsources(): readonly LogSource[] {
  if (given === undefined) {
    const all = [
      { category: 'webserver' },
      { service: 'nginx' },
      { service: 'apache' },
      ...linux(),
      ...windows(),
      ...FORTIGATE_LOGS.flatMap(fortigateLogsources),
      ...m365Logsources(),
    ];
    given = [
      ...new Map(all.map((entry) => [KEYS.map((key) => entry[key]).join('|'), entry])).values(),
    ];
  }
  return given;
}

/** Whether an event can have what a rule asks for: every key that its logsource sets. */
export function isGiven(wanted: LogSource): boolean {
  if (wanted.service !== undefined && NOT_READ.has(wanted.service.toLowerCase())) return false;
  return givenLogsources().some((entry) =>
    KEYS.every((key) => {
      const value = wanted[key]?.toLowerCase();
      return value === undefined || entry[key] === ANY || entry[key]?.toLowerCase() === value;
    }),
  );
}
