/**
 * The event of a guide for Windows as it comes (S76): as Fluent Bit sends it, and as a file of
 * events has it. A file does not have the text of an event, and a guide that has it does not say
 * which part of it is the data, so those are only as Fluent Bit sends them.
 */
import type { FieldValue, SourceType } from '@centinela/shared';
import { channelsOf, SYSMON_CHANNEL } from '../../src/parsers/windows/channels.js';
import type { Lines } from './guide-events.js';

type Fields = Readonly<Record<string, FieldValue>>;

/** The events of Sysmon that each category of rules is about, the usual one first. */
const SYSMON_IDS: Readonly<Record<string, readonly number[]>> = {
  process_creation: [1],
  file_change: [2],
  network_connection: [3],
  sysmon_status: [16, 4],
  process_termination: [5],
  driver_load: [6],
  image_load: [7],
  create_remote_thread: [8],
  raw_access_thread: [9],
  process_access: [10],
  file_event: [11],
  registry_add: [12],
  registry_delete: [12],
  registry_set: [13],
  registry_event: [13, 12, 14],
  create_stream_hash: [15],
  pipe_created: [17, 18],
  wmi_event: [19, 20, 21],
  dns_query: [22],
  file_delete: [23, 26],
  process_tampering: [25],
  file_executable_detected: [29],
  sysmon_error: [255],
};
/** What `EventType` says when the guide does not, for the events that are told apart by it. */
const EVENT_TYPES: Readonly<Record<string, string>> = {
  registry_add: 'CreateKey',
  registry_delete: 'DeleteValue',
  registry_set: 'SetValue',
};
const PROVIDERS: Readonly<Record<string, string>> = {
  [SYSMON_CHANNEL]: 'Microsoft-Windows-Sysmon',
  Security: 'Microsoft-Windows-Security-Auditing',
  'Microsoft-Windows-PowerShell/Operational': 'Microsoft-Windows-PowerShell',
};
/** Some guides have the name of a level, and Windows writes its number. */
const LEVELS: Readonly<Record<string, number>> = { Error: 2, Warning: 3, Information: 4 };
const POWERSHELL_CHANNEL = 'Microsoft-Windows-PowerShell/Operational';

/** What is said of an event and not by it. */
const ENVELOPE = new Set([
  ...['EventID', 'Channel', 'Computer', 'Provider_Name', 'ProviderName', 'Level', 'Keywords'],
  ...['Task', 'Opcode', 'TimeCreated', 'EventRecordID', 'Version', 'UserID'],
  ...['message', 'Message'],
]);

/** Which event of which log it is. */
function envelopeOf(fields: Fields, category?: string, service?: string) {
  const said = Number(fields['EventID'] ?? 0);
  if (category === 'ps_script') return { eventId: said || 4104, channel: POWERSHELL_CHANNEL };
  const ids = category === undefined ? undefined : SYSMON_IDS[category];
  // The log of the process rules is Sysmon's here, though some guides have the Security one.
  if (ids) return { eventId: said === 0 || said === 4688 ? (ids[0] ?? 0) : said, channel: SYSMON_CHANNEL };
  // An event that says that a log was cleared has the name of that log among its data.
  const own = said === 104 ? undefined : fields['Channel'];
  return { eventId: said, channel: String(own ?? channelsOf(service ?? '')[0] ?? 'Application') };
}

export function windowsLines(fields: Fields, category?: string, service?: string): Lines {
  const { eventId, channel } = envelopeOf(fields, category, service);
  const data: Record<string, FieldValue> = Object.fromEntries(
    Object.entries(fields).filter(
      ([name]) => !ENVELOPE.has(name) || (name === 'Channel' && eventId === 104),
    ),
  );
  const type = category === undefined ? undefined : EVENT_TYPES[category];
  if (type !== undefined) data['EventType'] ??= type;
  const provider = fields['Provider_Name'] ?? fields['ProviderName'] ?? PROVIDERS[channel];
  const level = LEVELS[String(fields['Level'])] ?? Number(fields['Level'] ?? 4);
  const keywords = String(fields['Keywords'] ?? '0x8000000000000000');
  const computer = fields['Computer'] ?? 'PC-07.andes.example';
  /** As the Event Viewer has it. */
  const text = fields['message'] ?? fields['Message'];
  const source: SourceType = channel === SYSMON_CHANNEL ? 'sysmon' : 'windows_event';
  const sent = JSON.stringify({
    ...{ ProviderName: provider, ProviderGuid: '{00000000-0000-0000-0000-000000000000}' },
    ...{ EventID: eventId, Level: level, Keywords: keywords },
    ...{ TimeCreated: '2026-12-20 14:03:12 -0500', EventRecordID: 1234 },
    ...{ Channel: channel, Computer: computer, Message: text ?? '', EventData: data },
  });
  if (text !== undefined) return { 'Fluent Bit': { source, line: sent } };
  const inFile = JSON.stringify({
    Event: {
      System: {
        Provider: { '#attributes': { Name: provider } },
        ...{ EventID: eventId, Level: level, Keywords: keywords, Channel: channel },
        Computer: computer,
        TimeCreated: { '#attributes': { SystemTime: '2026-12-20T19:03:12.000Z' } },
      },
      EventData: data,
    },
  });
  return { 'Fluent Bit': { source, line: sent }, 'a file': { source, line: inFile } };
}
