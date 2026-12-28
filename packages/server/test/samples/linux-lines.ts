/**
 * The event of a guide for Linux as it comes (S76): what a program says, in auth.log, in the
 * journal and through the collector, or what Sysmon for Linux writes.
 */
import type { FieldValue } from '@centinela/shared';
import {
  FILE_CREATE,
  journalEntry,
  NETWORK_CONNECT,
  processCreate,
  sysmonJournalEntry,
  sysmonXml,
  syslogLine,
  type DataPairs,
} from '../parsers/sysmon-linux-samples.js';
import type { Lines } from './guide-events.js';

type Fields = Readonly<Record<string, FieldValue>>;
/** `Oct 25 14:03:12 bastion-01 sudo[4011]: what it says`. */
const HEADER = /^([A-Z][a-z]{2} +\d+ [\d:]{8}) (\S+) ([^\s[\]:]+)(?:\[(\d+)\])?: ?(.*)$/s;
/** What does not go in auth.log. */
const ELSEWHERE = new Set(['syslog', 'cron', 'clamav', 'guacamole', 'vsftpd']);

/** The facilities of syslog that the guides name, by their number. */
const FACILITIES: Readonly<Record<string, number>> = {
  ...{ kern: 0, daemon: 3, syslog: 5, authpriv: 10, local6: 22 },
};

function said(fields: Fields, message: string, service: string | undefined): Lines {
  const [, , host = 'host01', program = 'app', pid, text = message] = HEADER.exec(message) ?? [];
  const tag = pid === undefined ? '-' : pid;
  // A program that signs people in says so to `authpriv`, and any other to `daemon`.
  const usual = ELSEWHERE.has(service ?? '') ? FACILITIES['daemon'] : FACILITIES['authpriv'];
  const facility = FACILITIES[String(fields['facility'])] ?? usual ?? 3;
  return {
    ...(!ELSEWHERE.has(service ?? '') && { 'auth.log': { source: 'linux_auth', line: message } }),
    'the journal': {
      source: 'journald',
      line: journalEntry({
        ...{ SYSLOG_IDENTIFIER: program, SYSLOG_PID: pid, _PID: pid, _COMM: program },
        ...{ SYSLOG_FACILITY: String(facility), _HOSTNAME: host, MESSAGE: text },
      }),
    },
    'the collector': {
      source: 'syslog',
      line: JSON.stringify({
        message: `<${facility * 8 + 6}>1 2026-10-25T14:03:12-05:00 ${host} ${program} ${tag} - - ${text}`,
        ...{ product: 'linux', transport: 'tcp', peer: '10.0.4.7' },
      }),
    },
  };
}

const EVENTS: Readonly<Record<string, readonly [id: number, data: DataPairs]>> = {
  process_creation: [1, processCreate()],
  network_connection: [3, NETWORK_CONNECT],
  file_event: [11, FILE_CREATE],
};

/** The same event of Sysmon for Linux with what the guide says of it. */
function sysmon([id, usual]: readonly [number, DataPairs], fields: Fields): Lines {
  const xml = sysmonXml(
    id,
    usual.map(([name, value]) => [name, String(fields[name] ?? value)] as const),
  );
  return {
    'Sysmon in a file': { source: 'sysmon_linux', line: syslogLine(xml) },
    'Sysmon in the journal': { source: 'journald', line: sysmonJournalEntry(xml) },
  };
}

/** How the event of a guide comes; none when it is of a log that Ámbar does not read. */
export function linuxLines(fields: Fields, category?: string, service?: string): Lines {
  const event = category === undefined ? undefined : EVENTS[category];
  if (event !== undefined) return sysmon(event, fields);
  const { message } = fields;
  return typeof message === 'string' ? said(fields, message, service) : {};
}
