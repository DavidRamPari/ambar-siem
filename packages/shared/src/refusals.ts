/**
 * Why a line that came is no event (ARCHITECTURE §8.24): what the server answers to whoever sends
 * it, by the key with which a page says it in the language of its reader (S59).
 */
const WHOLE = {
  tooLong: 'line too long',
  empty: 'empty line',
  notJson: 'invalid JSON',
  notObject: 'not a JSON object',
  ndjson: 'invalid NDJSON line',
  noMessage: 'no message in object',
  delivery: 'delivery too long',
  time: 'invalid timestamp',
  noTime: 'missing timestamp',
  future: 'timestamp too far in the future',
  otherHost: 'host not allowed for this token',
  otherHostOfSender: 'host not allowed for this sender',
  unknownSource: 'unknown source',
  parser: 'parser error',
  setAside: 'set aside: it left the server stuck',
  database: 'refused by the database',
  syslog: 'not a syslog line',
  syslogEnvelope: 'invalid syslog envelope',
  syslogPriority: 'invalid syslog priority',
  accessLog: 'not an access log line',
  caddy: 'not a line of the access log of Caddy',
  traefik: 'not a line of the access log of Traefik',
  journalNoMessage: 'not a journald entry (no MESSAGE)',
  journalField: 'not a journald entry (a field of an unexpected type)',
  journalLeftOut: 'journald MESSAGE left out by journalctl (over 4,096 bytes: export with --all)',
  sysmonLinux: 'not a Sysmon for Linux line',
  sysmonLinuxOther: 'not a Sysmon for Linux event (another provider)',
  sysmonXmlTooLong: 'Sysmon XML too long',
  fortigate: 'not a FortiGate log line',
  fortigateCef: 'FortiGate CEF format is not supported; use the default format',
  fortigateCsv: 'FortiGate CSV format is not supported; use the default format',
  mikrotikCef: 'MikroTik CEF format is not supported; use the default format',
  m365Envelope: 'invalid Microsoft 365 envelope',
  m365: 'not a Microsoft 365 audit record',
} as const;

/** The ones that also say what was wrong, which is of the format and has no translation. */
const WITH_DETAIL = {
  sysmonXml: /^invalid Sysmon XML: (.+)$/,
  windows: /^not a Windows event \((.+)\)$/,
  sysmon: /^not a Sysmon event \((.+)\)$/,
  databaseBecause: /^refused by the database: (.+)$/,
} as const;

export type RefusalKey = keyof typeof WHOLE | keyof typeof WITH_DETAIL;

const KEY_OF: ReadonlyMap<string, RefusalKey> = new Map(
  Object.entries(WHOLE).map(([key, reason]) => [reason, key as keyof typeof WHOLE]),
);

/** Every key, for the test that keeps the words of each one. */
export const REFUSAL_KEYS: readonly RefusalKey[] = [
  ...(Object.keys(WHOLE) as Array<keyof typeof WHOLE>),
  ...(Object.keys(WITH_DETAIL) as Array<keyof typeof WITH_DETAIL>),
];

/** The key of what the server answered; undefined for an answer that it does not give. */
export function refusalOf(reason: string): { key: RefusalKey; detail: string } | undefined {
  const key = KEY_OF.get(reason);
  if (key !== undefined) return { key, detail: '' };
  for (const [name, pattern] of Object.entries(WITH_DETAIL)) {
    const detail = pattern.exec(reason)?.[1];
    if (detail !== undefined) return { key: name as keyof typeof WITH_DETAIL, detail };
  }
  return undefined;
}
