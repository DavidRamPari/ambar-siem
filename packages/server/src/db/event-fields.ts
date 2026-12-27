/**
 * What `events.fields` holds (ARCHITECTURE §8.6): each value of an event once (S19b), and the
 * names of its fields as codes (S20b).
 *
 * A parser gives an event the same value under several names, so that rules written for any
 * of them match: the address of a web request is `c-ip`, `source.ip` and `source.address`,
 * and a column of the table besides. That is right in memory, and on disk the copies were a
 * third of everything. Here an event is stored without the names whose value another one
 * gives, and reading it back puts them in again, exactly as they were.
 *
 * `RULES` says which name comes from which. Nothing depends on a rule being right for an
 * event: a name is left out only when its rule gives the very value it has, and a name a
 * rule would add that the event does not have is written down in `absent`.
 */
import type { FieldValue, NormalizedEvent, SourceType } from '@centinela/shared';

type Fields = Readonly<Record<string, FieldValue>>;
/** The columns of the table a name can come from. */
interface Columns {
  host: string;
  action: string;
  outcome: string;
  category: string;
  user?: string | undefined;
  srcIp?: string | undefined;
  srcPort?: number | undefined;
}

/** How a name's value comes from another's. */
export type Derivation =
  /** The same value. */
  | 'same'
  /** A whole number, written as text. */
  | 'text'
  /** A whole number, from its decimal digits. */
  | 'number'
  /** ASCII text in lower case. */
  | 'lower'
  /** What follows the last slash, of either kind: a file's name, or `1.1` of `HTTP/1.1`. */
  | 'base';

/**
 * A name, how it comes from another, and which: a field, or a column when it begins with
 * `@`. With a fourth, the rule only holds for events that have that field.
 */
export type Rule = readonly [name: string, derivation: Derivation, from: string, onlyWith?: string];

/** Every event: `buildEvent` gives it these. */
const EVERY: readonly Rule[] = [
  ['host.name', 'same', '@host'],
  ['event.action', 'same', '@action'],
  ['event.outcome', 'same', '@outcome'],
  ['event.category', 'same', '@category'],
  ['user.name', 'same', '@user'],
  ['source.ip', 'same', '@srcIp'],
  ['source.port', 'same', '@srcPort'],
];

/** Access logs. The names of Sigma's web rules are the shorter ones, so they stay. */
const WEB: readonly Rule[] = [
  ...EVERY,
  ['c-ip', 'same', '@srcIp'],
  ['source.address', 'same', '@srcIp'],
  ['cs-username', 'same', '@user'],
  ['http.request.method', 'same', 'cs-method'],
  ['url.path', 'same', 'cs-uri-stem'],
  ['url.original', 'same', 'cs-uri-stem'],
  ['url.query', 'same', 'cs-uri-query'],
  ['http.version', 'base', 'cs-version'],
  ['http.response.status_code', 'same', 'sc-status'],
  ['http.response.body.bytes', 'same', 'sc-bytes'],
  ['http.request.referrer', 'same', 'cs-referer'],
  ['user_agent.original', 'same', 'cs-user-agent'],
];

/**
 * What Sysmon says, on Windows and on Linux: its own names stay, and the ECS ones come from
 * them. `Initiated` is in its network connections and in nothing else.
 */
const SYSMON: readonly Rule[] = [
  ...EVERY,
  ['Computer', 'same', '@host', 'EventID'],
  ['SourceIp', 'same', '@srcIp', 'Initiated'],
  ['event.code', 'text', 'EventID'],
  ['event.provider', 'same', 'Provider_Name'],
  ['process.executable', 'same', 'Image'],
  ['process.name', 'base', 'Image'],
  ['process.pid', 'number', 'ProcessId'],
  ['process.command_line', 'same', 'CommandLine'],
  ['process.parent.executable', 'same', 'ParentImage'],
  ['process.parent.name', 'base', 'ParentImage'],
  ['process.parent.pid', 'number', 'ParentProcessId'],
  ['process.parent.command_line', 'same', 'ParentCommandLine'],
  ['destination.ip', 'same', 'DestinationIp'],
  ['destination.port', 'number', 'DestinationPort'],
  ['destination.domain', 'same', 'DestinationHostname'],
  ['network.transport', 'lower', 'Protocol'],
  ['file.path', 'same', 'TargetFilename'],
  ['file.name', 'base', 'TargetFilename'],
  ['dll.path', 'same', 'ImageLoaded'],
  ['dll.name', 'base', 'ImageLoaded'],
  ['registry.path', 'same', 'TargetObject'],
];

const WINDOWS: readonly Rule[] = [
  ...SYSMON,
  ['winlog.channel', 'same', 'Channel'],
  // A sign-in of the Security log.
  ['IpAddress', 'same', '@srcIp', 'IpPort'],
];
/** Sysmon for Linux writes a user without a domain. The journal holds its events too. */
const LINUX: readonly Rule[] = [...SYSMON, ['User', 'same', '@user', 'EventID']];

const SYSLOG: readonly Rule[] = [
  ...EVERY,
  ['log.syslog.hostname', 'same', '@host'],
  ['log.syslog.appname', 'same', 'process.name'],
  ['log.syslog.procid', 'text', 'process.pid'],
];

const FORTIGATE: readonly Rule[] = [
  ...EVERY,
  ['srcip', 'same', '@srcIp'],
  ['srcport', 'text', '@srcPort'],
  ['user', 'same', '@user'],
  ['destination.ip', 'same', 'dstip'],
  ['destination.port', 'number', 'dstport'],
  ['observer.name', 'same', 'devname'],
  ['observer.serial_number', 'same', 'devid'],
];

export type Rules = Readonly<Record<SourceType, readonly Rule[]>>;

const VERSION_1: Rules = {
  linux_auth: [...EVERY, ['source.address', 'same', '@srcIp']],
  nginx_access: WEB,
  apache_access: WEB,
  caddy_access: EVERY,
  traefik_access: EVERY,
  sysmon: WINDOWS,
  windows_event: WINDOWS,
  sysmon_linux: LINUX,
  journald: LINUX,
  syslog: SYSLOG,
  fortigate: FORTIGATE,
  mikrotik: EVERY,
  m365_audit: EVERY,
};

/**
 * The rules each stored event was written with, by `events.fields_version`. An event is read
 * with the rules it was stored with, so the ones here never change: a better set is a new
 * version (`test/db/event-fields.test.ts` holds an event of each version as it was stored).
 * Version 2 has the rules of the first, and the names it keeps are codes.
 */
export const RULES = {
  1: VERSION_1,
  2: VERSION_1,
} as const satisfies Readonly<Record<number, Rules>>;

/** The version new events are stored with. */
export const FIELDS_VERSION = 2;

/**
 * The names that version 2 stores as codes. Every event of a kind repeats the same ones: in a
 * line of a web log they were half as long as their values, and in an event of Windows longer.
 * The code of a name is its place here in base 16, after a `~`, so the names there are most of
 * go first and none can move. Any other name is stored as it is. `named_fields`, in the
 * database, reads the codes for whoever writes SQL by hand (migration 014).
 */
export const NAMES: readonly string[] = [
  'process.name cs-method cs-uri-stem cs-uri-query cs-version sc-status sc-bytes cs-referer',
  'cs-user-agent http.request.time process.pid EventID ProcessId Image CommandLine Channel',
  'Provider_Name RuleName UtcTime ProcessGuid CurrentDirectory User user.domain user.id',
  'LogonId LogonGuid Hashes ParentProcessId ParentProcessGuid ParentImage ParentCommandLine',
  'ParentUser SubjectUserSid SubjectUserName SubjectDomainName SubjectLogonId FileVersion',
  'Description Product Company OriginalFileName TerminalSessionId IntegrityLevel',
  'TargetFilename CreationUtcTime EventType TargetObject Details Protocol Initiated',
  'SourceIsIpv6 SourceIp SourceHostname SourcePort SourcePortName DestinationIsIpv6',
  'DestinationIp DestinationHostname DestinationPort DestinationPortName network.direction',
  'ImageLoaded Signed Signature SignatureStatus QueryName QueryStatus QueryResults',
  'dns.question.name SourceProcessGUID SourceProcessGuid SourceProcessId SourceThreadId',
  'SourceImage SourceUser TargetProcessGUID TargetProcessGuid TargetProcessId TargetImage',
  'TargetUser GrantedAccess CallTrace NewThreadId StartAddress StartModule StartFunction',
  'PipeName PreviousCreationUtcTime IsExecutable Archived Hash Contents Configuration',
  'ConfigurationFileHash TargetUserSid TargetUserName TargetDomainName TargetLogonId',
  'TargetLogonGuid TargetServerName TargetInfo TargetSid LogonType LogonProcessName',
  'AuthenticationPackageName WorkstationName TransmittedServices LmPackageName KeyLength',
  'IpAddress IpPort ProcessName ImpersonationLevel RestrictedAdminMode RemoteCredentialGuard',
  'VirtualAccount ElevatedToken TargetOutboundUserName TargetOutboundDomainName',
  'TargetLinkedLogonId PrivilegeList Status SubStatus FailureReason NewProcessId',
  'NewProcessName TokenElevationType ParentProcessName MandatoryLabel ServiceName ServiceSid',
  'ServiceFileName ServiceType ServiceStartType ServiceAccountName TicketOptions',
  'TicketEncryptionType PreAuthType TaskName TaskContent ObjectServer ObjectType ObjectName',
  'HandleId AccessMask AccessList AccessReason ShareName ShareLocalPath RelativeTargetName',
  'MemberName MemberSid SamAccountName UserPrincipalName group.name group.domain group.id',
  'process.executable process.command_line process.parent.command_line Path MessageNumber',
  'MessageTotal ScriptBlockText ScriptBlockId log.syslog.priority log.syslog.facility.code',
  'log.syslog.facility.name log.syslog.severity.code log.syslog.severity.name',
  'log.syslog.version log.syslog.msgid log.syslog.structured_data journald.pid journald.uid',
  'journald.gid journald.cursor journald.process.name journald.process.executable',
  'journald.process.command_line systemd.unit systemd.transport session.service session.id',
  'ssh.method ssh.invalid_user sudo.command sudo.target_user sudo.tty sudo.pwd source.ip',
  'source.address c-ip destination.ip destination.port network.transport url.original',
  'url.query_decoded date time devname devid logid type subtype level vd eventtime tz srcip',
  'srcport srcintf srcintfrole dstip dstport dstintf dstintfrole sessionid proto action',
  'policyid policytype service trandisp duration sentbyte rcvdbyte sentpkt rcvdpkt appcat',
  'srccountry dstcountry msg user group ui status reason logdesc observer.vendor',
  'observer.product CreationTime Id Operation OrganizationId organization.id RecordType',
  'ResultStatus UserKey UserType Version Workload UserId event.provider event.code ObjectId',
  'ClientIP ClientIPAddress ActorIpAddress AppId ClientAppId ApplicationId ExternalAccess',
  'OrganizationName OriginatingServer TokenTenantId AzureActiveDirectoryEventType',
  'ActorContextId InterSystemsId IntraSystemId SupportTicketId TargetContextId SessionId',
  'AppPoolName CorrelationID RequestId ErrorNumber ResultStatusDetail UserAgent RequestType',
  'MailboxGuid MailboxOwnerSid MailboxOwnerUPN LogonUserSid InternalLogonType',
  'ClientInfoString user.target.name',
]
  .join(' ')
  .split(' ');

const MARK = '~';
const codes: ReadonlyMap<string, string> = new Map(
  NAMES.map((name, place) => [name, `${MARK}${place.toString(16)}`]),
);
const named: ReadonlyMap<string, string> = new Map([...codes].map(([name, code]) => [code, name]));

/** The name a field has in what is stored; undefined when no event of the version has it. */
export function storedName(name: string, version: number): string | undefined {
  if (version === 1) return name;
  return name.startsWith(MARK) ? undefined : (codes.get(name) ?? name);
}

/**
 * The only addresses that come back from the `inet` column written as they went in: an IPv4
 * address of an event has one form (`ipAddressSchema` takes no leading zeros).
 */
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const DIGITS = /^(?:0|[1-9]\d{0,14})$/;
// eslint-disable-next-line no-control-regex -- every ASCII character, the control ones too
const ASCII = /^[\x00-\x7f]*$/;

function columnOf(columns: Columns, name: string): FieldValue | undefined {
  switch (name) {
    case '@host':
      return columns.host;
    case '@action':
      return columns.action;
    case '@outcome':
      return columns.outcome;
    case '@category':
      return columns.category;
    case '@user':
      return columns.user;
    case '@srcPort':
      return columns.srcPort;
    case '@srcIp':
      return columns.srcIp !== undefined && IPV4.test(columns.srcIp) ? columns.srcIp : undefined;
    default:
      throw new Error(`no column ${name}`);
  }
}

/** The value a rule gives an event, or undefined when it gives none. */
function derive(rule: Rule, columns: Columns, fields: Fields): FieldValue | undefined {
  const [, derivation, from, onlyWith] = rule;
  if (onlyWith !== undefined && fields[onlyWith] === undefined) return undefined;
  const value = from.startsWith('@') ? columnOf(columns, from) : fields[from];
  if (value === undefined || value === null) return undefined;
  if (derivation === 'same') return value;
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) return undefined;
    if (derivation === 'text') return String(value);
    return derivation === 'number' ? value : undefined;
  }
  if (typeof value !== 'string') return undefined;
  switch (derivation) {
    case 'number':
      return DIGITS.test(value) ? Number(value) : undefined;
    case 'lower':
      return ASCII.test(value) ? value.toLowerCase() : undefined;
    case 'base':
      return value.slice(Math.max(value.lastIndexOf('/'), value.lastIndexOf('\\')) + 1);
    default:
      return undefined;
  }
}

export interface PackedFields {
  /** The fields whose value no other gives, by the names they are stored under. */
  fields: Record<string, FieldValue>;
  /** Names the rules would add and the event does not have; null when there are none. */
  absent: string[] | null;
  version: keyof typeof RULES;
}

/** An event's fields as they are stored. */
export function packFields(event: NormalizedEvent): PackedFields {
  // One with a name that looks like a code is stored as before there were codes.
  const names = Object.keys(event.fields);
  const version = names.some((name) => name.startsWith(MARK)) ? 1 : FIELDS_VERSION;
  const repeated = new Set<string>();
  const absent: string[] = [];
  for (const rule of RULES[version][event.source]) {
    const [name] = rule;
    const derived = derive(rule, event, event.fields);
    if (derived === undefined) continue;
    const value = event.fields[name];
    if (value === derived) repeated.add(name);
    else if (value === undefined) absent.push(name);
  }
  const kept = Object.entries(event.fields)
    .filter(([name]) => !repeated.has(name))
    .map(([name, value]) => [storedName(name, version) ?? name, value] as const);
  return { fields: Object.fromEntries(kept), absent: absent.length === 0 ? null : absent, version };
}

/** The fields of a stored event as its parser made them. */
export function unpackFields(
  source: SourceType,
  columns: Columns,
  stored: Fields,
  version: number,
  absent: readonly string[] | null,
): Record<string, FieldValue> {
  const rules = (RULES as Readonly<Record<number, Rules>>)[version];
  if (rules === undefined) throw new Error(`fields stored with version ${version}, unknown here`);
  const kept: Fields =
    version === 1
      ? stored
      : Object.fromEntries(
          Object.entries(stored).map(([name, value]) => [named.get(name) ?? name, value]),
        );
  const fields = { ...kept };
  for (const rule of rules[source]) {
    const [name] = rule;
    if (Object.hasOwn(kept, name) || absent?.includes(name)) continue;
    const derived = derive(rule, columns, kept);
    if (derived !== undefined) fields[name] = derived;
  }
  return fields;
}
