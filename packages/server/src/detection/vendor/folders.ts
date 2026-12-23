/**
 * What Ámbar takes from SigmaHQ (S31, `rules/sigma/README.md`): the folders of `rules/` that
 * have to do with a source it reads, and, of `rules-emerging-threats/`, the rules for one.
 */

export interface VendoredFolder {
  /** Below `rules/sigma/` here, and below `rules/` there. */
  readonly path: string;
  /** The events that its rules are for, as the README says it. */
  readonly events: string;
}

/**
 * `network/firewall` is not here. What it has is one rule for each connection to port 80, 21 or
 * 3306 that a firewall lets through, which is most of what a firewall sees (S25).
 */
export const VENDORED_FOLDERS: readonly VendoredFolder[] = [
  { path: 'linux/builtin', events: 'Linux syslog / auth.log (keyword rules)' },
  {
    path: 'linux/process_creation',
    events: 'Sysmon for Linux event ID 1 (`sysmon_linux`, or `journald` entries of Sysmon, S15)',
  },
  { path: 'linux/network_connection', events: 'Sysmon for Linux event ID 3' },
  { path: 'linux/file_event', events: 'Sysmon for Linux event ID 11' },
  { path: 'web/webserver_generic', events: 'web server access logs' },
  { path: 'web/product', events: 'Apache and nginx specific' },
  { path: 'web/proxy_generic', events: 'FortiGate web filter and HTTP transactions (S25)' },
  { path: 'network/dns', events: 'FortiGate DNS filter, Sysmon event ID 22 (S25)' },
  {
    path: 'category/antivirus',
    events: 'threats that Microsoft Defender or the antivirus of a FortiGate found (S25)',
  },
  { path: 'windows/process_creation', events: 'Sysmon event ID 1, Security event 4688' },
  {
    path: 'windows/builtin',
    events:
      'Windows event log channels by Sigma service (Security, System, Application, Windows Defender and the rest), plus one keyword rule for every Windows event',
  },
  { path: 'windows/create_remote_thread', events: 'Sysmon event ID 8' },
  { path: 'windows/create_stream_hash', events: 'Sysmon event ID 15' },
  { path: 'windows/dns_query', events: 'Sysmon event ID 22' },
  { path: 'windows/driver_load', events: 'Sysmon event ID 6' },
  { path: 'windows/file/file_change', events: 'Sysmon event ID 2' },
  { path: 'windows/file/file_delete', events: 'Sysmon event ID 23' },
  { path: 'windows/file/file_event', events: 'Sysmon event ID 11' },
  { path: 'windows/file/file_executable_detected', events: 'Sysmon event ID 29' },
  { path: 'windows/image_load', events: 'Sysmon event ID 7' },
  { path: 'windows/network_connection', events: 'Sysmon event ID 3' },
  { path: 'windows/pipe_created', events: 'Sysmon event IDs 17 and 18' },
  {
    path: 'windows/powershell/powershell_script',
    events: 'PowerShell script blocks (event 4104)',
  },
  { path: 'windows/process_access', events: 'Sysmon event ID 10' },
  { path: 'windows/process_tampering', events: 'Sysmon event ID 25' },
  { path: 'windows/raw_access_thread', events: 'Sysmon event ID 9' },
  { path: 'windows/registry/registry_add', events: 'Sysmon event ID 12 (`CreateKey`)' },
  {
    path: 'windows/registry/registry_delete',
    events: 'Sysmon event ID 12 (`DeleteKey`, `DeleteValue`)',
  },
  { path: 'windows/registry/registry_event', events: 'Sysmon event IDs 12, 13 and 14' },
  { path: 'windows/registry/registry_set', events: 'Sysmon event ID 13' },
  {
    path: 'windows/sysmon',
    events:
      "Sysmon's status, configuration and error events, blocked files (27, 28) and executables detected (29)",
  },
  { path: 'windows/wmi_event', events: 'Sysmon event IDs 19, 20 and 21' },
  {
    path: 'network/fortinet/fortigate',
    events: 'FortiGate event logs over syslog (`fortigate`, S16): configuration changes',
  },
  { path: 'cloud/m365/audit', events: 'Microsoft 365 audit log (`m365_audit`, S17)' },
];

/** The rules about one threat, by the year it was seen. */
export const EMERGING_THREATS = 'emerging-threats';
const UPSTREAM_EMERGING_THREATS = 'rules-emerging-threats';

/** Where SigmaHQ has what is at `path` below `rules/sigma/`. */
export function upstreamPath(path: string): string {
  return path.startsWith(`${EMERGING_THREATS}/`)
    ? `${UPSTREAM_EMERGING_THREATS}/${path.slice(EMERGING_THREATS.length + 1)}`
    : `rules/${path}`;
}
