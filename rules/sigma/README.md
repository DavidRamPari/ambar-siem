# Vendored SigmaHQ rules

These detection rules are copied unchanged from the SigmaHQ repository and are licensed under the **Detection Rule License (DRL) 1.1** — see [LICENSE.Detection.Rules.md](LICENSE.Detection.Rules.md). Each rule keeps its `author` field, and Centinela shows that author, a link to the rule and the license in every alert a rule produces, as DRL 1.1 requires.

- Source: https://github.com/SigmaHQ/sigma

<!-- rules:update writes the version -->

- Source commit: 7e5653f48a85fd2e12f79f2ead7451776e49dce0 (2026-12-22)
- Rule links: `https://github.com/SigmaHQ/sigma/blob/<commit>/rules/<path below rules/sigma>`, and `rules-emerging-threats/` in place of `rules/emerging-threats/`

<!-- end of the version -->

## What is here

<!-- rules:update writes the folders -->

| Folder here | Upstream folder | Rules | Events |
| --- | --- | ---: | --- |
| `linux/builtin/` | `rules/linux/builtin/` | 22 | Linux syslog / auth.log (keyword rules) |
| `linux/process_creation/` | `rules/linux/process_creation/` | 123 | Sysmon for Linux event ID 1 (`sysmon_linux`, or `journald` entries of Sysmon, S15) |
| `linux/network_connection/` | `rules/linux/network_connection/` | 5 | Sysmon for Linux event ID 3 |
| `linux/file_event/` | `rules/linux/file_event/` | 8 | Sysmon for Linux event ID 11 |
| `web/webserver_generic/` | `rules/web/webserver_generic/` | 13 | web server access logs |
| `web/product/` | `rules/web/product/` | 3 | Apache and nginx specific |
| `web/proxy_generic/` | `rules/web/proxy_generic/` | 29 | FortiGate web filter and HTTP transactions (S25) |
| `network/dns/` | `rules/network/dns/` | 8 | FortiGate DNS filter, Sysmon event ID 22 (S25) |
| `category/antivirus/` | `rules/category/antivirus/` | 8 | threats that Microsoft Defender or the antivirus of a FortiGate found (S25) |
| `windows/process_creation/` | `rules/windows/process_creation/` | 1,193 | Sysmon event ID 1, Security event 4688 |
| `windows/builtin/` | `rules/windows/builtin/` | 328 | Windows event log channels by Sigma service (Security, System, Application, Windows Defender and the rest), plus one keyword rule for every Windows event |
| `windows/create_remote_thread/` | `rules/windows/create_remote_thread/` | 11 | Sysmon event ID 8 |
| `windows/create_stream_hash/` | `rules/windows/create_stream_hash/` | 9 | Sysmon event ID 15 |
| `windows/dns_query/` | `rules/windows/dns_query/` | 23 | Sysmon event ID 22 |
| `windows/driver_load/` | `rules/windows/driver_load/` | 10 | Sysmon event ID 6 |
| `windows/file/file_change/` | `rules/windows/file/file_change/` | 1 | Sysmon event ID 2 |
| `windows/file/file_delete/` | `rules/windows/file/file_delete/` | 12 | Sysmon event ID 23 |
| `windows/file/file_event/` | `rules/windows/file/file_event/` | 167 | Sysmon event ID 11 |
| `windows/file/file_executable_detected/` | `rules/windows/file/file_executable_detected/` | 1 | Sysmon event ID 29 |
| `windows/image_load/` | `rules/windows/image_load/` | 101 | Sysmon event ID 7 |
| `windows/network_connection/` | `rules/windows/network_connection/` | 51 | Sysmon event ID 3 |
| `windows/pipe_created/` | `rules/windows/pipe_created/` | 17 | Sysmon event IDs 17 and 18 |
| `windows/powershell/powershell_script/` | `rules/windows/powershell/powershell_script/` | 165 | PowerShell script blocks (event 4104) |
| `windows/process_access/` | `rules/windows/process_access/` | 23 | Sysmon event ID 10 |
| `windows/process_tampering/` | `rules/windows/process_tampering/` | 1 | Sysmon event ID 25 |
| `windows/raw_access_thread/` | `rules/windows/raw_access_thread/` | 1 | Sysmon event ID 9 |
| `windows/registry/registry_add/` | `rules/windows/registry/registry_add/` | 1 | Sysmon event ID 12 (`CreateKey`) |
| `windows/registry/registry_delete/` | `rules/windows/registry/registry_delete/` | 10 | Sysmon event ID 12 (`DeleteKey`, `DeleteValue`) |
| `windows/registry/registry_event/` | `rules/windows/registry/registry_event/` | 32 | Sysmon event IDs 12, 13 and 14 |
| `windows/registry/registry_set/` | `rules/windows/registry/registry_set/` | 206 | Sysmon event ID 13 |
| `windows/sysmon/` | `rules/windows/sysmon/` | 6 | Sysmon's status, configuration and error events, blocked files (27, 28) and executables detected (29) |
| `windows/wmi_event/` | `rules/windows/wmi_event/` | 3 | Sysmon event IDs 19, 20 and 21 |
| `network/fortinet/fortigate/` | `rules/network/fortinet/fortigate/` | 7 | FortiGate event logs over syslog (`fortigate`, S16): configuration changes |
| `cloud/m365/audit/` | `rules/cloud/m365/audit/` | 4 | Microsoft 365 audit log (`m365_audit`, S17) |
| `emerging-threats/` | `rules-emerging-threats/` | 461 | one threat each, by the year it was seen: those for a log that Ámbar reads |
| **Total** | | **3,063** | |

<!-- end of the folders -->

Not included: `rules/windows/file/file_access/` and `rules/windows/file/file_rename/`, whose events come from an ETW provider that no shipper Centinela reads sends; the PowerShell folders other than script blocks (`powershell_classic/`, `powershell_module/`), which Centinela does not read yet (`docs/decisions/S13.md`); `rules/linux/auditd/`, since Centinela does not read auditd (`docs/decisions/S15.md`); `rules/network/firewall/`, one rule about every connection to ports like 80 (`docs/decisions/S25.md`); the rules of `rules-emerging-threats/` for a log it does not read, such as that of a Mac; and `rules-threat-hunting/`, whose rules are for a person who is looking for something and would raise an alert for much that is normal (`docs/decisions/S31.md`).

## Regression samples

`regression/<folder>/<rule>/` holds SigmaHQ's JSON regression events (event logs from a test machine that must match the rule) and their `info.yml`, for the rules that have them. `regression/pipelines/process_creation_fieldmapping.yml` is SigmaHQ's field mapping for the process creation samples (`Event.EventData.<Field>`). The original `.evtx` files are not included. SigmaHQ has no samples for the Linux and web rules.

<!-- rules:update writes the samples -->

Rules with samples: 457, of which 267 are in `windows/process_creation/` and 15 in `emerging-threats/`.

<!-- end of the samples -->

## Do not edit

Never modify these files. Centinela's own rules go in `rules/centinela/` and `rules/correlation/`. `npm run rules:update` brings a newer version of all of them and says what changed ([docs/DETECTION.md](../../docs/DETECTION.md#updating-the-sigmahq-rules)).
