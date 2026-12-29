# Event logs of Windows

Six `.evtx` files that Windows wrote, compressed. Five are the samples with which [SigmaHQ](https://github.com/SigmaHQ/sigma/tree/master/regression_data) tests its rules, unchanged, under the Detection Rule License 1.1 (`rules/sigma/LICENSE.Detection.Rules.md`). SigmaHQ also gives each one as JSON, made by another program, and those are in `rules/sigma/regression`: the test compares the two.

The other, `forwarded.evtx.gz`, is from [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) (`TA0001-Initial access/T1078-Valid accounts/ID1149-RDP success logins to multiple hosts.evtx`), unchanged, which its author gives with CC0 1.0. It is of a laboratory. It has eleven events that a Windows gathered from eleven machines (S84).

| File | What it has | In `rules/sigma/regression` |
| --- | --- | --- |
| `security.evtx.gz` | an event 4648 of the Security log | `windows/builtin/security/win_security_explicit_credential_local_logon/` |
| `sysmon.evtx.gz` | three processes of Sysmon | `windows/process_creation/proc_creation_win_findstr_security_keyword_lookup/` |
| `powershell.evtx.gz` | a script block, of 4104 | `windows/powershell/powershell_script/posh_ps_hktl_rubeus/` |
| `wmi.evtx.gz` | data under `UserData` | `windows/builtin/wmi/win_wmi_activity_nteventlogfile_cleareventlog/` |
| `application.evtx.gz` | an error of a program | `emerging-threats/2024/Exploits/CVE-2024-49113/win_application_error_exploit_cve_2024_49113_ldap_nightmare/` |
