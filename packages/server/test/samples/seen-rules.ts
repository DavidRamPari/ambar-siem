/**
 * The rules of Ámbar that a real program has made fire, each with a file that has the lines
 * (promises review). `test/detection/real-programs.test.ts` raises each one with its file, and
 * `test/proof.test.ts` holds the table of rules of `docs/PROOF.md` to this list. The others have
 * only been tried with lines that we wrote: that table says which.
 */
import type { SourceType } from '@centinela/shared';

/** What OpenSSH, sudo, useradd, usermod and gpasswd wrote during the rehearsals. */
export const AUTH = 'ubuntu-24.04-rehearsal-auth.log';

/** The 32 records that a trial of Microsoft 365 sent in December 2026 (S17-recorded). */
export const TENANT = 'm365-recorded.ndjson';

/**
 * The events that SigmaHQ recorded from a Windows with Sysmon for the samples of its own rules
 * (`rules/sigma/regression/`).
 */
export const SIGMAHQ_SAMPLES = 'rules/sigma/regression';

/** What a Windows Server 2025 wrote while an administrator came in by SSH twice (S82). */
export const WINDOWS_SSH = 'scripts/captures/fluent-bit/windows-openssh.ndjson';

/**
 * What a Windows wrote in its Security log and in the one of OpenSSH while somebody gave it wrong
 * passwords by SSH, which somebody else recorded in 2021 and published (S83).
 */
export const WINDOWS_TRIED = 'windows-openssh-tried-security.ndjson';
export const WINDOWS_TRIED_SSH = 'windows-openssh-tried.ndjson';

/**
 * What the domain controller and two servers of a laboratory wrote, from the same collection (S85):
 * two attacks on the passwords of the domain by Kerberos, an account that somebody put in three
 * local groups, and a Remote Desktop that let nobody in.
 */
export const KERBEROS_ONE = 'windows-kerberos-one-account.ndjson';
export const KERBEROS_MANY = 'windows-kerberos-many-accounts.ndjson';
export const LOCAL_GROUPS = 'windows-local-groups.ndjson';
export const REMOTE_DESKTOP = 'windows-remote-desktop-refused.ndjson';

/**
 * What tenants of Microsoft 365 wrote while Splunk's team attacked them for the tests of its own
 * rules, and lines of a FortiGate and of two MikroTik that CrowdSec has in the tests of its own
 * (S88). `NOTICE` says whose they are and what was changed in them.
 */
export const TENANTS_ATTACKED = 'm365-attacks.ndjson';
export const FORTIGATE_VPN = 'fortigate-vpn-refused.log';
export const MIKROTIK = 'mikrotik-refused.log';

export const WEB_SERVERS = [
  ['nginx-1.24', 'nginx_access'],
  ['apache-2.4', 'apache_access'],
  ['caddy-2.10', 'caddy_access'],
  ['traefik-3.8', 'traefik_access'],
] as const satisfies ReadonlyArray<readonly [string, SourceType]>;

export const SEEN = [
  ['centinela-ssh-auth-failure', AUTH, 'linux_auth'],
  ['centinela-ssh-auth-success', AUTH, 'linux_auth'],
  ['centinela-ssh-unknown-user', AUTH, 'linux_auth'],
  ['centinela-sudo-auth-failure', AUTH, 'linux_auth'],
  ['centinela-sudo-user-not-in-sudoers', AUTH, 'linux_auth'],
  ['centinela-user-created', AUTH, 'linux_auth'],
  ['centinela-user-added-to-privileged-group', AUTH, 'linux_auth'],
  ['centinela-user-added-to-adm-group', AUTH, 'linux_auth'],
  ['centinela-ssh-bruteforce', AUTH, 'linux_auth'],
  ['centinela-ssh-bruteforce-success', AUTH, 'linux_auth'],
  ['centinela-ssh-password-spraying', AUTH, 'linux_auth'],
  ['centinela-ssh-password-spraying-success', AUTH, 'linux_auth'],
  ['centinela-privileged-account-created', AUTH, 'linux_auth'],
  // With the address of the brute force in a list of threats, which its test brings.
  ['centinela-threat-indicator-sign-in', AUTH, 'linux_auth'],
  ...WEB_SERVERS.flatMap(([server, source]) => [
    ['centinela-web-not-found', `${server}-attacks.log`, source] as const,
    ['centinela-web-scanning-burst', `${server}-attacks.log`, source] as const,
  ]),
  // Ten requests of curl, which sends a quote and a `\` as they are (S79).
  ['centinela-web-sql-injection-probe', 'nginx-1.24-probes.log', 'nginx_access'],
  ['centinela-web-sql-injection-probe', 'apache-2.4-probes.log', 'apache_access'],
  ['centinela-web-request-cut', 'caddy-2.10-attacks.log', 'caddy_access'],
  ['centinela-web-request-cut', 'traefik-3.8-attacks.log', 'traefik_access'],
  // An account that signs in with a second factor: the sign-ins, and the step that Entra ID
  // writes as a failure while the second factor has not been given. No wrong password is there.
  ['centinela-m365-signin-success', TENANT, 'm365_audit'],
  ['centinela-m365-signin-failure', TENANT, 'm365_audit'],
  // Two programs of Windows that write a script and a program where they should not.
  ['centinela-win-lolbin-file-drop', SIGMAHQ_SAMPLES, 'windows_event'],
  ['centinela-threat-indicator-connection', SIGMAHQ_SAMPLES, 'windows_event'],
  ['centinela-threat-indicator-domain', SIGMAHQ_SAMPLES, 'windows_event'],
  ['centinela-threat-indicator-file', SIGMAHQ_SAMPLES, 'windows_event'],
  ['centinela-win-logon-success', WINDOWS_SSH, 'windows_event'],
  // Five wrong passwords for an account that is not there, and five for one that is.
  ['centinela-win-logon-failure', WINDOWS_TRIED, 'windows_event'],
  ['centinela-win-logon-failure-local', WINDOWS_TRIED, 'windows_event'],
  ['centinela-win-logon-failure-ssh', WINDOWS_TRIED, 'windows_event'],
  ['centinela-win-ntlm-failure', WINDOWS_TRIED, 'windows_event'],
  ['centinela-win-audit-log-cleared', WINDOWS_TRIED, 'windows_event'],
  ['centinela-ssh-auth-failure', WINDOWS_TRIED_SSH, 'windows_event'],
  ['centinela-ssh-unknown-user', WINDOWS_TRIED_SSH, 'windows_event'],
  ['centinela-win-kerberos-failure', KERBEROS_ONE, 'windows_event'],
  ['centinela-win-kerberos-bruteforce', KERBEROS_ONE, 'windows_event'],
  ['centinela-win-kerberos-success', KERBEROS_MANY, 'windows_event'],
  ['centinela-win-password-spraying', KERBEROS_MANY, 'windows_event'],
  ['centinela-win-local-admin-group-member-added', LOCAL_GROUPS, 'windows_event'],
  ['centinela-win-logon-failure-remote', REMOTE_DESKTOP, 'windows_event'],
  ['centinela-m365-password-failure', TENANTS_ATTACKED, 'm365_audit'],
  ['centinela-m365-bruteforce', TENANTS_ATTACKED, 'm365_audit'],
  ['centinela-m365-bruteforce-success', TENANTS_ATTACKED, 'm365_audit'],
  ['centinela-m365-password-spraying', TENANTS_ATTACKED, 'm365_audit'],
  ['centinela-m365-mfa-removed', TENANTS_ATTACKED, 'm365_audit'],
  ['centinela-m365-admin-role-granted', TENANTS_ATTACKED, 'm365_audit'],
  ['centinela-m365-mail-forwarding-external', TENANTS_ATTACKED, 'm365_audit'],
  ['centinela-fortigate-vpn-login-failure', FORTIGATE_VPN, 'fortigate'],
  ['centinela-vpn-password-spraying', FORTIGATE_VPN, 'fortigate'],
  ['centinela-mikrotik-admin-login-failure', MIKROTIK, 'mikrotik'],
] as const satisfies ReadonlyArray<readonly [string, string, SourceType]>;
