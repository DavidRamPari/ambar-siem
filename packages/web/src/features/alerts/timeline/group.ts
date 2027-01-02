import type { NormalizedEvent } from '@centinela/shared';

export interface TimelineGroup {
  /** Stable React key: the id of the group's first event. */
  key: string;
  events: NormalizedEvent[];
  first: string;
  last: string;
}

/**
 * Events that read the same to an analyst: same host, action, outcome and source. The user
 * may differ, so a password spray (one source, many accounts) folds into one line.
 */
function sameKind(a: NormalizedEvent, b: NormalizedEvent): boolean {
  return a.host === b.host && sameDeed(a, b);
}

const sameDeed = (a: NormalizedEvent, b: NormalizedEvent): boolean =>
  a.action === b.action && a.outcome === b.outcome && (a.srcIp ?? '') === (b.srcIp ?? '');

/** Runs shorter than this stay as separate rows: folding two lines hides more than it saves. */
export const MIN_GROUP = 3;

/**
 * Folds consecutive events of the same kind into one group, keeping the order (the API
 * returns an alert's events oldest first). "46 failed sign-ins from 203.0.113.77" reads
 * better than 46 rows; the group expands to show every line. Runs shorter than
 * `MIN_GROUP` are returned as one group per event.
 */
export function groupTimeline(
  events: readonly NormalizedEvent[],
  minGroup = MIN_GROUP,
): TimelineGroup[] {
  const runs: TimelineGroup[] = [];
  for (const event of events) {
    const current = runs[runs.length - 1];
    const previous = current?.events[current.events.length - 1];
    if (current && previous && sameKind(previous, event)) {
      current.events.push(event);
      current.last = event.ts;
    } else {
      runs.push({ key: event.id, events: [event], first: event.ts, last: event.ts });
    }
  }
  return runs.flatMap((run) =>
    run.events.length >= minGroup
      ? [run]
      : run.events.map((event) => ({
          key: event.id,
          events: [event],
          first: event.ts,
          last: event.ts,
        })),
  );
}

/**
 * What an alert has of each kind, in the order in which each kind was last seen. It adds up what
 * comes one between another, also from several machines: the one request that was answered among
 * many that were not is a kind of its own (S92).
 */
export function kindsOf(events: readonly NormalizedEvent[]): TimelineGroup[] {
  const kinds: TimelineGroup[] = [];
  for (const event of events) {
    const kind = kinds.find(({ events: [first] }) => first && sameDeed(first, event));
    if (kind) {
      kind.events.push(event);
      kind.last = event.ts;
    } else {
      kinds.push({ key: event.id, events: [event], first: event.ts, last: event.ts });
    }
  }
  return kinds.toSorted((a, b) => Date.parse(a.last) - Date.parse(b.last));
}

/** What each action of the parsers is called in the page, under `timeline.what.`. */
const WHAT = {
  ssh_login: 'signIn',
  windows_logon: 'signIn',
  m365_signin: 'signIn',
  m365_signout: 'sessionClosed',
  vpn_login: 'signIn',
  firewall_login: 'signIn',
  admin_login: 'signIn',
  admin_login_blocked: 'signInBlocked',
  admin_logout: 'sessionClosed',
  vpn_tunnel_up: 'vpnOpened',
  vpn_tunnel_down: 'vpnClosed',
  vpn_connection: 'vpnReached',
  ppp_login: 'signIn',
  ppp_logout: 'sessionClosed',
  config_change: 'configChanged',
  config_flagged: 'configFlagged',
  config_download: 'configDownloaded',
  // What a domain controller checks for every other machine.
  kerberos_logon: 'signIn',
  ntlm_logon: 'signIn',
  kerberos_service_ticket: 'serviceTicket',
  explicit_credentials_logon: 'otherAccount',
  ssh_invalid_user: 'invalidUser',
  ssh_max_auth_exceeded: 'maxAuth',
  ssh_pam_auth_failure: 'pamFailure',
  ssh_preauth_close: 'disconnect',
  ssh_disconnect: 'disconnect',
  session_opened: 'sessionOpened',
  logind_session_new: 'sessionOpened',
  session_closed: 'sessionClosed',
  logind_session_removed: 'sessionClosed',
  windows_logoff: 'sessionClosed',
  sudo_command: 'sudoCommand',
  sudo_auth_failure: 'sudoFailure',
  sudo_not_in_sudoers: 'sudoNotAllowed',
  sudo_command_denied: 'sudoDenied',
  user_created: 'userCreated',
  m365_user_created: 'userCreated',
  user_deleted: 'userDeleted',
  user_disabled: 'userDisabled',
  user_locked_out: 'userLocked',
  group_created: 'groupCreated',
  user_added_to_group: 'addedToGroup',
  user_removed_from_group: 'removedFromGroup',
  group_members_set: 'groupMembersSet',
  m365_role_member_added: 'roleAdded',
  password_changed: 'passwordChanged',
  password_reset: 'passwordChanged',
  m365_password_reset: 'passwordChanged',
  m365_mfa_disabled: 'mfaRemoved',
  m365_mfa_method_removed: 'mfaRemoved',
  m365_inbox_rule_created: 'inboxRule',
  m365_inbox_rule_changed: 'inboxRule',
  m365_inbox_rules_updated: 'inboxRule',
  m365_mailbox_changed: 'mailboxChanged',
  su_session: 'suSuccess',
  su_failure: 'suFailure',
  http_request: 'web',
  http_malformed: 'webMalformed',
  process_start: 'processStart',
  process_access: 'processAccess',
  remote_thread_create: 'remoteThread',
  image_load: 'imageLoad',
  driver_load: 'driverLoad',
  powershell_script_block: 'scriptBlock',
  network_connection: 'networkConnection',
  firewall_traffic: 'firewallTraffic',
  dns_query: 'dnsQuery',
  file_create: 'fileCreate',
  file_delete: 'fileDelete',
  file_delete_detected: 'fileDelete',
  registry_change: 'registryChange',
  registry_value_set: 'registryChange',
  registry_key_create: 'registryChange',
  registry_key_delete: 'registryChange',
  registry_value_delete: 'registryChange',
  registry_key_rename: 'registryChange',
  service_installed: 'serviceInstalled',
  scheduled_task_created: 'taskCreated',
  scheduled_task_updated: 'taskCreated',
  audit_log_cleared: 'logCleared',
  audit_policy_changed: 'auditPolicy',
} as const;

type What = (typeof WHAT)[keyof typeof WHAT];
export type WhatKey =
  | Exclude<What, 'signIn' | 'web'>
  | 'signInSuccess'
  | 'signInFailure'
  | 'webRequest'
  | 'webAnswered'
  | 'webError'
  | 'other';

const isKnown = (action: string): action is keyof typeof WHAT => Object.hasOwn(WHAT, action);

/** Translation key (under `timeline.what.`) of what an event did. */
export function whatKey({ action, outcome }: Pick<NormalizedEvent, 'action' | 'outcome'>): WhatKey {
  const what = isKnown(action) ? WHAT[action] : 'other';
  if (what === 'signIn') return outcome === 'success' ? 'signInSuccess' : 'signInFailure';
  if (what === 'web') {
    if (outcome === 'unknown') return 'webRequest';
    return outcome === 'failure' ? 'webError' : 'webAnswered';
  }
  return what;
}
