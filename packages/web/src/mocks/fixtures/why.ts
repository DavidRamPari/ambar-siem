/**
 * Why each fixture rule raised its alert (S21b), as `GET /api/alerts/:id` says it. The server
 * works it out from the rule (packages/server/src/detection/why.ts); here it is written by
 * hand for the rules that the fixture alerts use.
 */
import type {
  AlertWhy,
  CorrelationWhy,
  MatchReason,
  NormalizedEvent,
  ReasonKind,
  RuleMeta,
  SaidPart,
} from '@centinela/shared';

const MINUTE = 60_000;
const AROUND = 60;

interface MockReason {
  /** Null: the whole line. */
  field: string | null;
  kind: ReasonKind;
  /** Texts the rule looks for: those of them that the event has are the reason. */
  oneOf?: readonly string[];
  allOf?: readonly string[];
}

const line = (...oneOf: string[]): MockReason => ({ field: null, kind: 'contains', oneOf });
const command = (...oneOf: string[]): MockReason => ({
  field: 'CommandLine',
  kind: 'contains',
  oneOf,
});
const commandAll = (...allOf: string[]): MockReason => ({
  field: 'CommandLine',
  kind: 'contains',
  allOf,
});
const image = (...oneOf: string[]): MockReason => ({ field: 'Image', kind: 'ends', oneOf });
const action = (name: string): MockReason => ({
  field: 'event.action',
  kind: 'is',
  oneOf: [name],
});
const GET: MockReason = { field: 'cs-method', kind: 'is', oneOf: ['GET'] };

/** By the rule's name (Centinela) or file (SigmaHQ). */
const SIGMA: Record<string, { reasons: readonly MockReason[]; exceptions?: boolean }> = {
  'centinela-user-created': { reasons: [action('user_created')] },
  'centinela-user-added-to-privileged-group': { reasons: [action('user_added_to_group')] },
  'centinela-sudo-user-not-in-sudoers': { reasons: [action('sudo_not_in_sudoers')] },
  'centinela-sudo-auth-failure': { reasons: [action('sudo_auth_failure')] },
  lnx_shell_susp_commands: {
    reasons: [{ field: null, kind: 'pattern', oneOf: ['*wget *; chmod +x*'] }],
  },
  lnx_shell_susp_rev_shells: { reasons: [line('bash -i >& /dev/tcp/', 'nc -e /bin/sh ')] },
  lnx_privileged_user_creation: {
    reasons: [line('new user'), line('GID=0,', 'UID=0,', 'GID=10,', 'GID=27,')],
  },
  lnx_file_copy: { reasons: [line('scp ', 'rsync ', 'sftp '), line('@', ':')] },
  web_susp_useragents: {
    reasons: [
      {
        field: 'cs-user-agent',
        kind: 'contains',
        oneOf: ['Nikto/', 'sqlmap/', 'gobuster/', 'WPScan v', 'Nmap Scripting Engine', 'zgrab/'],
      },
    ],
  },
  web_sql_injection_in_access_logs: {
    reasons: [
      GET,
      { field: null, kind: 'pattern', oneOf: ['select%20*%20'] },
      line('select%20version()', 'UNION%20ALL%20SELECT', 'UNION%20SELECT'),
    ],
    exceptions: true,
  },
  web_path_traversal_exploitation_attempt: {
    reasons: [
      {
        field: 'cs-uri-query',
        kind: 'contains',
        oneOf: ['../../../etc/', '..%252f..%252f..%252fetc%252f'],
      },
    ],
  },
  web_jndi_exploit: { reasons: [line('/Basic/Command/Base64/', '/Basic/ReverseShell/')] },
  web_xss_in_access_logs: {
    reasons: [GET, line('=<script>', '=%3Cscript%3E', 'document.cookie', ' onerror=')],
    exceptions: true,
  },
  web_win_webshells_in_access_logs: { reasons: [GET, line('=whoami', '=net+user', '=cmd%20/c%')] },
  web_ssti_in_access_logs: { reasons: [GET, line('={{', '=%7B%7B', '=${')], exceptions: true },
  proc_creation_win_office_spawn_exe_from_users_directory: {
    reasons: [
      { field: 'ParentImage', kind: 'ends', oneOf: ['\\WINWORD.EXE', '\\EXCEL.EXE'] },
      { field: 'Image', kind: 'starts', oneOf: ['C:\\users\\'] },
      image('.exe'),
    ],
    exceptions: true,
  },
  proc_creation_win_powershell_base64_encoded_cmd: {
    reasons: [image('\\powershell.exe'), command(' -e'), command(' JAB', ' SUVYI', ' SQBFAFgA')],
    exceptions: true,
  },
  proc_creation_win_certutil_download: {
    reasons: [image('\\certutil.exe'), command('urlcache ', 'verifyctl '), command('http')],
  },
  proc_creation_win_mshta_susp_execution: {
    reasons: [image('\\mshta.exe'), command('.jpg', '.png', 'vbscript', '.zip')],
  },
  proc_creation_win_rundll32_susp_activity: {
    reasons: [commandAll('url.dll', 'FileProtocolHandler')],
    exceptions: true,
  },
  proc_creation_win_hktl_mimikatz_command_line: {
    reasons: [command('mimikatz'), command('sekurlsa::', 'privilege::')],
  },
  proc_creation_win_net_user_add: {
    reasons: [image('\\net.exe', '\\net1.exe'), commandAll('user', 'add')],
  },
  proc_creation_win_conhost_legacy_option: {
    reasons: [
      { field: 'IntegrityLevel', kind: 'is', oneOf: ['High', 'S-1-16-12288'] },
      commandAll('conhost.exe', '0xffffffff', '-ForceV1'),
    ],
  },
};

const CORRELATIONS: Record<
  string,
  Pick<CorrelationWhy, 'counts' | 'limits' | 'valueField' | 'withinMs'> & {
    same: readonly string[];
    rules: readonly string[];
  }
> = {
  'centinela-ssh-bruteforce': {
    counts: 'event_count',
    limits: [{ is: 'gte', number: 10 }],
    valueField: null,
    withinMs: 5 * MINUTE,
    same: ['source.ip', 'host.name'],
    rules: ['centinela-ssh-auth-failure'],
  },
  'centinela-ssh-password-spraying': {
    counts: 'value_count',
    limits: [{ is: 'gte', number: 10 }],
    valueField: 'user.name',
    withinMs: 10 * MINUTE,
    same: ['source.ip'],
    rules: ['centinela-ssh-auth-failure'],
  },
  'centinela-ssh-bruteforce-success': {
    counts: 'temporal_ordered',
    limits: [],
    valueField: null,
    withinMs: 30 * MINUTE,
    same: ['source.ip'],
    rules: ['centinela-ssh-bruteforce', 'centinela-ssh-auth-success'],
  },
  'centinela-privileged-account-created': {
    counts: 'temporal_ordered',
    limits: [],
    valueField: null,
    withinMs: 10 * MINUTE,
    same: ['user.name', 'host.name'],
    rules: ['centinela-user-created', 'centinela-user-added-to-privileged-group'],
  },
  'centinela-web-scanning-burst': {
    counts: 'event_count',
    limits: [{ is: 'gte', number: 50 }],
    valueField: null,
    withinMs: 2 * MINUTE,
    same: ['source.ip', 'host.name'],
    rules: ['centinela-web-not-found'],
  },
};

const fold = (text: string) => text.toLowerCase();

/** The fixed parts of `*wget *; chmod +x*`, or the text itself. */
const partsOf = (kind: ReasonKind, text: string) =>
  kind === 'pattern' ? text.split('*').filter((part) => part !== '') : [text];

/** The value with what matched marked, and what is far from it left out. */
function said(value: string, wanted: readonly string[]): SaidPart[] {
  const spans = wanted
    .map((text) => ({ start: fold(value).indexOf(fold(text)), length: text.length }))
    .sort((a, b) => a.start - b.start);
  const parts: SaidPart[] = [];
  let pos = 0;
  const plain = (end: number) => {
    const from = pos === 0 ? 0 : AROUND;
    if (end - pos > 2 * AROUND + 24) {
      if (from > 0) parts.push({ text: value.slice(pos, pos + from), hit: false });
      parts.push({ cut: end - pos - from - AROUND });
      parts.push({ text: value.slice(end - AROUND, end), hit: false });
    } else if (end > pos) {
      parts.push({ text: value.slice(pos, end), hit: false });
    }
  };
  for (const { start, length } of spans) {
    if (start < pos) continue;
    plain(start);
    parts.push({ text: value.slice(start, start + length), hit: true });
    pos = start + length;
  }
  const tail = value.length - pos;
  if (tail > AROUND + 24) {
    parts.push({ text: value.slice(pos, pos + AROUND), hit: false }, { cut: tail - AROUND });
  } else if (tail > 0) {
    parts.push({ text: value.slice(pos), hit: false });
  }
  return parts;
}

function reasonFor({ field, kind, oneOf, allOf }: MockReason, event: NormalizedEvent) {
  const own = field === null ? event.message : event.fields[field];
  if (own === undefined || own === null) return null;
  const value = String(own);
  const holds = (text: string) => {
    if (kind === 'ends') return fold(value).endsWith(fold(text));
    if (kind === 'starts') return fold(value).startsWith(fold(text));
    if (kind === 'is') return fold(value) === fold(text);
    return partsOf(kind, text).every((part) => fold(value).includes(fold(part)));
  };
  const wanted = allOf ?? oneOf?.filter(holds) ?? [];
  if (wanted.length === 0 || !wanted.every(holds)) return null;
  const reason: MatchReason = {
    field,
    from: [],
    kind,
    wanted: [...wanted],
    encoding: null,
    said: said(
      value,
      wanted.flatMap((text) => partsOf(kind, text)),
    ),
    read: false,
  };
  return reason;
}

export function mockWhy(
  rule: RuleMeta,
  rules: readonly RuleMeta[],
  events: readonly NormalizedEvent[],
): AlertWhy | null {
  const last = events.at(-1);
  if (!last) return null;
  const counted = CORRELATIONS[rule.name ?? ''];
  if (counted) {
    return {
      ...counted,
      type: 'correlation',
      percentile: null,
      silence: false,
      same: counted.same.map((field) => {
        const value = last.fields[field];
        return { field, value: value === undefined || value === null ? null : String(value) };
      }),
      rules: counted.rules.flatMap((name) => {
        const found = rules.find((other) => other.name === name);
        return found ? [{ id: found.id, title: found.title }] : [];
      }),
    };
  }
  const file =
    rule.path
      .split('/')
      .at(-1)
      ?.replace(/\.yml$/, '') ?? '';
  const known = SIGMA[rule.name ?? ''] ?? SIGMA[file];
  if (!known) return null;
  const reasons = known.reasons
    .map((reason) => reasonFor(reason, last))
    .filter((reason) => reason !== null);
  return reasons.length === 0
    ? null
    : { type: 'sigma', eventId: last.id, reasons, exceptions: known.exceptions ?? false };
}
