/**
 * Message classifiers for Linux auth.log (ARCHITECTURE §4.1). Each matcher recognizes one
 * message shape of one program family and maps it to action, outcome, category, user,
 * source address and extra fields. The first matcher that applies wins; messages nobody
 * recognizes become `action: "other"` in `linux-auth.ts`.
 *
 * Every pattern is anchored and avoids nested quantifiers, so matching stays linear in
 * the line length. User names logged by sshd are attacker-chosen and may contain spaces
 * or text such as " from 1.2.3.4 port 1"; the greedy `(.*)` before ` from` makes the
 * last occurrence win, which is the one sshd itself appended.
 */
import type { EventCategory, FieldValue, Outcome } from '@centinela/shared';
import { normalizeIp, parseCount, parsePort } from './common.js';

export interface Classified {
  action: string;
  outcome: Outcome;
  category: EventCategory;
  user?: string | undefined;
  srcIp?: string | undefined;
  srcPort?: number | undefined;
  fields?: Record<string, FieldValue | undefined>;
}

interface Matcher {
  /** Lower-cased program names this matcher applies to; undefined means any program. */
  programs?: ReadonlySet<string>;
  pattern: RegExp;
  classify(m: RegExpExecArray): Classified;
}

export const SSHD_PROGRAMS: ReadonlySet<string> = new Set(['sshd', 'sshd-session', 'sshd-auth']);
const SUDO_PROGRAMS: ReadonlySet<string> = new Set(['sudo']);
const USERADD_PROGRAMS: ReadonlySet<string> = new Set(['useradd']);
const USERDEL_PROGRAMS: ReadonlySet<string> = new Set(['userdel']);
const USERMOD_PROGRAMS: ReadonlySet<string> = new Set(['usermod']);
const PASSWD_PROGRAMS: ReadonlySet<string> = new Set(['passwd']);
const GROUPMOD_PROGRAMS: ReadonlySet<string> = new Set(['groupmod']);
/** They change one thing of an account and say it the same way. */
const ACCOUNT_DETAIL_PROGRAMS: ReadonlySet<string> = new Set(['chsh', 'chfn']);
const CHAGE_PROGRAMS: ReadonlySet<string> = new Set(['chage']);
const GROUPADD_PROGRAMS: ReadonlySet<string> = new Set(['useradd', 'groupadd']);
const GROUPDEL_PROGRAMS: ReadonlySet<string> = new Set(['userdel', 'groupdel']);
const GROUP_MEMBER_PROGRAMS: ReadonlySet<string> = new Set(['useradd', 'usermod', 'gpasswd']);
const GROUP_LEAVE_PROGRAMS: ReadonlySet<string> = new Set(['userdel', 'usermod', 'gpasswd']);
const GPASSWD_PROGRAMS: ReadonlySet<string> = new Set(['gpasswd']);
const SU_PROGRAMS: ReadonlySet<string> = new Set(['su']);
const LOGIND_PROGRAMS: ReadonlySet<string> = new Set(['systemd-logind']);

/** `source.ip`/`source.port` plus the raw `source.address` (may be a host name). */
function remote(address: string | undefined, port?: string) {
  if (address === undefined) return {};
  return {
    srcIp: normalizeIp(address),
    srcPort: parsePort(port),
    address,
  };
}

function nonEmpty(value: string | undefined): string | undefined {
  return value === undefined || value === '' ? undefined : value;
}

/** `logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.45  user=root` → key/value map. */
export function parsePamPairs(text: string): Map<string, string> {
  const pairs = new Map<string, string>();
  for (const token of text.split(' ')) {
    const eq = token.indexOf('=');
    if (eq > 0) pairs.set(token.slice(0, eq), token.slice(eq + 1));
  }
  return pairs;
}

function sshLogin(
  outcome: Outcome,
  method: string | undefined,
  invalidUser: boolean,
  user: string | undefined,
  address: string | undefined,
  port: string | undefined,
): Classified {
  const r = remote(address, port);
  return {
    action: 'ssh_login',
    outcome,
    category: 'authentication',
    user: nonEmpty(user),
    srcIp: r.srcIp,
    srcPort: r.srcPort,
    fields: { 'ssh.method': method, 'ssh.invalid_user': invalidUser, 'source.address': r.address },
  };
}

function sshEvent(
  action: string,
  outcome: Outcome,
  category: EventCategory,
  user: string | undefined,
  address: string | undefined,
  port: string | undefined,
  fields: Record<string, FieldValue | undefined> = {},
): Classified {
  const r = remote(address, port);
  return {
    action,
    outcome,
    category,
    user: nonEmpty(user),
    srcIp: r.srcIp,
    srcPort: r.srcPort,
    fields: { ...fields, 'source.address': r.address },
  };
}

/**
 * sudo's own lines: `U : [reason ; ][TTY=T ; ]PWD=D ; USER=R ; [GROUP=G ; ENV=... ; ]COMMAND=C`.
 *
 * - The first part is a reason when sudo refused: it is the only one that is not a name in
 *   capitals and its value.
 * - `TTY` is there only when the command came from a terminal. sudo leaves it out for a web
 *   shell, a cron job, a script or `ssh host sudo ...` (S15b).
 * - COMMAND is always last and may itself contain " ; ", so it takes the rest of the line.
 *   Only a refusal can come without it (`unknown user U`).
 * - A command that does not fit in a line of syslog goes on in others, `U : (command
 *   continued) ...`, which have none of the rest: not even whether sudo ran it.
 */
const SUDO_LINE = /^([^ ]+) : (\(command continued\) )?(.*)$/s;
const SUDO_KEY = /^[A-Z]+=/;
const SUDO_WRONG_PASSWORD = /^(\d+) incorrect password attempts?$/;
const SUDO_SEPARATOR = ' ; ';

export function classifySudoLine(message: string): Classified | undefined {
  const m = SUDO_LINE.exec(message);
  if (!m) return undefined;
  const [, user, continued, line = ''] = m;
  if (continued !== undefined) {
    return {
      action: 'sudo_command_continued',
      outcome: 'unknown',
      category: 'process',
      user,
      fields: { 'sudo.command': line },
    };
  }
  let remaining = line;
  let reason: string | undefined;
  if (!SUDO_KEY.test(remaining)) {
    const end = remaining.indexOf(SUDO_SEPARATOR);
    if (end === -1) return undefined;
    reason = remaining.slice(0, end);
    remaining = remaining.slice(end + SUDO_SEPARATOR.length);
  }
  const values = new Map<string, string>();
  for (;;) {
    if (remaining.startsWith('COMMAND=')) {
      values.set('COMMAND', remaining.slice('COMMAND='.length));
      break;
    }
    const eq = remaining.indexOf('=');
    const end = remaining.indexOf(SUDO_SEPARATOR);
    if (eq <= 0 || end === -1 || eq > end) break;
    values.set(remaining.slice(0, eq), remaining.slice(eq + 1, end));
    remaining = remaining.slice(end + SUDO_SEPARATOR.length);
  }
  const command = values.get('COMMAND');
  if (command === undefined && (reason === undefined || !values.has('USER'))) return undefined;
  const attempts = reason === undefined ? undefined : SUDO_WRONG_PASSWORD.exec(reason)?.[1];
  const fields = {
    'sudo.command': command,
    'sudo.target_user': values.get('USER'),
    'sudo.tty': values.get('TTY'),
    'sudo.pwd': values.get('PWD'),
    'sudo.failed_attempts': parseCount(attempts),
    'sudo.reason': reason,
  };
  if (reason === undefined) {
    return { action: 'sudo_command', outcome: 'success', category: 'process', user, fields };
  }
  if (attempts !== undefined) {
    return {
      action: 'sudo_auth_failure',
      outcome: 'failure',
      category: 'authentication',
      user,
      fields,
    };
  }
  if (reason === 'user NOT in sudoers') {
    return { action: 'sudo_not_in_sudoers', outcome: 'failure', category: 'iam', user, fields };
  }
  return { action: 'sudo_command_denied', outcome: 'failure', category: 'iam', user, fields };
}

const MATCHERS: readonly Matcher[] = [
  // --- sshd ---------------------------------------------------------------------------
  {
    // A password, or a key with its kind and its fingerprint: the end of the line is sshd's own.
    programs: SSHD_PROGRAMS,
    pattern:
      /^Accepted ([^ ]+) for (.*) from ([^ ]+) port (\d+)(?: ssh2(?:: [A-Z][A-Z0-9-]* [^ ]+)?)?$/s,
    classify: (m) => sshLogin('success', m[1], false, m[2], m[3], m[4]),
  },
  {
    // Anything else after `ssh2`: the name of Kerberos, or a certificate, whose `ID` is a text that
    // somebody wrote (S89). So the first address, and not the last. The account exists.
    programs: SSHD_PROGRAMS,
    pattern: /^Accepted ([^ ]+) for (.*?) from ([^ ]+) port (\d+) ssh2: .*$/s,
    classify: (m) => sshLogin('success', m[1], false, m[2], m[3], m[4]),
  },
  {
    programs: SSHD_PROGRAMS,
    pattern: /^Failed ([^ ]+) for (invalid user )?(.*) from ([^ ]+) port (\d+)(?: ssh2)?$/s,
    classify: (m) => sshLogin('failure', m[1], m[2] !== undefined, m[3], m[4], m[5]),
  },
  {
    // A key that the server does not take. sshd writes it with `LogLevel VERBOSE`, a line for each
    // key that the client offers, and puts the key after `ssh2`, so the pattern above does not see
    // it (S89). The end of the line is sshd's own: a name that looks like another line does not
    // put another address there.
    programs: SSHD_PROGRAMS,
    pattern:
      /^Failed (publickey) for (invalid user )?(.*) from ([^ ]+) port (\d+) ssh2: [A-Z][A-Z0-9-]* [^ ]+$/s,
    classify: (m) => sshLogin('failure', m[1], m[2] !== undefined, m[3], m[4], m[5]),
  },
  {
    // The same with a certificate, whose `ID` is a text that the client chose. So the line is read
    // from its beginning, and only for an account that exists: nobody who tries chose its name.
    programs: SSHD_PROGRAMS,
    pattern: /^Failed (publickey) for ([^ ]+) from ([^ ]+) port (\d+) ssh2: [A-Z0-9-]+-CERT /,
    classify: (m) => sshLogin('failure', m[1], false, m[2], m[3], m[4]),
  },
  {
    // A password or a code that failed by keyboard-interactive, which is how PAM asks for them.
    // Of an account that exists, sshd writes `Failed` of that method only from the fourth failure
    // of a connection on, so of the first three this is all that there is: read as nothing, three
    // passwords in each connection, or one for each account, were no failed sign-in at all
    // (unseen review, R09). Of an account that is not there it says `illegal user`, and the
    // `Failed` line always comes, with the port: that one is the failure.
    programs: SSHD_PROGRAMS,
    pattern:
      /^error: PAM: [Aa]uthentication (?:failure|error) for (?!illegal user )(.*) from ([^ ]+)$/s,
    classify: (m) => sshLogin('failure', 'keyboard-interactive/pam', false, m[1], m[2], undefined),
  },
  {
    programs: SSHD_PROGRAMS,
    pattern: /^Invalid user (.*) from ([^ ]+)(?: port (\d+))?$/s,
    classify: (m) =>
      sshEvent('ssh_invalid_user', 'failure', 'authentication', m[1], m[2], m[3], {
        'ssh.invalid_user': true,
      }),
  },
  {
    programs: SSHD_PROGRAMS,
    pattern:
      /^(?:error: )?maximum authentication attempts exceeded for (invalid user )?(.*) from ([^ ]+) port (\d+)(?: ssh2)?(?: \[preauth\])?$/s,
    classify: (m) =>
      sshEvent('ssh_max_auth_exceeded', 'failure', 'authentication', m[2], m[3], m[4], {
        'ssh.invalid_user': m[1] !== undefined,
      }),
  },
  {
    programs: SSHD_PROGRAMS,
    pattern:
      /^Connection (?:closed|reset) by (authenticating|invalid) user (.*) ([^ ]+) port (\d+)(?: \[preauth\])?$/s,
    classify: (m) =>
      sshEvent('ssh_preauth_close', 'unknown', 'session', m[2], m[3], m[4], {
        'ssh.invalid_user': m[1] === 'invalid',
      }),
  },
  {
    programs: SSHD_PROGRAMS,
    pattern: /^Connection (?:closed|reset) by ([^ ]+) port (\d+)(?: \[preauth\])?$/,
    classify: (m) => sshEvent('ssh_preauth_close', 'unknown', 'session', undefined, m[1], m[2]),
  },
  {
    programs: SSHD_PROGRAMS,
    pattern: /^Received disconnect from ([^ ]+) port (\d+):.*$/s,
    classify: (m) => sshEvent('ssh_disconnect', 'unknown', 'session', undefined, m[1], m[2]),
  },
  {
    programs: SSHD_PROGRAMS,
    pattern:
      /^Disconnected from (?:(?:authenticating |invalid )?user (.*) )?([^ ]+) port (\d+)(?: \[preauth\])?$/s,
    classify: (m) => sshEvent('ssh_disconnect', 'unknown', 'session', m[1], m[2], m[3]),
  },
  {
    programs: SSHD_PROGRAMS,
    // What follows the address can be of whoever connects: the service or the user that it asked
    // for next, in `Change of username or service not allowed`. A name has no colon for sshd, which
    // takes what follows one for something else, so the first colon after the name is the one of
    // sshd's own port, and the name ends before that address (after-0.4.4 review, R04).
    pattern:
      /^Disconnecting (?:(authenticating|invalid) user ([^:]*) )?([^ ]+) port (\d+): (.*?)(?: \[preauth\])?$/s,
    classify: (m) =>
      sshEvent('ssh_disconnect', 'failure', 'session', m[2], m[3], m[4], {
        'ssh.invalid_user': m[1] === undefined ? undefined : m[1] === 'invalid',
        'ssh.reason': m[5],
      }),
  },
  {
    programs: SSHD_PROGRAMS,
    pattern: /^Unable to negotiate with ([^ ]+) port (\d+): (.*?)(?: \[preauth\])?$/s,
    classify: (m) =>
      sshEvent('ssh_negotiation_failure', 'failure', 'session', undefined, m[1], m[2], {
        'ssh.reason': m[3],
      }),
  },
  {
    programs: SSHD_PROGRAMS,
    pattern: /^banner exchange: Connection from ([^ ]+) port (\d+): (.*)$/s,
    classify: (m) =>
      sshEvent('ssh_negotiation_failure', 'failure', 'session', undefined, m[1], m[2], {
        'ssh.reason': m[3],
      }),
  },
  {
    programs: SSHD_PROGRAMS,
    pattern: /^pam_unix\(sshd:auth\): authentication failure; (.*)$/s,
    classify: (m) => {
      const pairs = parsePamPairs(m[1] ?? '');
      return sshEvent(
        'ssh_pam_auth_failure',
        'failure',
        'authentication',
        pairs.get('user'),
        nonEmpty(pairs.get('rhost')),
        undefined,
      );
    },
  },

  // --- sudo -----------------------------------------------------------------------------
  {
    programs: SUDO_PROGRAMS,
    pattern: /^pam_unix\(sudo(?:-i)?:auth\): authentication failure; (.*)$/s,
    classify: (m) => {
      const pairs = parsePamPairs(m[1] ?? '');
      return {
        action: 'sudo_auth_failure',
        outcome: 'failure',
        category: 'authentication',
        user: nonEmpty(pairs.get('user')) ?? nonEmpty(pairs.get('ruser')),
      };
    },
  },
  {
    // No password was typed: there is no terminal to ask for it, or the input ended.
    programs: SUDO_PROGRAMS,
    pattern: /^pam_unix\(sudo(?:-i)?:auth\): auth could not identify password for \[(.*)\]$/s,
    classify: (m) => ({
      action: 'sudo_auth_failure',
      outcome: 'failure',
      category: 'authentication',
      user: nonEmpty(m[1]),
    }),
  },

  // --- account management ---------------------------------------------------------------
  {
    programs: USERADD_PROGRAMS,
    pattern:
      /^new user: name=([^,]+), UID=(\d+), GID=(\d+), home=([^,]*), shell=([^,]*)(?:, from=.*)?$/s,
    classify: (m) => ({
      action: 'user_created',
      outcome: 'success',
      category: 'iam',
      user: m[1],
      fields: {
        'user.id': m[2],
        'group.id': m[3],
        'user.home': m[4],
        'user.shell': m[5],
      },
    }),
  },
  {
    programs: GROUPADD_PROGRAMS,
    pattern: /^new group: name=([^,]+), GID=(\d+)$/,
    classify: (m) => ({
      action: 'group_created',
      outcome: 'success',
      category: 'iam',
      fields: { 'group.name': m[1], 'group.id': m[2] },
    }),
  },
  {
    programs: GROUP_MEMBER_PROGRAMS,
    pattern: /^add '([^']+)' to (shadow )?group '([^']+)'$/,
    classify: (m) => ({
      action: 'user_added_to_group',
      outcome: 'success',
      category: 'iam',
      user: m[1],
      fields: { 'group.name': m[3], 'group.shadow': m[2] !== undefined },
    }),
  },
  {
    programs: GROUP_MEMBER_PROGRAMS,
    pattern: /^user ([^ ]+) added by ([^ ]+) to group ([^ ]+)$/,
    classify: (m) => ({
      action: 'user_added_to_group',
      outcome: 'success',
      category: 'iam',
      user: m[1],
      fields: { 'group.name': m[3], 'user.changes.by': m[2] },
    }),
  },
  {
    // `gpasswd -M`, which is what `adduser U G` and `deluser U G` run on Debian and Ubuntu.
    // The list is who the group has from now on, so it does not say who came or left.
    programs: GPASSWD_PROGRAMS,
    pattern: /^members of group ([^ ]+) set by ([^ ]+) to ([^ ]+)$/,
    classify: (m) => ({
      action: 'group_members_set',
      outcome: 'success',
      category: 'iam',
      user: m[3]?.includes(',') === true ? undefined : m[3],
      fields: { 'group.name': m[1], 'group.members': m[3], 'user.changes.by': m[2] },
    }),
  },
  {
    programs: GROUP_LEAVE_PROGRAMS,
    pattern: /^delete '([^']+)' from (shadow )?group '([^']+)'$/,
    classify: (m) => ({
      action: 'user_removed_from_group',
      outcome: 'success',
      category: 'iam',
      user: m[1],
      fields: { 'group.name': m[3], 'group.shadow': m[2] !== undefined },
    }),
  },
  {
    programs: GPASSWD_PROGRAMS,
    pattern: /^user ([^ ]+) removed by ([^ ]+) from group ([^ ]+)$/,
    classify: (m) => ({
      action: 'user_removed_from_group',
      outcome: 'success',
      category: 'iam',
      user: m[1],
      fields: { 'group.name': m[3], 'user.changes.by': m[2] },
    }),
  },
  {
    programs: USERDEL_PROGRAMS,
    pattern: /^delete user '([^']+)'$/,
    classify: (m) => ({ action: 'user_deleted', outcome: 'success', category: 'iam', user: m[1] }),
  },
  {
    programs: GROUPDEL_PROGRAMS,
    pattern: /^removed (shadow )?group '([^']+)' owned by '[^']+'$/,
    classify: (m) => ({
      action: 'group_deleted',
      outcome: 'success',
      category: 'iam',
      fields: { 'group.name': m[2], 'group.shadow': m[1] !== undefined },
    }),
  },
  {
    programs: GROUPDEL_PROGRAMS,
    pattern: /^group '([^']+)' removed$/,
    classify: (m) => ({
      action: 'group_deleted',
      outcome: 'success',
      category: 'iam',
      fields: { 'group.name': m[1] },
    }),
  },
  {
    // It says the same of each file it writes; this is the one that has the groups.
    programs: GROUPMOD_PROGRAMS,
    pattern: /^group changed in \/etc\/group \(group ([^/]+)\/(\d+), (.*)\)$/s,
    classify: (m) => ({
      action: 'group_changed',
      outcome: 'success',
      category: 'iam',
      fields: { 'group.name': m[1], 'group.id': m[2], 'group.changes': m[3] },
    }),
  },
  {
    // An administrator of a group can add members to it, and so can who knows its password.
    programs: GPASSWD_PROGRAMS,
    pattern:
      /^(administrators|password) of group ([^ ]+) (set|changed|removed) by ([^ ]+)( to [^ ]*)?$/,
    classify: (m) => ({
      action: 'group_changed',
      outcome: 'success',
      category: 'iam',
      fields: {
        'group.name': m[2],
        'group.changes': `${m[1]} ${m[3]}${m[5] ?? ''}`,
        'user.changes.by': m[4],
      },
    }),
  },
  {
    programs: USERMOD_PROGRAMS,
    pattern: /^change user '([^']+)' password$/,
    classify: (m) => ({
      action: 'password_changed',
      outcome: 'success',
      category: 'iam',
      user: m[1],
    }),
  },
  {
    programs: USERMOD_PROGRAMS,
    pattern: /^change user name '([^']+)' to '([^']+)'$/,
    classify: (m) => ({
      action: 'user_changed',
      outcome: 'success',
      category: 'iam',
      user: m[1],
      fields: { 'user.changes': `name to '${m[2]}'` },
    }),
  },
  {
    // The shell, the home, the number (`UID from '1001' to '0'`), the password locked or not.
    programs: USERMOD_PROGRAMS,
    pattern: /^(change|lock|unlock) user '([^']+)' (.*)$/s,
    classify: (m) => ({
      action: 'user_changed',
      outcome: 'success',
      category: 'iam',
      user: m[2],
      fields: { 'user.changes': m[1] === 'change' ? m[3] : `${m[1]} ${m[3]}` },
    }),
  },
  {
    programs: ACCOUNT_DETAIL_PROGRAMS,
    pattern: /^changed user '([^']+)' (.*)$/s,
    classify: (m) => ({
      action: 'user_changed',
      outcome: 'success',
      category: 'iam',
      user: m[1],
      fields: { 'user.changes': m[2] },
    }),
  },
  {
    programs: CHAGE_PROGRAMS,
    pattern: /^changed password expiry for ([^ ]+)$/,
    classify: (m) => ({
      action: 'user_changed',
      outcome: 'success',
      category: 'iam',
      user: m[1],
      fields: { 'user.changes': 'password expiry' },
    }),
  },
  {
    pattern: /^pam_unix\((?:ch)?passwd:chauthtok\): password changed for ([^ ]+)$/,
    classify: (m) => ({
      action: 'password_changed',
      outcome: 'success',
      category: 'iam',
      user: m[1],
    }),
  },
  {
    programs: PASSWD_PROGRAMS,
    pattern: /^password for '([^']+)' changed by '([^']+)'$/,
    classify: (m) => ({
      action: 'password_changed',
      outcome: 'success',
      category: 'iam',
      user: m[1],
      fields: { 'user.changes.by': m[2] },
    }),
  },

  // --- su -------------------------------------------------------------------------------
  {
    programs: SU_PROGRAMS,
    pattern: /^\(to ([^ ]+)\) ([^ ]+) on ([^ ]+)$/,
    classify: (m) => ({
      action: 'su_session',
      outcome: 'success',
      category: 'authentication',
      user: m[2],
      fields: { 'user.target.name': m[1], 'process.tty': m[3] },
    }),
  },
  {
    programs: SU_PROGRAMS,
    pattern: /^Successful su for ([^ ]+) by ([^ ]+)$/,
    classify: (m) => ({
      action: 'su_session',
      outcome: 'success',
      category: 'authentication',
      user: m[2],
      fields: { 'user.target.name': m[1] },
    }),
  },
  {
    programs: SU_PROGRAMS,
    pattern: /^FAILED SU \(to ([^ ]+)\) ([^ ]+) on ([^ ]+)$/,
    classify: (m) => ({
      action: 'su_failure',
      outcome: 'failure',
      category: 'authentication',
      user: m[2],
      fields: { 'user.target.name': m[1], 'process.tty': m[3] },
    }),
  },
  {
    programs: SU_PROGRAMS,
    pattern: /^pam_authenticate: Authentication failure$/,
    classify: () => ({ action: 'su_failure', outcome: 'failure', category: 'authentication' }),
  },
  {
    programs: SU_PROGRAMS,
    pattern: /^pam_unix\(su(?:-l)?:auth\): authentication failure; (.*)$/s,
    classify: (m) => {
      const pairs = parsePamPairs(m[1] ?? '');
      return {
        action: 'su_failure',
        outcome: 'failure',
        category: 'authentication',
        user: nonEmpty(pairs.get('ruser')) ?? nonEmpty(pairs.get('logname')),
        fields: { 'user.target.name': nonEmpty(pairs.get('user')) },
      };
    },
  },

  // --- systemd-logind -------------------------------------------------------------------
  {
    programs: LOGIND_PROGRAMS,
    pattern: /^New session ([^ ]+) of user ([^ ]+)\.$/,
    classify: (m) => ({
      action: 'logind_session_new',
      outcome: 'success',
      category: 'session',
      user: m[2],
      fields: { 'session.id': m[1] },
    }),
  },
  {
    programs: LOGIND_PROGRAMS,
    pattern: /^Removed session ([^ ]+)\.$/,
    classify: (m) => ({
      action: 'logind_session_removed',
      outcome: 'success',
      category: 'session',
      fields: { 'session.id': m[1] },
    }),
  },

  // --- PAM sessions (any program) -------------------------------------------------------
  {
    pattern:
      /^pam_unix\(([^(): ]+):session\): session opened for user ([^ (]+)(?:\(uid=(\d+)\))? by (.*)$/s,
    classify: (m) => ({
      action: 'session_opened',
      outcome: 'success',
      category: 'session',
      user: m[2],
      fields: { 'session.service': m[1], 'user.id': m[3] },
    }),
  },
  {
    pattern: /^pam_unix\(([^(): ]+):session\): session closed for user ([^ ]+)$/,
    classify: (m) => ({
      action: 'session_closed',
      outcome: 'success',
      category: 'session',
      user: m[2],
      fields: { 'session.service': m[1] },
    }),
  },
];

/** rsyslog folds repeats: `message repeated 3 times: [ Failed password for root ...]`. */
const REPEATED = /^message repeated (\d+) times: \[ ?(.*)\]$/s;

/**
 * Classify an auth.log message (the text after `program[pid]: `). Returns undefined when
 * no matcher applies. A folded repeat is classified by its inner message and carries
 * `syslog.repeat_count`.
 */
export function classifyAuthMessage(
  program: string | undefined,
  message: string,
): Classified | undefined {
  const repeated = REPEATED.exec(message);
  if (repeated) {
    // One level only: rsyslog never nests repeats, and recursion would let a crafted
    // line multiply the matching work.
    const inner = classifyPlainMessage(program, repeated[2] ?? '');
    if (!inner) return undefined;
    return {
      ...inner,
      fields: { ...inner.fields, 'syslog.repeat_count': parseCount(repeated[1]) },
    };
  }
  return classifyPlainMessage(program, message);
}

function classifyPlainMessage(
  program: string | undefined,
  message: string,
): Classified | undefined {
  const name = program?.toLowerCase();
  if (name !== undefined && SUDO_PROGRAMS.has(name)) {
    const sudo = classifySudoLine(message);
    if (sudo) return sudo;
  }
  for (const matcher of MATCHERS) {
    if (matcher.programs && (name === undefined || !matcher.programs.has(name))) continue;
    const m = matcher.pattern.exec(message);
    if (m) return matcher.classify(m);
  }
  return undefined;
}
