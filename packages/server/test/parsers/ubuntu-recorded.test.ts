/**
 * What a real Ubuntu 24.04 writes (S15b): the lines of `recorded/`, taken from
 * `/var/log/auth.log`, `/var/log/syslog` and `journalctl -o json --all` of a test machine
 * with OpenSSH 9.6, sudo 1.9.15 and Sysmon for Linux 1.6, sanitized with `npm run
 * captures:sanitize` and with the Spanish words of the recording put into English. One line
 * of each form that came up.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  PARENT_COMMAND_LINE_LOGGED,
  type FieldValue,
  type NormalizedEvent,
} from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createDetector, loadRuleSet } from '../../src/detection/index.js';
import { journaldParser } from '../../src/parsers/journald.js';
import { linuxAuthParser } from '../../src/parsers/linux-auth.js';
import { sysmonLinuxParser } from '../../src/parsers/sysmon-linux/index.js';
import { repoRoot } from '../../src/paths.js';
import { createParentCommandLines } from '../../src/pipeline/parent-command-lines.js';
import type { Parser } from '../../src/pipeline/types.js';

const linesOf = (file: string) =>
  readFileSync(join(import.meta.dirname, 'recorded', file), 'utf8')
    .trimEnd()
    .split('\n');

function parseWith(parser: Parser) {
  return (line: string): NormalizedEvent => {
    const result = parser.parse(line, {
      source: parser.source,
      host: 'fallback',
      receivedAt: new Date('2026-12-23T03:00:00Z'),
      timezone: 'UTC',
    });
    if (!result.ok) throw new Error(`${result.reason}: ${line.slice(0, 120)}`);
    return {
      ...result.event,
      id: '01930f6e-8a4b-7c2d-9e1f-000000000001',
      ingestedAt: '2026-12-23T03:00:00.000Z',
    };
  };
}

const rulesDir = join(repoRoot, 'rules');
const titles = new Map(loadRuleSet(rulesDir).rules.map(({ meta }) => [meta.id, meta.title]));

/** The titles of the rules that these events match, one entry for each match. */
function rulesFor(events: readonly NormalizedEvent[]): string[] {
  const detector = createDetector({ rulesDir });
  return events.flatMap((event) =>
    detector.process(event).map(({ rule }) => titles.get(rule.id) ?? rule.id),
  );
}

describe('/var/log/auth.log of Ubuntu 24.04', () => {
  const lines = linesOf('ubuntu-24.04-auth.log');
  const parse = parseWith(linuxAuthParser);
  /** The line that ends in this text, or else the first that holds it. */
  const lineWith = (text: string) => {
    const line = lines.find((l) => l.endsWith(text)) ?? lines.find((l) => l.includes(text));
    if (line === undefined) throw new Error(`no line with ${text}`);
    return line;
  };

  it('is read whole: the time of rsyslog, the host, and what each line says', () => {
    const events = lines.map(parse);
    expect(new Set(events.map(({ host }) => host))).toEqual(new Set(['host01']));
    expect(events[0]?.ts).toBe('2026-12-23T01:33:15.490Z');
    // What says nothing that another line does not: those of a PAM module that counts, of a
    // file that is written, of a session about to end.
    const other = events.filter(({ action }) => action === 'other').map(({ message }) => message);
    expect(other.map((line) => line.slice(line.indexOf('host01 ') + 7))).toEqual([
      'sshd[8159]: pam_unix(sshd:auth): check pass; user unknown',
      'systemd-logind[799]: Session 47 logged out. Waiting for processes to exit.',
      'groupadd[8894]: group added to /etc/group: name=user05, GID=1002',
      'groupadd[8894]: group added to /etc/gshadow: name=user05',
      'sudo: pam_unix(sudo:auth): conversation failed',
      'sshd[9210]: PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1 ',
      'sshd[9216]: PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=root',
      'sshd[9216]: PAM service(sshd) ignoring max retries; 6 > 3',
      "groupdel[9354]: group 'user07' removed from /etc/group",
      "groupdel[9354]: group 'user07' removed from /etc/gshadow",
      'groupmod[10081]: group changed in /etc/gshadow (group user07, new name: group02)',
      'groupmod[10088]: group changed in /etc/passwd (group group02/1003, new gid: 1999)',
    ]);
  });

  type Expected = Pick<NormalizedEvent, 'action' | 'outcome'> & {
    user?: string | undefined;
    fields?: Record<string, FieldValue>;
  };

  // `TTY=` is there only when the command came from a terminal. Ámbar did not know a line of
  // sudo without it, so what a web shell, a job or a script asked of sudo was nobody's.
  it.each<[text: string, Expected]>([
    [
      'user01 : PWD=/tmp/capture ; USER=root ; COMMAND=/usr/bin/id',
      {
        action: 'sudo_command',
        outcome: 'success',
        user: 'user01',
        fields: {
          'sudo.command': '/usr/bin/id',
          'sudo.target_user': 'root',
          'sudo.pwd': '/tmp/capture',
        },
      },
    ],
    [
      'user01 : TTY=pts/0 ; PWD=/tmp/capture2 ; USER=root',
      {
        action: 'sudo_command',
        outcome: 'success',
        user: 'user01',
        fields: { 'sudo.tty': 'pts/0' },
      },
    ],
    [
      'USER=user01 ; GROUP=adm ; COMMAND=/usr/bin/id',
      { action: 'sudo_command', outcome: 'success', fields: { 'sudo.target_user': 'user01' } },
    ],
    [
      'USER=root ; ENV=FOO=bar ; COMMAND=/usr/bin/id',
      { action: 'sudo_command', outcome: 'success', fields: { 'sudo.command': '/usr/bin/id' } },
    ],
    [
      'user01 : HOST=host01 ; PWD=/tmp/capture3 ; USER=root ; COMMAND=/usr/bin/id',
      { action: 'sudo_command', outcome: 'success', fields: { 'sudo.command': '/usr/bin/id' } },
    ],
    [
      "COMMAND=/bin/echo 'a ; COMMAND=/bin/false ; b'",
      {
        action: 'sudo_command',
        outcome: 'success',
        fields: { 'sudo.command': "/bin/echo 'a ; COMMAND=/bin/false ; b'" },
      },
    ],
    [
      'user01 : (command continued) 254 255',
      { action: 'sudo_command_continued', outcome: 'unknown', user: 'user01' },
    ],
    [
      'user02 : user NOT in sudoers ; PWD=/home/user02',
      {
        action: 'sudo_not_in_sudoers',
        outcome: 'failure',
        user: 'user02',
        fields: { 'sudo.command': '/usr/bin/id', 'sudo.reason': 'user NOT in sudoers' },
      },
    ],
    [
      'user05 : user NOT in sudoers ; TTY=pts/0',
      { action: 'sudo_not_in_sudoers', outcome: 'failure', fields: { 'sudo.tty': 'pts/0' } },
    ],
    [
      'user06 : 3 incorrect password attempts ; PWD=/home/user06',
      {
        action: 'sudo_auth_failure',
        outcome: 'failure',
        user: 'user06',
        fields: { 'sudo.failed_attempts': 3 },
      },
    ],
    [
      'auth could not identify password for [www-data]',
      { action: 'sudo_auth_failure', outcome: 'failure', user: 'www-data' },
    ],
    [
      'www-data : command not allowed ; PWD=/var/www ; USER=root ; COMMAND=list',
      {
        action: 'sudo_command_denied',
        outcome: 'failure',
        user: 'www-data',
        fields: { 'sudo.command': 'list', 'sudo.reason': 'command not allowed' },
      },
    ],
    [
      'user04 : command not allowed ; PWD=/home/user04 ; USER=root',
      {
        action: 'sudo_command_denied',
        outcome: 'failure',
        fields: { 'sudo.command': '/usr/bin/cat /etc/shadow' },
      },
    ],
    [
      'user06 : a password is required ;',
      {
        action: 'sudo_command_denied',
        outcome: 'failure',
        fields: { 'sudo.reason': 'a password is required' },
      },
    ],
    [
      'user05 : user NOT authorized on host ;',
      {
        action: 'sudo_command_denied',
        outcome: 'failure',
        fields: { 'sudo.reason': 'user NOT authorized on host' },
      },
    ],
    [
      'sorry, you are not allowed to set the following environment variables: LD_PRELOAD ;',
      { action: 'sudo_command_denied', outcome: 'failure', user: 'user04' },
    ],
    [
      // The only refusal without a command: sudo does not get that far.
      'user04 : unknown user user09 ;',
      {
        action: 'sudo_command_denied',
        outcome: 'failure',
        user: 'user04',
        fields: { 'sudo.target_user': 'user09', 'sudo.reason': 'unknown user user09' },
      },
    ],
  ])('sudo: %s', (text, { fields = {}, ...expected }) => {
    const event = parse(lineWith(text));
    expect(event).toMatchObject(expected);
    expect(event.fields).toMatchObject(fields);
    if (!text.includes('TTY=')) expect(event.fields).not.toHaveProperty(['sudo.tty']);
  });

  it('sudo: a folder that is named like the rest of the line hides nothing', () => {
    // The folder is `x ; USER=nobody ; COMMAND=list`: what sudo ran is still in the command.
    const event = parse(lineWith('PWD=/tmp/x ; USER=nobody'));
    expect(event.fields['sudo.command']).toBe('list ; USER=root ; COMMAND=/usr/bin/id');
  });

  it.each<[text: string, Expected]>([
    [
      'Disconnecting authenticating user root 127.0.0.1',
      {
        action: 'ssh_disconnect',
        outcome: 'failure',
        user: 'root',
        fields: { 'ssh.reason': 'Too many authentication failures', 'ssh.invalid_user': false },
      },
    ],
    [
      'Unable to negotiate with 127.0.0.1 port 51348',
      {
        action: 'ssh_negotiation_failure',
        outcome: 'failure',
        fields: { 'ssh.reason': 'no matching host key type found. Their offer: ssh-rsa' },
      },
    ],
    [
      'banner exchange: Connection from 127.0.0.1 port 51386',
      {
        action: 'ssh_negotiation_failure',
        outcome: 'failure',
        fields: { 'ssh.reason': 'invalid format', 'source.port': 51386 },
      },
    ],
    [
      // The name was typed to look like another address. sshd puts the real one last.
      'Failed password for invalid user user08 odd from 203.0.113.2 port 1',
      {
        action: 'ssh_login',
        outcome: 'failure',
        user: 'user08 odd from 203.0.113.2 port 1',
        fields: { 'source.ip': '127.0.0.1', 'source.port': 48488 },
      },
    ],
    [
      'Accepted publickey for user01 from fe80::3%eth0',
      { action: 'ssh_login', outcome: 'success', fields: { 'source.ip': 'fe80::3' } },
    ],
    [
      'FAILED SU (to root) user05 on pts/0',
      { action: 'su_failure', outcome: 'failure', fields: { 'user.target.name': 'root' } },
    ],
  ])('sshd and su: %s', (text, { fields = {}, ...expected }) => {
    const event = parse(lineWith(text));
    expect(event).toMatchObject(expected);
    expect(event.fields).toMatchObject(fields);
  });

  it.each<[text: string, action: string, user: string | undefined, Record<string, FieldValue>]>([
    ['chpasswd:chauthtok): password changed for user02', 'password_changed', 'user02', {}],
    [
      "passwd[9000]: password for 'user05' changed by 'root'",
      'password_changed',
      'user05',
      { 'user.changes.by': 'root' },
    ],
    ["usermod[10565]: change user 'user04' password", 'password_changed', 'user04', {}],
    ["userdel[8284]: delete user 'user02'", 'user_deleted', 'user02', {}],
    [
      "userdel[8284]: removed group 'user02'",
      'group_deleted',
      undefined,
      { 'group.name': 'user02', 'group.shadow': false },
    ],
    [
      "userdel[8284]: removed shadow group 'user02'",
      'group_deleted',
      undefined,
      { 'group.shadow': true },
    ],
    [
      "groupdel[9354]: group 'user07' removed",
      'group_deleted',
      undefined,
      { 'group.name': 'user07' },
    ],
    [
      "userdel[9345]: delete 'user06' from group 'sudo'",
      'user_removed_from_group',
      'user06',
      { 'group.name': 'sudo', 'group.shadow': false },
    ],
    [
      'gpasswd[9044]: user user05 removed by root from group user07',
      'user_removed_from_group',
      'user05',
      { 'group.name': 'user07', 'user.changes.by': 'root' },
    ],
    [
      'gpasswd[10053]: members of group sudo set by root to user05',
      'group_members_set',
      'user05',
      { 'group.name': 'sudo', 'group.members': 'user05', 'user.changes.by': 'root' },
    ],
    [
      'gpasswd[10067]: administrators of group user07 set by root to user05',
      'group_changed',
      undefined,
      { 'group.name': 'user07', 'group.changes': 'administrators set to user05' },
    ],
    [
      'gpasswd[10074]: password of group user07 removed by root',
      'group_changed',
      undefined,
      { 'group.changes': 'password removed', 'user.changes.by': 'root' },
    ],
    [
      'groupmod[10081]: group changed in /etc/group',
      'group_changed',
      undefined,
      { 'group.name': 'user07', 'group.id': '1003', 'group.changes': 'new name: group02' },
    ],
    [
      "usermod[9997]: change user 'user04' UID",
      'user_changed',
      'user04',
      { 'user.changes': "UID from '1001' to '0'" },
    ],
    [
      "usermod[10517]: lock user 'user04' password",
      'user_changed',
      'user04',
      { 'user.changes': 'lock password' },
    ],
    [
      "usermod[10589]: change user name 'user04' to 'user12'",
      'user_changed',
      'user04',
      { 'user.changes': "name to 'user12'" },
    ],
    [
      "chsh[10129]: changed user 'user05' shell",
      'user_changed',
      'user05',
      { 'user.changes': "shell to '/bin/sh'" },
    ],
    [
      'chage[9016]: changed password expiry for user05',
      'user_changed',
      'user05',
      { 'user.changes': 'password expiry' },
    ],
  ])('accounts: %s', (text, action, user, fields) => {
    const event = parse(lineWith(text));
    expect(event).toMatchObject({ action, outcome: 'success', category: 'iam' });
    expect(event.user).toBe(user);
    expect(event.fields).toMatchObject(fields);
  });

  it('names nobody when the list of a group has more than one member', () => {
    // `adduser` writes the whole list, whoever came in.
    const line = lineWith('members of group sudo set by root to user05');
    const event = parse(line.replace(/user05$/, 'user01,user05'));
    expect(event).toMatchObject({ action: 'group_members_set' });
    expect(event.user).toBeUndefined();
    expect(event.fields['group.members']).toBe('user01,user05');
  });

  it('raises the alert for a user without sudo, with a terminal and without one', () => {
    const title = 'Sudo attempt by a user not in sudoers';
    const raised = (text: string) => rulesFor([parse(lineWith(text))]).includes(title);
    expect(raised('user05 : user NOT in sudoers ; TTY=pts/0')).toBe(true);
    expect(raised('user02 : user NOT in sudoers ; PWD=/home/user02')).toBe(true);
    // `sudo -l`, the first thing somebody asks who has just got in, here from a web server.
    expect(raised('www-data : command not allowed ; PWD=/var/www ; USER=root ; COMMAND=list')).toBe(
      true,
    );
    expect(raised('user05 : user NOT authorized on host')).toBe(true);
    // Who may use sudo, but not for that, or did not type the password.
    expect(raised('user04 : command not allowed ; PWD=/home/user04 ; USER=root')).toBe(false);
    expect(raised('user06 : a password is required ; PWD=/home/user06 ; USER=root')).toBe(false);
  });

  it('raises the alert for a privileged group, however the account got in', () => {
    const raised = (text: string) => rulesFor([parse(lineWith(text))]);
    const title = 'User added to a privileged group';
    expect(raised("usermod[8975]: add 'user06' to group 'sudo'")).toEqual([title]);
    // What `adduser USER sudo` leaves on Debian and Ubuntu.
    expect(raised('members of group sudo set by root to user05')).toEqual([title]);
    expect(raised('members of group users set by root to user05')).toEqual([]);
    expect(raised("userdel[9345]: delete 'user06' from group 'sudo'")).toEqual([]);
    // It reads the logs and nobody is root with it (S79).
    expect(raised("useradd[10144]: add 'user11' to group 'adm'")).toEqual([
      'User added to the group that reads the logs',
    ]);
  });
});

describe('Sysmon for Linux in /var/log/syslog of Ubuntu 24.04', () => {
  const lines = linesOf('ubuntu-24.04-sysmon.log');
  const parse = parseWith(sysmonLinuxParser);
  const events = () => lines.map(parse);
  const starting = (all: readonly NormalizedEvent[], commandLine: string) => {
    const event = all.find(
      ({ action, fields }) =>
        action === 'process_start' && String(fields.CommandLine).startsWith(commandLine),
    );
    if (event === undefined) throw new Error(`no ${commandLine}`);
    return event;
  };

  it('is read whole, with every kind of event that the machine wrote', () => {
    const all = events();
    expect(all).toHaveLength(36);
    const count = (id: number) => all.filter(({ fields }) => fields.EventID === id).length;
    expect([1, 3, 4, 5, 10, 11, 16, 23].map((id) => [id, count(id)])).toEqual([
      [1, 26],
      [3, 2],
      [4, 2],
      [5, 1],
      [10, 1],
      [11, 1],
      [16, 2],
      [23, 1],
    ]);
    expect(new Set(all.map(({ host }) => host))).toEqual(new Set(['host01']));
  });

  it('gives the fields under the names that rules ask for', () => {
    const all = events();
    expect(starting(all, 'id')).toMatchObject({
      ts: '2026-12-23T01:33:24.431Z',
      user: 'user01',
      fields: {
        Image: '/usr/bin/id',
        CommandLine: 'id',
        CurrentDirectory: '/tmp/capture',
        TerminalSessionId: '46',
        IntegrityLevel: 'no level',
        ParentImage: '/usr/bin/dash',
        'process.name': 'id',
        'process.parent.name': 'dash',
      },
    });
    const [out, into] = all.filter(({ action }) => action === 'network_connection');
    expect(out).toMatchObject({
      srcIp: '127.0.0.1',
      fields: { Initiated: 'true', DestinationPort: '8000', 'process.name': 'curl' },
    });
    expect(into?.fields).toMatchObject({ Initiated: 'false', 'process.name': 'python3.12' });
    expect(all.find(({ action }) => action === 'process_access')?.fields).toMatchObject({
      SourceImage: '/usr/bin/python3.12',
      TargetImage: '/usr/bin/sleep',
      GrantedAccess: '0x0',
    });
    expect(all.find(({ action }) => action === 'file_delete')?.fields).toMatchObject({
      Image: '/usr/bin/rm',
      TargetFilename: '/tmp/user01-user03.txt',
    });
  });

  it('has no parent for what a thread starts, and has it for the first thread (issue 253)', () => {
    const all = events();
    const python = starting(all, 'python3 work.py').fields.ProcessId;
    const byMain = starting(all, 'bash -c echo from-main-thread').fields;
    expect(byMain).toMatchObject({ ParentProcessId: python, ParentImage: '/usr/bin/python3.12' });
    const unknown = { ParentImage: '-', ParentCommandLine: '-', ParentUser: '-' };
    const byThread = starting(all, 'bash -c echo from-worker-thread').fields;
    expect(byThread).toMatchObject(unknown);
    expect(byThread.ParentProcessId).not.toBe(python);
    // Java runs everything in a thread that is not its first, so none of its children has one.
    const java = starting(all, 'java Start.java').fields.ProcessId;
    const byJava = starting(all, 'sh -c id; sleep 0.2').fields;
    expect(byJava).toMatchObject(unknown);
    expect(byJava.ParentProcessId).not.toBe(java);
  });

  it('has what a command line is made of, except the line feeds and tabs of rsyslog', () => {
    const all = events();
    // rsyslog writes those two as `#012` and `#011`, and a command line could hold that text
    // too, so it stays. The journal has them as they were (below).
    expect(starting(all, '/bin/echo one').fields.CommandLine).toBe(
      '/bin/echo one#012two#011three\u{1b}[31mred\u{1}end',
    );
    expect(starting(all, '/bin/echo ni').fields.CommandLine).toBe('/bin/echo niño € \u{1f600} end');
    expect(starting(all, '/bin/echo a').fields.CommandLine).toBe(
      `/bin/echo a <b> & "c" 'd' ]]> end`,
    );
  });

  it('cuts a line at the 8 KB of rsyslog, and what came before is still an event', () => {
    const cut = lines.filter((line) => !line.endsWith('</Event>'));
    expect(cut.map((line) => line.length)).toEqual([8113]);
    const event = parse(cut[0] ?? '');
    expect(event).toMatchObject({ action: 'process_start', fields: { 'log.flags': 'truncated' } });
    expect(String(event.fields.CommandLine)).toMatch(/^\/bin\/echo padding-padding/);
    expect(event.fields).not.toHaveProperty(['User']);
  });

  it('logs the first word of what the parent ran, and Ámbar completes it with its event', async () => {
    const all = events();
    const parents = () =>
      all.flatMap(({ fields }) =>
        typeof fields.ParentCommandLine === 'string' && fields.ParentCommandLine !== '-'
          ? [fields.ParentCommandLine]
          : [],
      );
    const asLogged = parents();
    expect(asLogged).toEqual([
      'sh',
      'python3',
      'timeout',
      'script',
      'script',
      'git',
      '/bin/sh',
      // One that was running before Sysmon was, which reads it whole.
      'sshd: /usr/sbin/sshd -D [listener] 1 of 10-100 startups',
      'bash',
      'bash',
      'bash',
      '/bin/sh',
      '/bin/sh',
    ]);
    await createParentCommandLines().complete(all);
    expect(parents()).toEqual([
      'sh -c id; true',
      'python3 work.py',
      // Its event is not among these lines, and nothing else is taken for it.
      'timeout',
      'script -qec git -p help /dev/null',
      'script -qec git -p help /dev/null',
      'git -p help',
      '/bin/sh -c sh -c "exec sh 0<&1" sh -c "exec sh 0<&1"',
      'sshd: /usr/sbin/sshd -D [listener] 1 of 10-100 startups',
      'bash',
      'bash',
      'bash',
      '/bin/sh -c /bin/true && /usr/bin/gzip -c /etc/hostname > /dev/null',
      '/bin/sh -c /bin/true && /usr/bin/gzip -c /etc/hostname > /dev/null',
    ]);
    expect(
      all.flatMap(({ fields }) => fields[PARENT_COMMAND_LINE_LOGGED] ?? []),
      'what Sysmon wrote stays beside it',
    ).toEqual(['sh', 'python3', 'script', 'script', 'git', '/bin/sh', '/bin/sh', '/bin/sh']);
  });

  it('raises the alert for a shell that git opened only when the parent is complete', async () => {
    const all = events();
    const title = 'Shell Execution via Git - Linux';
    expect(rulesFor(all)).not.toContain(title);
    await createParentCommandLines().complete(all);
    expect(rulesFor(all).sort()).toEqual([
      'Curl Usage on Linux',
      'File Deletion',
      'Local System Accounts Discovery Attempt - Linux',
      'Python WebServer Execution - Linux',
      title,
      'Suspicious Activity in Shell Commands',
    ]);
  });
});

describe('the journal of Ubuntu 24.04', () => {
  const lines = linesOf('ubuntu-24.04-journal.ndjson');
  const events = () => lines.map(parseWith(journaldParser));

  it('has every character of a command line, and one that is not UTF-8 as its bytes', () => {
    const [text, bytes, unicode, markup] = events().map(({ fields }) => fields.CommandLine);
    expect(text).toBe('/bin/echo one\ntwo\tthree\u{1b}[31mred\u{1}end');
    expect(Array.isArray((JSON.parse(lines[1] ?? '') as { MESSAGE: unknown }).MESSAGE)).toBe(true);
    expect(bytes).toBe('/bin/echo caf\u{fffd} \u{fffd}\u{fffd} end');
    expect(unicode).toBe('/bin/echo niño € \u{1f600} end');
    expect(markup).toBe(`/bin/echo a <b> & "c" 'd' ]]> end`);
  });

  it('has a job of cron: its session, its command and its processes', () => {
    const job = events().slice(4);
    expect(job.map(({ action, user }) => [action, user])).toEqual([
      ['session_opened', 'user01'],
      ['other', undefined],
      ['process_start', 'user01'],
      ['process_start', 'user01'],
      ['process_start', 'user01'],
      ['session_closed', 'user01'],
    ]);
    // cron forks for the job, and Sysmon only knows processes that it saw run a program: the
    // shell has the id of its parent and nothing else of it.
    const [opened, , shell, first] = job;
    expect(shell?.fields).toMatchObject({
      CommandLine: '/bin/sh -c /bin/true && /usr/bin/gzip -c /etc/hostname > /dev/null',
      ParentProcessId: String(opened?.fields['process.pid']),
      ParentImage: '-',
      ParentCommandLine: '-',
      TerminalSessionId: '87',
    });
    expect(first?.fields).toMatchObject({
      CommandLine: '/bin/true',
      ParentProcessId: shell?.fields.ProcessId,
      ParentImage: '/usr/bin/dash',
      ParentCommandLine: '/bin/sh',
    });
  });
});
