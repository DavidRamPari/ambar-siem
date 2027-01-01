/** The names that one delivery brings to the inventory (S28, `src/context/seen.ts`). */
import type { NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { MAX_SEEN_NAMES, provenUser, SeenNames } from '../../src/context/seen.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { testEvent } from '../helpers/seed.js';

const got = (overrides: Partial<NormalizedEvent>) =>
  provenUser(testEvent({ outcome: 'success', user: 'deploy', ...overrides }));

describe('provenUser', () => {
  it('takes the account that got in, and not the one that somebody tried', () => {
    expect(got({})).toBe('deploy');
    expect(got({ outcome: 'failure' })).toBeUndefined();
    expect(got({ outcome: 'unknown' })).toBeUndefined();
    expect(got({ user: undefined })).toBeUndefined();
    expect(got({ user: ' ' })).toBeUndefined();
  });

  it('does not believe what a web request says of itself', () => {
    expect(got({ source: 'nginx_access' })).toBeUndefined();
    expect(got({ source: 'apache_access' })).toBeUndefined();
  });

  it.each(['root', 'SYSTEM', 'Système', 'Servicio de red', 'www-data'])(
    'leaves out %s, which every machine has',
    (user) => {
      expect(got({ user })).toBeUndefined();
      expect(got({ user, source: 'windows_event' })).toBeUndefined();
    },
  );

  // Ending a name in $ is an old way of not being in a list. A Linux has no account of a computer,
  // so there it is an account that somebody made, and it was never noted (S91).
  it('leaves out the account of a computer, but for what a Linux says of its own accounts', () => {
    expect(got({ user: 'WS-0142$', source: 'windows_event' })).toBeUndefined();
    expect(got({ user: 'WS-0142$', source: 'sysmon' })).toBeUndefined();
    // A firewall says who is behind each address, and the computers of a domain are there too.
    expect(got({ user: 'WS-0142$', source: 'fortigate' })).toBeUndefined();
    for (const source of ['linux_auth', 'journald', 'sysmon_linux'] as const) {
      expect(got({ user: 'support$', source }), source).toBe('support$');
      expect(got({ user: 'support$', source, outcome: 'failure' }), source).toBeUndefined();
    }
  });

  it('leaves out an account that Windows made for one session', () => {
    const of = (user: string, domain: string) =>
      got({ user, source: 'windows_event', fields: { 'user.domain': domain } });
    expect(of('sshd_4148', 'VIRTUAL USERS')).toBeUndefined();
    expect(of('DWM-3', 'Window Manager')).toBeUndefined();
    expect(of('UMFD-3', 'Font Driver Host')).toBeUndefined();
    expect(of('WinRM VA_3_ANDES_maria', 'WinRM Virtual Users')).toBeUndefined();
    // Nothing says whose it is.
    expect(got({ user: 'sshd_4148', source: 'windows_event' })).toBeUndefined();
    expect(got({ user: 'DWM-3', source: 'sysmon' })).toBeUndefined();
  });

  // After-0.4.4 review, R03. Only a Windows makes an account for a session. The name alone left
  // them out of every log, so `useradd sshd_1` on a Linux made an account that was never noted.
  it('takes one that is called like those in a log that no Windows wrote', () => {
    for (const source of ['linux_auth', 'journald', 'sysmon_linux', 'fortigate'] as const) {
      expect(got({ user: 'sshd_1', source }), source).toBe('sshd_1');
      expect(got({ user: 'dwm-1', source }), source).toBe('dwm-1');
      expect(got({ user: 'UMFD-0', source }), source).toBe('UMFD-0');
    }
    // What every machine has is nobody there too, and so is what a web server says.
    expect(got({ user: 'root', source: 'journald' })).toBeUndefined();
    expect(got({ user: 'sshd_1', source: 'nginx_access' })).toBeUndefined();
  });

  it('takes one that somebody called like those of Windows', () => {
    const of = (user: string, domain: string, host = 'win-01') =>
      got({ user, host, source: 'windows_event', fields: { 'user.domain': domain } });
    expect(of('sshd_4148', 'WIN-01')).toBe('sshd_4148');
    expect(of('DWM-9', 'ANDES')).toBe('DWM-9');
    // `net user` does not list an account with a $ at the end. The one of a computer has it too, and
    // it is of the domain.
    expect(of('support$', 'WIN-01')).toBe('support$');
    expect(of('support$', 'WIN-01', 'win-01.andes.example')).toBe('support$');
    expect(of('support$', 'ACCOUNTING-LAPT', 'accounting-laptop-07')).toBe('support$');
    expect(of('WIN-01$', 'ANDES')).toBeUndefined();
    expect(of('WIN-01$', 'WORKGROUP')).toBeUndefined();
    expect(of('SYSTEM', 'NT AUTHORITY')).toBeUndefined();
  });

  it('reads what the parsers make of a log', () => {
    const parser = createParserRegistry().get('linux_auth');
    const ctx = {
      source: 'linux_auth' as const,
      host: 'bastion-01',
      timezone: 'UTC',
      receivedAt: new Date('2026-12-24T12:00:00Z'),
    };
    const userOf = (message: string) => {
      const result = parser?.parse(`2026-12-24T11:59:00+00:00 bastion-01 ${message}`, ctx);
      return result?.ok ? provenUser({ ...result.event }) : 'not read';
    };
    expect(userOf('sshd[7]: Accepted publickey for ana from 10.0.0.9 port 50022 ssh2')).toBe('ana');
    expect(userOf('sshd[7]: Failed password for ana from 10.0.0.9 port 50022 ssh2')).toBe(
      undefined,
    );
    expect(
      userOf('sshd[7]: Failed password for invalid user oracle from 203.0.113.9 port 50022 ssh2'),
    ).toBe(undefined);
    expect(userOf('sudo[9]:   ana : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls')).toBe('ana');
    // An account that somebody made on a Linux and called like those of Windows.
    for (const user of ['sshd_1', 'support$']) {
      expect(
        userOf(
          `useradd[9]: new user: name=${user}, UID=1001, GID=1001, home=/home/${user}, shell=/bin/bash, from=/dev/pts/0`,
        ),
      ).toBe(user);
      expect(
        userOf(`sshd[7]: Accepted password for ${user} from 203.0.113.9 port 50022 ssh2`),
      ).toBe(user);
      expect(userOf(`sudo[9]:   ${user} : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash`)).toBe(
        user,
      );
    }
  });
});

describe('SeenNames', () => {
  it('has each name once, with who answers for it', () => {
    const names = new SeenNames('collector');
    names.add(testEvent({ host: 'web-01', outcome: 'success', user: 'ana' }));
    names.add(testEvent({ host: 'web-02', outcome: 'success', user: 'ana' }));
    names.add(testEvent({ host: 'web-02', user: 'oracle' }));
    expect([...names]).toEqual([
      { kind: 'host', name: 'web-01', by: 'collector' },
      { kind: 'host', name: 'web-02', by: 'collector' },
      { kind: 'user', name: 'ana', by: 'web-01' },
    ]);
  });

  it('has room for a new account after so many connections to the OpenSSH of a Windows', () => {
    const names = new SeenNames('win-01');
    const event = testEvent({ outcome: 'success', host: 'win-01', source: 'windows_event' });
    const add = (user: string, domain: string) =>
      names.add({ ...event, user, fields: { 'user.domain': domain } });
    for (let i = 0; i < MAX_SEEN_NAMES; i += 1) add(`sshd_${4 * i}`, 'VIRTUAL USERS');
    add('backup-svc', 'WIN-01');
    expect([...names].map(({ name }) => name)).toEqual(['win-01', 'backup-svc']);
  });

  it('stops at so many names, whatever a file brings', () => {
    const names = new SeenNames('laptop');
    const event = testEvent({ outcome: 'success' });
    for (let i = 0; i <= MAX_SEEN_NAMES; i += 1) names.add({ ...event, user: `made-up-${i}` });
    expect([...names].filter(({ kind }) => kind === 'user')).toHaveLength(MAX_SEEN_NAMES);
  });
});
