/**
 * The keys that a server does not take (S89).
 *
 * With `LogLevel VERBOSE`, which some guides to harden a server ask for, OpenSSH writes a line for
 * each key that a client offers and it refuses, of the accounts that exist. The key goes after
 * `ssh2`, and with it the line was read as nothing: it did not say who, nor from where. The rule
 * of failed sign-ins said that it counted them.
 *
 * It must not count them. A client offers every key that it has, one after another, each time that
 * somebody comes in. An administrator with five keys leaves four of these lines before getting in,
 * and the third time in five minutes would be a brute force that worked, at the critical level.
 *
 * The lines are what OpenSSH 9.6p1 writes, with other names and addresses. The two made up to look
 * like another line are ideas of fail2ban's own tests.
 */
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadRuleSet } from '../../src/detection/index.js';
import { createEngine } from '../../src/detection/engine.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';

const T0 = Date.parse('2026-12-29T09:00:00Z');
const rules = loadRuleSet(join(repoRoot, 'rules'));
const parser = createParserRegistry().get('linux_auth');

const ADDRESS = '198.51.100.7';
const KEYS = [
  'HS05RLpx/TbwDlELx/tJ/5uSGNrVFzfCpsYyO/ZwJFw',
  'wBHnhnSNwhk8wpb7loIQPZyfBgAFfz35WTyBJjHSb/Q',
  '4gWDaSOUfC68ErLjzylxSgBbhi5WhlNujPWqSn7gLxA',
  'Bj8di7ixRgBJQhpn1xz2Xh5Btlg/GNmaltZNKKzPM7g',
  'QGc0IBP34T4PkRycipJoWd+ewsY8FtQQetOFR/l0eKM',
];
const CERTIFICATE = `ED25519-CERT SHA256:${KEYS[0]}`;
const AUTHORITY = `CA ED25519 SHA256:${KEYS[1]}`;

function read(message: string, seconds = 0) {
  const ts = new Date(T0 + seconds * 1000).toISOString();
  const result = parser?.parse(`${ts} files-01 sshd[28277]: ${message}`, {
    source: 'linux_auth',
    host: 'files-01',
    receivedAt: new Date(T0 + 3_600_000),
    timezone: 'UTC',
  });
  if (!result?.ok) throw new Error(`unparsed: ${message}`);
  return result.event;
}

const refused = (name: string, key: string) =>
  `Failed publickey for ${name} from ${ADDRESS} port 40900 ssh2: ED25519 SHA256:${key}`;

describe('a key that the server does not take', () => {
  it('says whose account it was for and from where', () => {
    expect(read(refused('ana', KEYS[0] ?? ''))).toMatchObject({
      action: 'ssh_login',
      outcome: 'failure',
      category: 'authentication',
      user: 'ana',
      srcIp: ADDRESS,
      srcPort: 40900,
      fields: { 'ssh.method': 'publickey', 'ssh.invalid_user': false },
    });
  });

  it('is of the address where the line ends, whatever the name looks like', () => {
    const name = `invalid user x from 192.0.2.1 port 1 ssh2: ED25519 SHA256:${KEYS[2]}`;
    expect(read(refused(name, KEYS[0] ?? ''))).toMatchObject({
      srcIp: ADDRESS,
      srcPort: 40900,
      fields: { 'ssh.invalid_user': true },
    });
  });

  it('is of the address where the line begins when it is a certificate, whatever its ID says', () => {
    const id = `x from 192.0.2.1 port 1 ssh2: ED25519 SHA256:${KEYS[2]}`;
    const line = (name: string) =>
      `Failed publickey for ${name} from ${ADDRESS} port 40916 ssh2: ${CERTIFICATE} ID ${id} (serial 0) ${AUTHORITY}`;
    expect(read(line('ana'))).toMatchObject({ user: 'ana', srcIp: ADDRESS, srcPort: 40916 });
    // Of a name that is not there, whoever tries chose both ends of the line: it says nothing.
    const event = read(line(`invalid user y from 192.0.2.9 port 9 ssh2: ${CERTIFICATE} ID z`));
    expect(event.action).toBe('other');
    expect(event.srcIp).toBeUndefined();
  });
});

describe('whoever the server lets in', () => {
  const accepted = { action: 'ssh_login', outcome: 'success', srcIp: ADDRESS, srcPort: 40916 };

  it('is of the address where the line begins with a certificate, whatever its ID says', () => {
    const id = `ana from 192.0.2.1 port 1 ssh2: ED25519 SHA256:${KEYS[2]}`;
    expect(
      read(
        `Accepted publickey for ana from ${ADDRESS} port 40916 ssh2: ${CERTIFICATE} ID ${id} (serial 0) ${AUTHORITY}`,
      ),
    ).toMatchObject({ ...accepted, user: 'ana' });
    // Kerberos puts the name of whoever comes in there.
    expect(
      read(`Accepted gssapi-with-mic for ana from ${ADDRESS} port 40916 ssh2: ana@EJEMPLO.LOCAL`),
    ).toMatchObject({ ...accepted, user: 'ana' });
  });

  it('is of the address where the line ends with a password or a key, whatever the name is', () => {
    const name = 'ana from 192.0.2.1 port 1 ssh2: ED25519 SHA256:x';
    for (const [method, key] of [
      ['password', ''],
      ['publickey', `: ED25519 SHA256:${KEYS[0]}`],
    ]) {
      expect(
        read(`Accepted ${method} for ${name} from ${ADDRESS} port 40916 ssh2${key}`),
      ).toMatchObject({ ...accepted, user: name });
    }
  });
});

describe('an administrator who has five keys', () => {
  it('raises nothing by coming in three times in a minute, and is seen each time', () => {
    const engine = createEngine(rules);
    const comesIn = [0, 20, 40].flatMap((at) => [
      ...KEYS.slice(0, 4).map((key, n) => read(refused('ana', key), at + n)),
      read(
        `Accepted publickey for ana from ${ADDRESS} port 40900 ssh2: ED25519 SHA256:${KEYS[4]}`,
        at + 5,
      ),
    ]);
    const alerts = comesIn.flatMap((event, n) =>
      engine.process({
        ...event,
        id: `01930f6e-8a4b-7c2d-9e1f-${n.toString(16).padStart(12, '0')}`,
        ingestedAt: event.ts,
      }),
    );
    expect(comesIn.filter(({ outcome }) => outcome === 'failure')).toHaveLength(12);
    expect(alerts).toEqual([]);
  });
});

describe('a connection that breaks before anybody gets in', () => {
  it('says whose account it was, closed or reset', () => {
    for (const how of ['closed', 'reset']) {
      expect(
        read(`Connection ${how} by authenticating user root ${ADDRESS} port 1558 [preauth]`),
        how,
      ).toMatchObject({ action: 'ssh_preauth_close', user: 'root', srcIp: ADDRESS, srcPort: 1558 });
    }
  });
});
