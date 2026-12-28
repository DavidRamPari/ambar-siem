/**
 * Whoever tries passwords over SSH by keyboard-interactive, which is how PAM asks for a password
 * or for a code, and what a server takes unless its `sshd_config` says `no` to it (Debian, Ubuntu
 * and Red Hat say so; OpenSSH itself, FreeBSD and whoever has a second factor do not).
 *
 * The lines are what OpenSSH 9.6p1 writes with `KbdInteractiveAuthentication yes` and nothing else
 * changed. Of an account that exists, the first three failures of a connection leave no `Failed`:
 * sshd writes that line of another method than `password` only from the fourth one on, or when
 * the account is not there. What it writes of each is `error: PAM: Authentication failure for`,
 * which was read as nothing: three passwords in each connection, however many connections, raised
 * no alert, and neither did one password for each account (unseen review, R09).
 */
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadRuleSet } from '../../src/detection/index.js';
import { createEngine } from '../../src/detection/engine.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';

const T0 = Date.parse('2026-12-27T19:00:00Z');
const rules = loadRuleSet(join(repoRoot, 'rules'));
const parser = createParserRegistry().get('linux_auth');

type Said = readonly [seconds: number, message: string];
const address = '192.168.1.50';
const PAM = (name: string, ip: string) =>
  `pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=${ip}  user=${name}`;

/** A connection that tries passwords of an account that exists, three seconds apart. */
function tries(at: number, name: string, count: number, ip = address): Said[] {
  const said: Said[] = [];
  for (let n = 1; n <= count; n += 1) {
    said.push([at + 3 * n, PAM(name, ip)]);
    said.push([at + 3 * n, `error: PAM: Authentication failure for ${name} from ${ip}`]);
    // From the fourth one on, sshd says it a second time.
    if (n >= 4) {
      said.push([
        at + 3 * n,
        `Failed keyboard-interactive/pam for ${name} from ${ip} port 35206 ssh2`,
      ]);
    }
  }
  said.push([
    at + 3 * count + 1,
    count === 6
      ? `Disconnecting authenticating user ${name} ${ip} port 35206: Too many authentication failures [preauth]`
      : `Connection closed by authenticating user ${name} ${ip} port 35206 [preauth]`,
  ]);
  return said;
}
/** The same for a name that is not there: both lines, from the first try. */
function triesOfNobody(at: number, name: string, count: number, ip = address): Said[] {
  const said: Said[] = [[at, `Invalid user ${name} from ${ip} port 44090`]];
  for (let n = 1; n <= count; n += 1) {
    said.push([at + 3 * n, 'pam_unix(sshd:auth): check pass; user unknown']);
    said.push([
      at + 3 * n,
      `error: PAM: Authentication failure for illegal user ${name} from ${ip}`,
    ]);
    said.push([
      at + 3 * n,
      `Failed keyboard-interactive/pam for invalid user ${name} from ${ip} port 44090 ssh2`,
    ]);
  }
  return said;
}
const signsIn = (at: number, name: string, ip = address): Said[] => [
  [at, `Accepted keyboard-interactive/pam for ${name} from ${ip} port 54044 ssh2`],
];

function read(seconds: number, message: string) {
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

function alertsOf(...said: Said[]): Array<[title: string, level: string]> {
  const engine = createEngine(rules);
  return said
    .toSorted(([a], [b]) => a - b)
    .flatMap(([seconds, message], n) => {
      const event = read(seconds, message);
      const id = `01930f6e-8a4b-7c2d-9e1f-${n.toString(16).padStart(12, '0')}`;
      return engine.process({ ...event, id, ingestedAt: event.ts });
    })
    .map(({ rule }) => [rule.title, rule.level]);
}

const BRUTE_FORCE = ['SSH brute force from a single source', 'high'];
const BRUTE_FORCE_GOT_IN = ['Successful SSH login after a brute force', 'critical'];
const SPRAYING = ['SSH password spraying from a single source', 'high'];
const SPRAYING_GOT_IN = ['Successful SSH login after password spraying', 'critical'];

describe('a failed password by keyboard-interactive', () => {
  it('is a sign-in that failed, of that account and from that address', () => {
    const event = read(0, 'error: PAM: Authentication failure for ana from 192.168.1.50');
    expect(event).toMatchObject({
      action: 'ssh_login',
      outcome: 'failure',
      category: 'authentication',
      user: 'ana',
      srcIp: '192.168.1.50',
      fields: { 'ssh.method': 'keyboard-interactive/pam', 'ssh.invalid_user': false },
    });
    // As FreeBSD's PAM says it.
    expect(read(0, 'error: PAM: authentication error for ana from 192.168.1.50')).toMatchObject({
      action: 'ssh_login',
      outcome: 'failure',
      user: 'ana',
    });
  });

  it('is told once for a name that is not there, by the line that has its port', () => {
    const [, , error, failed] = triesOfNobody(0, 'nadie', 1).map(([at, said]) => read(at, said));
    expect(error).toMatchObject({ action: 'other' });
    expect(failed).toMatchObject({ action: 'ssh_login', outcome: 'failure', user: 'nadie' });
    expect(failed?.fields).toMatchObject({ 'ssh.invalid_user': true });
  });

  it('is not what sshd says of anything else that PAM answers', () => {
    for (const said of [
      'error: PAM: User account has expired for ana from 192.168.1.50',
      'error: PAM: Authentication failure',
      'error: PAM: Authentication failure for ana',
      'error: PAM: pam_open_session(): Authentication failure',
    ]) {
      expect(read(0, said).action, said).toBe('other');
    }
  });
});

describe('whoever tries passwords by keyboard-interactive', () => {
  it('is seen with three in each connection, at the tenth', () => {
    const said = [0, 15, 30, 45].flatMap((at) => tries(at, 'ana', 3));
    // Nine failures in three connections, and the tenth in the fourth.
    expect(alertsOf(...said.slice(0, 21))).toEqual([]);
    expect(alertsOf(...said)).toEqual([BRUTE_FORCE]);
  });

  it('is seen getting in after them', () => {
    const said = [0, 15, 30, 45].flatMap((at) => tries(at, 'ana', 3));
    expect(alertsOf(...said, ...signsIn(120, 'ana'))).toEqual([BRUTE_FORCE, BRUTE_FORCE_GOT_IN]);
  });

  it('is seen with one password for each account', () => {
    // One every forty seconds: never ten failures in five minutes, and ten accounts in ten.
    const accounts = Array.from({ length: 10 }, (_, n) => `persona${n + 1}`);
    const said = accounts.flatMap((name, n) => tries(n * 40, name, 1));
    expect(alertsOf(...said.slice(0, -3))).toEqual([]);
    expect(alertsOf(...said)).toEqual([SPRAYING]);
    expect(alertsOf(...said, ...signsIn(500, 'persona4'))).toEqual([SPRAYING, SPRAYING_GOT_IN]);
  });

  it('counts a name that is not there once for each try', () => {
    expect(alertsOf(...triesOfNobody(0, 'nadie', 9))).toEqual([]);
    expect(alertsOf(...triesOfNobody(0, 'nadie', 10))).toEqual([BRUTE_FORCE]);
  });

  it('counts twice what sshd says twice, from the fourth failure of a connection', () => {
    // Six failures are nine lines. It is the one place where a line more is counted.
    expect(alertsOf(...tries(0, 'ana', 6))).toEqual([]);
    expect(alertsOf(...tries(0, 'ana', 6), ...tries(30, 'ana', 1))).toEqual([BRUTE_FORCE]);
  });
});
