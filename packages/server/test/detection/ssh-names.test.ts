/**
 * Whoever tries many user names over SSH (S62), against a server that takes passwords and against
 * one that only takes keys. The lines are what OpenSSH 9.6 of Ubuntu 24.04 writes of each, taken
 * from two of them that ran with `PasswordAuthentication` in `yes` and in `no`.
 */
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadRuleSet } from '../../src/detection/index.js';
import { createEngine } from '../../src/detection/engine.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';

const T0 = Date.parse('2026-12-26T14:00:00Z');
const rules = loadRuleSet(join(repoRoot, 'rules'));
const parser = createParserRegistry().get('linux_auth');

type Said = readonly [seconds: number, message: string];
const address = '192.168.1.50';

/** A connection that asks for a name that is not there, and ends when it is told so. */
const keyOnly = (at: number, name: string, ip = address): Said[] => [
  [at, `Invalid user ${name} from ${ip} port 36240`],
  [at, `Connection closed by invalid user ${name} ${ip} port 36240 [preauth]`],
];
/** The same with a password, which is asked for all the same. */
const withPassword = (at: number, name: string, ip = address): Said[] => [
  [at, `Invalid user ${name} from ${ip} port 38988`],
  [at + 2, `Failed password for invalid user ${name} from ${ip} port 38988 ssh2`],
  [at + 4, `Connection closed by invalid user ${name} ${ip} port 38988 [preauth]`],
];
const signsIn = (at: number, ip = address): Said[] => [
  [at, `Accepted publickey for lab from ${ip} port 50100 ssh2: ED25519 SHA256:abcdefghijklmnop`],
];
const names = (count: number) => Array.from({ length: count }, (_, n) => `nadie${n + 1}`);

function alertsOf(...said: Said[]): Array<[title: string, level: string]> {
  const engine = createEngine(rules);
  return said
    .toSorted(([a], [b]) => a - b)
    .flatMap(([seconds, message], n) => {
      const ts = new Date(T0 + seconds * 1000).toISOString();
      const read = parser?.parse(`${ts} files-01 sshd[2101]: ${message}`, {
        source: 'linux_auth',
        host: 'files-01',
        receivedAt: new Date(T0 + 3_600_000),
        timezone: 'UTC',
      });
      if (!read?.ok) throw new Error(`unparsed: ${message}`);
      const id = `01930f6e-8a4b-7c2d-9e1f-${n.toString(16).padStart(12, '0')}`;
      return engine.process({ ...read.event, id, ingestedAt: ts });
    })
    .map(({ rule }) => [rule.title, rule.level]);
}

const SPRAYING = ['SSH password spraying from a single source', 'high'];
const GOT_IN = ['Successful SSH login after password spraying', 'critical'];
const BRUTE_FORCE = ['SSH brute force from a single source', 'high'];

describe('a server that only takes keys', () => {
  it('says that somebody inside tries names, from the tenth', () => {
    const tries = names(12).flatMap((name, n) => keyOnly(n * 9, name));
    expect(alertsOf(...tries.slice(0, 18))).toEqual([]);
    expect(alertsOf(...tries)).toEqual([SPRAYING]);
  });

  it('says that whoever tried them got in', () => {
    const tries = names(10).flatMap((name, n) => keyOnly(n * 9, name));
    expect(alertsOf(...tries, ...signsIn(150))).toEqual([SPRAYING, GOT_IN]);
    expect(alertsOf(...tries, ...signsIn(150, '192.168.1.51'))).toEqual([SPRAYING]);
    expect(alertsOf(...tries, ...signsIn(150 + 31 * 60))).toEqual([SPRAYING]);
  });

  it('says nothing of the same name many times, nor of what comes from the Internet', () => {
    const again = names(30).flatMap((_, n) => keyOnly(n * 5, 'oracle'));
    expect(alertsOf(...again)).toEqual([]);
    const outside = names(200).flatMap((name, n) => keyOnly(n * 2, name, '203.0.113.45'));
    expect(alertsOf(...outside)).toEqual([]);
  });

  it.each(['10.4.0.9', '172.31.7.7', '100.101.4.20', 'fd12:3456:789a::50', '127.0.0.1'])(
    'knows that %s is inside',
    (ip) => {
      const tries = names(10).flatMap((name, n) => keyOnly(n * 9, name, ip));
      expect(alertsOf(...tries)).toEqual([SPRAYING]);
    },
  );
});

describe('a server that takes passwords', () => {
  it('counts each name once, though the server writes two lines of it', () => {
    const slowly = (count: number) => names(count).flatMap((name, n) => withPassword(n * 50, name));
    expect(alertsOf(...slowly(9))).toEqual([]);
    expect(alertsOf(...slowly(10))).toEqual([SPRAYING]);
  });

  it('says that a few passwords in many accounts, slowly, got somebody in', () => {
    // One every 50 seconds, so the ten failures in five minutes of a brute force never come.
    const tries = names(12).flatMap((name, n) => withPassword(n * 50, name, '203.0.113.45'));
    expect(alertsOf(...tries, ...signsIn(700, '203.0.113.45'))).toEqual([SPRAYING, GOT_IN]);
  });

  it('says both things when it was done in a hurry', () => {
    const tries = names(12).flatMap((name, n) => withPassword(n * 10, name));
    const alerts = alertsOf(...tries, ...signsIn(300));
    expect(alerts).toHaveLength(4);
    expect(alerts).toEqual(
      expect.arrayContaining([
        SPRAYING,
        BRUTE_FORCE,
        GOT_IN,
        ['Successful SSH login after a brute force', 'critical'],
      ]),
    );
  });
});
