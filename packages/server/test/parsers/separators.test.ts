/**
 * A character that ends a line for a regular expression, in what a program writes as it came.
 *
 * In a regular expression of JavaScript `.` does not match a carriage return, U+2028 nor U+2029,
 * and `\S` takes the last two, and other spaces of Unicode, for a space. sshd escapes what a
 * client says before it writes it. sudo writes a command and its directory as they are, and
 * useradd, usermod and gpasswd write a name as it is (`useradd --badname`), so whoever runs them
 * chooses those characters. With U+2028 in a command the line of auth.log was refused, and from
 * the journal or through the collector it was `other`: no rule about sudo or about a new account
 * looked at it (unseen review, R10).
 *
 * The lines of `recorded/ubuntu-24.04-separator.log` are what sudo 1.9.15p5 and shadow 4.13 wrote
 * through rsyslog 8.2312 on Ubuntu 24.04.5, with a placeholder for the name of the machine and
 * nothing else changed. The last two are of OpenSSH 9.6p1, which wrote the character of a name
 * in octal.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadRuleSet } from '../../src/detection/index.js';
import { createEngine } from '../../src/detection/engine.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';
import type { IngestContext, ParseResult } from '../../src/pipeline/types.js';
import { journalEntry } from './sysmon-linux-samples.js';

const SEPARATOR = '\u2028';
const linesOf = (name: string): string[] =>
  readFileSync(join(import.meta.dirname, 'recorded', name), 'utf8')
    .split('\n')
    .filter((line) => line !== '');
const written = linesOf('ubuntu-24.04-separator.log');

const parsers = createParserRegistry();
const context = (source: IngestContext['source']): IngestContext => ({
  source,
  host: 'host01',
  receivedAt: new Date('2026-12-28T04:00:00Z'),
  timezone: 'America/Lima',
});
function read(source: IngestContext['source'], line: string): ParseResult {
  const parser = parsers.get(source);
  if (!parser) throw new Error(`no parser of ${source}`);
  return parser.parse(line, context(source));
}
function event(source: IngestContext['source'], line: string) {
  const result = read(source, line);
  if (!result.ok) throw new Error(`refused (${result.reason}): ${line}`);
  return result.event;
}
/** What a line is for a rule: what happened, to whom, and how it ended. */
const what = (result: ParseResult): string =>
  result.ok
    ? [result.event.action, result.event.outcome, result.event.category].join(' ')
    : `refused: ${result.reason}`;

/** `time host program[pid]: message`, as rsyslog writes it. */
const LINE = /^(\S+) (\S+) ([^\s[\]:]+)(?:\[(\d+)\])?: (.*)$/s;
function parts(line: string) {
  const [, time = '', host = '', program = '', pid, message = ''] = LINE.exec(line) ?? [];
  return { time, host, program, pid, message };
}
/** The same line as the journal has it. */
function asJournal(line: string): string {
  const { time, host, program, pid, message } = parts(line);
  return journalEntry(
    {
      SYSLOG_IDENTIFIER: program,
      SYSLOG_PID: pid,
      _PID: pid,
      _COMM: program,
      _HOSTNAME: host,
      MESSAGE: message,
    },
    String(Date.parse(time) * 1000),
  );
}
/** The same line as the collector hands it over. */
function asSyslog(line: string): string {
  const { time, host, program, pid, message } = parts(line);
  const tag = pid === undefined ? program : `${program}[${pid}]`;
  return JSON.stringify({
    message: `<86>1 ${time} ${host} ${tag.replace(/\[(\d+)\]$/, ' $1')} - - ${message}`,
    product: 'linux',
    transport: 'tcp',
    peer: '10.0.4.7',
  });
}

describe('a line with a line separator in what somebody chose', () => {
  it('is in what sudo, useradd, usermod and gpasswd wrote', () => {
    expect(written).toHaveLength(18);
    expect(written.filter((line) => line.includes(SEPARATOR))).toHaveLength(14);
    // sshd does not write it: a name with it is in octal.
    expect(written.at(-2)).toContain('Invalid user admin\\342\\200\\250 from 127.0.0.1');
  });

  it('is what the same line is with a letter in its place', () => {
    for (const line of written) {
      const plain = line.replaceAll(SEPARATOR, 'x');
      expect(what(read('linux_auth', plain))).not.toMatch(/^refused|^other/);
      expect(what(read('linux_auth', line))).toBe(what(read('linux_auth', plain)));
      expect(what(read('journald', asJournal(line)))).toBe(what(read('linux_auth', plain)));
      expect(what(read('syslog', asSyslog(line)))).toBe(what(read('linux_auth', plain)));
    }
  });

  it('keeps the character where it was', () => {
    const of = (said: string) => {
      const line = written.find((each) => each.includes(said));
      if (line === undefined) throw new Error(`not written: ${said}`);
      return event('linux_auth', line);
    };
    expect(of(`COMMAND=/usr/bin/id a${SEPARATOR}b`)).toMatchObject({
      action: 'sudo_command',
      user: 'root',
      fields: { 'sudo.command': `/usr/bin/id a${SEPARATOR}b`, 'sudo.target_user': 'user01' },
    });
    expect(of(`PWD=/tmp/dir${SEPARATOR}x`)).toMatchObject({
      action: 'sudo_command',
      fields: { 'sudo.pwd': `/tmp/dir${SEPARATOR}x`, 'sudo.command': '/usr/bin/id' },
    });
    expect(of(`user NOT in sudoers ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/id x`)).toMatchObject({
      action: 'sudo_not_in_sudoers',
      user: 'user01',
      fields: { 'sudo.command': `/usr/bin/id x${SEPARATOR}y` },
    });
    expect(of('new user: name=')).toMatchObject({
      action: 'user_created',
      user: `user09${SEPARATOR}x`,
      fields: { 'user.home': `/home/user09${SEPARATOR}x` },
    });
    expect(of('added by root to group sudo')).toMatchObject({
      action: 'user_added_to_group',
      user: `user09${SEPARATOR}x`,
    });
  });
});

describe('the rules, with those lines', () => {
  const rules = loadRuleSet(join(repoRoot, 'rules'));
  function alertsOf(source: IngestContext['source'], lines: string[]): string[] {
    const engine = createEngine(rules);
    return lines
      .flatMap((line, n) => {
        const read = event(source, line);
        const id = `01930f6e-8a4b-7c2d-9e1f-${n.toString(16).padStart(12, '0')}`;
        return engine.process({ ...read, id, ingestedAt: read.ts });
      })
      .map(({ rule }) => rule.title);
  }
  const line = (said: string) => written.filter((each) => each.includes(said));
  const routes: Array<[IngestContext['source'], (line: string) => string]> = [
    ['linux_auth', (each) => each],
    ['journald', asJournal],
    ['syslog', asSyslog],
  ];

  it.each(routes)('see sudo by somebody who is not in sudoers (%s)', (source, as) => {
    const [odd = '', plain = ''] = line('user NOT in sudoers');
    expect(odd).toContain(SEPARATOR);
    expect(alertsOf(source, [as(plain)])).toEqual(['Sudo attempt by a user not in sudoers']);
    expect(alertsOf(source, [as(odd)])).toEqual(['Sudo attempt by a user not in sudoers']);
  });

  it.each(routes)('see a new account that goes into a privileged group (%s)', (source, as) => {
    const created = line('new user: name=');
    for (const added of [line("to group 'sudo'"), line('added by root to group sudo')]) {
      expect(alertsOf(source, [...created, ...added].map(as))).toEqual([
        'Local user account created',
        'User added to a privileged group',
        'New account added to a privileged group',
      ]);
    }
  });
});

describe('every line of auth.log that was recorded', () => {
  /** What ends a line for `.`, and what `\S` takes for a space though it is none of ASCII. */
  const ODD = ['\r', '\u2028', '\u2029', '\u0085', '\u00a0', '\u3000'];
  const recorded = [...linesOf('ubuntu-24.04-auth.log'), ...written];

  it('is what it was with one of those wherever a letter changes nothing', () => {
    const lost: string[] = [];
    let places = 0;
    for (const line of recorded) {
      const was = what(read('linux_auth', line));
      if (/^refused|^other/.test(was)) continue;
      for (let at = 0; at <= line.length; at += 1) {
        const withA = (c: string) =>
          what(read('linux_auth', line.slice(0, at) + c + line.slice(at)));
        if (withA('x') !== was) continue;
        places += 1;
        for (const c of ODD) {
          const now = withA(c);
          if (now !== was) {
            lost.push(
              `U+${c.charCodeAt(0).toString(16).padStart(4, '0')} at ${at}: ${now} <- ${line}`,
            );
          }
        }
      }
    }
    expect(lost).toEqual([]);
    // Most of a line is what somebody or some program chose.
    expect(places).toBeGreaterThan(5_000);
  });
});
