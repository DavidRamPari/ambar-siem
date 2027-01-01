/**
 * Whoever guesses a password by SSH on a Windows (S83). Windows writes each one that fails in its
 * Security log, without the address, and OpenSSH in its own, with it. Both kinds of line are the
 * ones that a Windows wrote (`scripts/captures/README.md`), as many times as each test says.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createDetector } from '../../src/detection/index.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';
import { createMemoryAlertSink } from '../../src/pipeline/memory-sink.js';

const RECORDED = join(import.meta.dirname, '../parsers/recorded');
const START = Date.parse('2026-12-29T07:00:00Z');

const linesOf = (file: string) => readFileSync(join(RECORDED, file), 'utf8').trimEnd().split('\n');
const lineWith = (file: string, ...texts: string[]): string => {
  const line = linesOf(file).find((one) => texts.every((text) => one.includes(text)));
  if (line === undefined) throw new Error(`${file} has no ${texts.join(' ')}`);
  return line;
};

const SECURITY = 'windows-openssh-tried-security.ndjson';
const OPENSSH = 'windows-openssh-tried.ndjson';
/** A wrong password for an account that is there, and for one that is not. */
const REFUSED = lineWith(SECURITY, '"EventID":4625', '0xc000006a');
const NOBODY = lineWith(SECURITY, '"EventID":4625', 'NOUSER');
const FAILED = lineWith(OPENSSH, 'Failed password for user02');
const FAILED_NOBODY = lineWith(OPENSSH, 'Failed password for invalid user');

interface Tried {
  line: string;
  /** Seconds after the first one. */
  at: number;
  /** What the line says instead of what it said. */
  change?: (line: string) => string;
}

function events(tried: readonly Tried[]): NormalizedEvent[] {
  const parser = createParserRegistry().get('windows_event');
  return tried.map(({ line, at, change = (same: string) => same }, i) => {
    const time = new Date(START + at * 1000).toISOString();
    const moved = change(line).replace(/"SystemTime":"[^"]+"/, `"SystemTime":"${time}"`);
    const parsed = parser?.parse(moved, {
      source: 'windows_event',
      host: 'host01',
      receivedAt: new Date(START),
      timezone: 'UTC',
    });
    if (!parsed?.ok) throw new Error(`not read: ${moved.slice(0, 160)}`);
    const id = `01930f6e-8a4b-7c2d-9e1f-${i.toString(16).padStart(12, '0')}`;
    return { ...parsed.event, id, ingestedAt: time };
  });
}

/** Each alert as `level name: address`. */
async function raisedBy(tried: readonly Tried[]): Promise<string[]> {
  const detector = createDetector({ rulesDir: join(repoRoot, 'rules') });
  const names = new Map(detector.rules().map((rule) => [rule.id, rule.name ?? rule.title]));
  const sink = createMemoryAlertSink({ now: () => new Date(START) });
  await sink.upsert(events(tried).flatMap((event) => detector.process(event)));
  return sink
    .list()
    .map(
      ({ level, ruleId, entities }) =>
        `${level} ${names.get(ruleId)}: ${entities.ips.join(', ') || 'no address'}`,
    )
    .sort();
}

const times = (n: number, line: string, every = 20): Tried[] =>
  Array.from({ length: n }, (_, i) => ({ line, at: i * every }));

describe('passwords guessed by SSH on a Windows', () => {
  it.each([
    ['one account', REFUSED],
    ['one that is not there', NOBODY],
  ])('raise an alert with its Security log alone: %s', async (_, line) => {
    expect(await raisedBy(times(9, line))).toEqual([]);
    expect(await raisedBy(times(10, line))).toEqual([
      'medium centinela-win-ssh-bruteforce-no-address: no address',
    ]);
  });

  it('are the ones of one Windows, and of five minutes', async () => {
    expect(await raisedBy(times(10, REFUSED, 40))).toEqual([]);
    const shared = times(10, REFUSED).map((one, i) => ({
      ...one,
      change: (line: string) =>
        line.replace('"Computer":"host01.corp01.example"', `"Computer":"host0${i % 2}"`),
    }));
    expect(await raisedBy(shared)).toEqual([]);
  });

  it('are not the ones that another program was given', async () => {
    const shared = times(10, REFUSED).map((one) => ({
      ...one,
      change: (line: string) =>
        line.replace(String.raw`OpenSSH-Win64\\sshd.exe`, String.raw`Backup\\agent.exe`),
    }));
    expect(await raisedBy(shared)).toEqual([]);
  });

  it('are the ones of the program of each session too, since OpenSSH 9.8', async () => {
    const newer = times(10, REFUSED).map((one) => ({
      ...one,
      change: (line: string) =>
        line.replace(String.raw`\\sshd.exe`, String.raw`\\sshd-session.exe`),
    }));
    expect(await raisedBy(newer)).toEqual([
      'medium centinela-win-ssh-bruteforce-no-address: no address',
    ]);
  });

  it.each([
    ['one account', FAILED],
    ['one that is not there', FAILED_NOBODY],
  ])(
    'raise the alert of any SSH, with the address, with the log of OpenSSH: %s',
    async (_, line) => {
      expect(await raisedBy(times(9, line))).toEqual([]);
      expect(await raisedBy(times(10, line))).toEqual(['high centinela-ssh-bruteforce: 10.10.0.1']);
    },
  );

  it('raise a critical one when whoever tried gets in', async () => {
    const accepted: Tried = {
      line: FAILED,
      at: 260,
      change: (line) => line.replace('Failed password', 'Accepted password'),
    };
    expect(await raisedBy([...times(12, FAILED), accepted])).toEqual([
      'critical centinela-ssh-bruteforce-success: 10.10.0.1',
      'high centinela-ssh-bruteforce: 10.10.0.1',
    ]);
  });

  it('raise the one of many accounts from the address that tries them', async () => {
    const names = times(10, FAILED).map((one, i) => ({
      ...one,
      change: (line: string) => line.replace('user02', `person${i}`),
    }));
    expect(await raisedBy(names)).toContain('high centinela-ssh-password-spraying: 10.10.0.1');
  });

  it('raise one of each when both logs are sent, and no more', async () => {
    const both = times(20, REFUSED, 10).flatMap((one) => [one, { ...one, line: FAILED }]);
    expect(await raisedBy(both)).toEqual([
      'high centinela-ssh-bruteforce: 10.10.0.1',
      'medium centinela-win-ssh-bruteforce-no-address: no address',
    ]);
  });
});
