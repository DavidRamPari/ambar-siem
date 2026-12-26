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

  it.each(['root', 'SYSTEM', 'Système', 'Servicio de red', 'WS-0142$', 'DWM-3', 'www-data'])(
    'leaves out %s, which every machine has',
    (user) => {
      expect(got({ user })).toBeUndefined();
    },
  );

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

  it('stops at so many names, whatever a file brings', () => {
    const names = new SeenNames('laptop');
    const event = testEvent({ outcome: 'success' });
    for (let i = 0; i <= MAX_SEEN_NAMES; i += 1) names.add({ ...event, user: `made-up-${i}` });
    expect([...names].filter(({ kind }) => kind === 'user')).toHaveLength(MAX_SEEN_NAMES);
  });
});
