/**
 * The log of the OpenSSH of a Windows (S83, ARCHITECTURE §4.4). The lines of the first tests are
 * the ones that a Windows wrote while somebody gave it wrong passwords, for an account that is
 * there and for one that is not (`scripts/captures/README.md`).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { FieldValue, LogSource, NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { logsourcesFor, sourcesFor } from '../../src/db/logsources.js';
import { createParserRegistry } from '../../src/parsers/index.js';

type Event = Omit<NormalizedEvent, 'id' | 'ingestedAt'>;

function read(line: string, source: 'windows_event' | 'linux_auth' = 'windows_event'): Event {
  const parsed = createParserRegistry()
    .get(source)
    ?.parse(line, {
      source,
      host: 'host01',
      receivedAt: new Date('2026-12-29T07:00:00Z'),
      timezone: 'UTC',
    });
  if (!parsed?.ok) throw new Error(`not read: ${line.slice(0, 160)}`);
  return parsed.event;
}

const recorded = readFileSync(
  join(import.meta.dirname, 'recorded/windows-openssh-tried.ndjson'),
  'utf8',
)
  .trimEnd()
  .split('\n')
  .map((line) => read(line));

interface Said {
  payload: string;
  process?: string;
  channel?: string;
  provider?: string;
}
const said = ({
  payload,
  process = 'sshd',
  channel = 'OpenSSH/Operational',
  provider = 'OpenSSH',
}: Said) => ({
  Event: {
    System: {
      Provider: { '#attributes': { Name: provider } },
      EventID: 4,
      Level: 4,
      Channel: channel,
      Computer: 'srv-0007',
      TimeCreated: { '#attributes': { SystemTime: '2026-12-29T07:00:00.1234567Z' } },
    },
    EventData: { process, payload },
  },
});
const event = (what: Said) => read(JSON.stringify(said(what)));

const OPENSSH: LogSource = { product: 'windows', service: 'openssh' };
const SSHD: LogSource = { product: 'linux', service: 'sshd' };

describe('what the OpenSSH of a Windows writes', () => {
  it('says who tried, from where and whether the account is there', () => {
    const told = recorded.map(
      ({ action, outcome, user, srcIp, srcPort, fields }) =>
        `${action} ${outcome} ${user} ${srcIp}:${srcPort} ${String(fields['ssh.invalid_user'])}`,
    );
    const failed = (who: string) => Array.from({ length: 5 }, () => `ssh_login failure ${who}`);
    expect(told).toEqual([
      'ssh_invalid_user failure user01 10.10.0.1:60096 true',
      ...failed('user01 10.10.0.1:60096 true'),
      'ssh_disconnect failure user01 10.10.0.1:60096 true',
      'ssh_preauth_close unknown user02 10.10.0.1:56589 false',
      ...failed('user02 10.10.0.1:56605 false'),
      'ssh_disconnect failure user02 10.10.0.1:56605 false',
    ]);
  });

  it('is for the rules of the OpenSSH of Linux, and is still of a Windows', () => {
    for (const { logsources, host, category, source, action, fields } of recorded) {
      expect(logsources).toEqual([OPENSSH, SSHD]);
      expect(host).toBe('host01.corp01.example');
      expect(['authentication', 'session']).toContain(category);
      expect(fields).toMatchObject({
        EventID: 4,
        Channel: 'OpenSSH/Operational',
        Provider_Name: 'OpenSSH',
        'process.name': 'sshd',
      });
      // What the database rebuilds when the event is read back.
      expect(logsourcesFor(source, action, fields)).toEqual(logsources);
    }
  });

  it('is read as the same line of a Linux is', () => {
    const payload =
      'Accepted publickey for maria from 203.0.113.45 port 50122 ssh2: ED25519 SHA256:x';
    const { action, outcome, category, user, srcIp, srcPort, fields } = event({ payload });
    const linux = read(`Dec 29 07:00:00 srv-0007 sshd[812]: ${payload}`, 'linux_auth');
    expect({ action, outcome, category, user, srcIp, srcPort }).toEqual({
      action: linux.action,
      outcome: linux.outcome,
      category: linux.category,
      user: linux.user,
      srcIp: linux.srcIp,
      srcPort: linux.srcPort,
    });
    expect(fields).toMatchObject({ 'ssh.method': 'publickey', 'ssh.invalid_user': false });
  });

  // OpenSSH writes each `\` twice in its log. One alone begins what stands for a letter.
  it.each([
    [String.raw`andes\\maria`, 'maria', 'andes'],
    [String.raw`andes\\mu\303\261oz`, String.raw`mu\303\261oz`, 'andes'],
    [String.raw`mu\303\261oz`, String.raw`mu\303\261oz`, undefined],
    ['muñoz', 'muñoz', undefined],
    ['maria@andes.example', 'maria@andes.example', undefined],
    ['maria', 'maria', undefined],
    [String.raw`\\maria`, String.raw`\\maria`, undefined],
    ['andes\\\\', 'andes\\\\', undefined],
  ])('takes the domain out of %s', (typed, user, domain) => {
    const { user: who, fields } = event({
      payload: `Failed password for ${typed} from 203.0.113.45 port 50122 ssh2`,
    });
    expect(who).toBe(user);
    expect(fields['user.domain']).toBe(domain);
  });

  it('is the same from Fluent Bit and from Winlogbeat', () => {
    const payload = 'Failed password for maria from 203.0.113.45 port 50122 ssh2';
    const fluentBit = {
      ProviderName: 'OpenSSH',
      ProviderGuid: '{C4B57D35-0636-4BC3-A262-370F249F9802}',
      Qualifiers: '',
      EventID: 4,
      Level: 4,
      Keywords: '0x4000000000000000',
      TimeCreated: '2026-12-29 02:00:00 -0500',
      EventRecordID: 23,
      Channel: 'OpenSSH/Operational',
      Computer: 'srv-0007',
      Message: `sshd: ${payload}`,
      EventData: { process: 'sshd', payload },
    };
    const winlogbeat = {
      '@timestamp': '2026-12-29T07:00:00.123Z',
      winlog: {
        event_id: '4',
        channel: 'OpenSSH/Operational',
        provider_name: 'OpenSSH',
        computer_name: 'srv-0007',
        event_data: { process: 'sshd', payload },
      },
    };
    const nested = event({ payload });
    for (const line of [fluentBit, winlogbeat]) {
      expect(read(JSON.stringify(line))).toMatchObject({
        action: 'ssh_login',
        outcome: 'failure',
        user: 'maria',
        srcIp: '203.0.113.45',
        srcPort: 50122,
        host: 'srv-0007',
        logsources: nested.logsources,
      });
    }
  });

  it('has its errors in another log of it, which no rule of Sigma names', () => {
    const { action, user, srcIp, logsources } = event({
      channel: 'OpenSSH/Admin',
      payload:
        'error: maximum authentication attempts exceeded for maria from 203.0.113.45 port 50122 ssh2 [preauth]',
    });
    expect({ action, user, srcIp }).toEqual({
      action: 'ssh_max_auth_exceeded',
      user: 'maria',
      srcIp: '203.0.113.45',
    });
    expect(logsources).toEqual([SSHD]);
  });

  it.each(['sshd-session', 'sshd-auth', 'SSHD'])('is of the server when %s says it', (process) => {
    const payload = 'Failed password for maria from 203.0.113.45 port 50122 ssh2';
    expect(event({ process, payload })).toMatchObject({
      action: 'ssh_login',
      logsources: [OPENSSH, SSHD],
    });
  });

  // A program that whoever comes in can run writes in that log too.
  it.each(['sftp-server', 'ssh-agent', 'constructor', '', 'sshd '.repeat(3)])(
    'is not of the server when %j says it',
    (process) => {
      const payload = 'Failed password for maria from 203.0.113.45 port 50122 ssh2';
      const { action, user, srcIp, logsources } = event({ process, payload });
      expect({ action, user, srcIp, logsources }).toEqual({
        action: 'other',
        user: undefined,
        srcIp: undefined,
        logsources: [OPENSSH],
      });
    },
  );

  it('is any event when what it says is none of the ones that are read', () => {
    const { action, outcome, category, logsources, fields } = event({
      payload: 'Server listening on 0.0.0.0 port 22.',
    });
    expect({ action, outcome, category }).toEqual({
      action: 'other',
      outcome: 'unknown',
      category: 'other',
    });
    expect(logsources).toEqual([OPENSSH, SSHD]);
    expect(fields.payload).toBe('Server listening on 0.0.0.0 port 22.');
  });

  it('is only what its provider or its log say, and never what the data of another says', () => {
    const payload = 'Accepted password for maria from 203.0.113.45 port 50122 ssh2';
    const other = event({ payload, channel: 'Application', provider: 'SomeProgram' });
    expect(other.action).toBe('other');
    expect(other.user).toBeUndefined();
    expect(other.logsources).toEqual([{ product: 'windows', service: 'application' }]);
  });

  it('takes the last address, the one that sshd itself wrote', () => {
    const { user, srcIp } = event({
      payload:
        'Failed password for invalid user x from 198.51.100.7 port 1 from 203.0.113.45 port 50122 ssh2',
    });
    expect(user).toBe('x from 198.51.100.7 port 1');
    expect(srcIp).toBe('203.0.113.45');
  });
});

describe('where a rule for the OpenSSH of Linux looks', () => {
  it.each<[LogSource, boolean]>([
    [{ product: 'linux', service: 'sshd' }, true],
    [{ product: 'Linux', service: 'SSHD' }, true],
    // It is for any line of a Linux, and that one is for the rules of a Linux.
    [{ product: 'linux' }, true],
    [{ product: 'linux', service: 'auth' }, false],
    [{ product: 'linux', category: 'process_creation' }, false],
    [{ product: 'fortigate' }, false],
  ])('%j: a Windows too, %s', (logsource, expected) => {
    expect(sourcesFor(logsource).includes('windows_event')).toBe(expected);
  });

  it('never leaves out the source of an event that the engine would give it', () => {
    const fields: Record<string, FieldValue> = {
      'event.code': '4',
      'winlog.channel': 'OpenSSH/Operational',
      process: 'sshd',
    };
    for (const { product, service } of logsourcesFor('windows_event', 'ssh_login', fields)) {
      for (const wanted of [{ product, service }, { product }, { service }]) {
        expect(sourcesFor(wanted as LogSource)).toContain('windows_event');
      }
    }
  });
});
