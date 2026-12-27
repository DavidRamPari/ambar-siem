/**
 * Centinela's Windows Security rules (S13) on hand-built Security log events through the
 * `windows_event` parser and the detector: the sign-in family that mirrors SSH's, the
 * cleared log and the account added to the local Administrators group.
 */
import { join } from 'node:path';
import type { NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createDetector, loadRuleSet } from '../../src/detection/index.js';
import { windowsEventParser } from '../../src/parsers/windows/index.js';
import { repoRoot } from '../../src/paths.js';

const rulesDir = join(repoRoot, 'rules');
const RECEIVED_AT = new Date('2026-10-26T00:00:00Z');
const START = Date.parse('2026-10-22T02:00:00Z');

/** The audit result in the keywords of an event. */
const SUCCESS = '0x8020000000000000';
const FAILURE = '0x8010000000000000';

const ruleSet = loadRuleSet(rulesDir);
const nameOf = new Map(ruleSet.rules.map(({ meta }) => [meta.id, meta.name ?? meta.id]));

function securityLine(
  eventId: number,
  atMs: number,
  data: Record<string, string>,
  options: { provider?: string; computer?: string; userData?: boolean; keywords?: string } = {},
): string {
  const body = options.userData ? { UserData: { LogFileCleared: data } } : { EventData: data };
  return JSON.stringify({
    Event: {
      System: {
        Provider: {
          '#attributes': { Name: options.provider ?? 'Microsoft-Windows-Security-Auditing' },
        },
        EventID: eventId,
        Keywords: options.keywords ?? (eventId === 4625 ? FAILURE : SUCCESS),
        TimeCreated: { '#attributes': { SystemTime: new Date(atMs).toISOString() } },
        Channel: 'Security',
        Computer: options.computer ?? 'ws-0187',
      },
      ...body,
    },
  });
}

const logon = (eventId: 4624 | 4625, atMs: number, ip: string, user = 'administrador') =>
  securityLine(eventId, atMs, {
    TargetUserSid: 'S-1-0-0',
    TargetUserName: user,
    TargetDomainName: 'WS-0187',
    LogonType: ip === '-' ? '2' : '3',
    IpAddress: ip,
    IpPort: ip === '-' ? '-' : '50123',
    ...(eventId === 4625 ? { Status: '0xc000006d', SubStatus: '0xc000006a' } : {}),
  });

/** Rule names that alert on the lines (building blocks never do), in order. */
function alerting(lines: readonly string[]): string[] {
  const detector = createDetector({ rulesDir });
  const events: NormalizedEvent[] = lines.map((line, i) => {
    const parsed = windowsEventParser.parse(line, {
      source: 'windows_event',
      host: 'unknown',
      receivedAt: RECEIVED_AT,
      timezone: 'UTC',
    });
    if (!parsed.ok) throw new Error(`rejected: ${parsed.reason}`);
    return {
      ...parsed.event,
      id: `01930f6e-8a4b-7c2d-9e1f-${i.toString(16).padStart(12, '0')}`,
      ingestedAt: RECEIVED_AT.toISOString(),
    };
  });
  const candidates = events.flatMap((event) => detector.process(event));
  const last = events[events.length - 1];
  if (last) candidates.push(...detector.flush(new Date(last.ts)));
  return candidates.map((c) => nameOf.get(c.rule.id) ?? c.rule.id);
}

const failures = (count: number, ip: string, everyMs = 5_000) =>
  Array.from({ length: count }, (_, i) => logon(4625, START + i * everyMs, ip));

describe('Windows sign-in family', () => {
  it('ten failures from one address against one host within five minutes are a brute force', () => {
    expect(alerting(failures(10, '198.51.100.77'))).toContain('centinela-win-bruteforce');
    expect(alerting(failures(9, '198.51.100.77'))).not.toContain('centinela-win-bruteforce');
    // Spread over more than five minutes, they are not.
    expect(alerting(failures(10, '198.51.100.77', 40_000))).not.toContain(
      'centinela-win-bruteforce',
    );
  });

  it('a success from that address afterwards is a compromised account', () => {
    const lines = [...failures(12, '198.51.100.77'), logon(4624, START + 90_000, '198.51.100.77')];
    const fired = alerting(lines);
    expect(fired).toContain('centinela-win-bruteforce');
    expect(fired).toContain('centinela-win-bruteforce-success');
  });

  it('neither a connection without a user nor a machine by itself is somebody who got in (S62)', () => {
    const ip = '10.20.10.87';
    const enters = (user: string, sid: string) =>
      alerting([
        ...failures(12, ip),
        securityLine(4624, START + 90_000, {
          TargetUserSid: sid,
          TargetUserName: user,
          LogonType: '3',
          IpAddress: ip,
          IpPort: '50123',
        }),
      ]);
    const success = 'centinela-win-bruteforce-success';
    // Some tools that try passwords over SMB begin with one of these, whatever Windows calls it.
    expect(enters('ANONYMOUS LOGON', 'S-1-5-7')).not.toContain(success);
    expect(enters('INICIO DE SESIÓN ANÓNIMO', 'S-1-5-7')).not.toContain(success);
    const domain = 'S-1-5-21-1004336348-1177238915-682003330';
    expect(enters('WS-0187$', `${domain}-1602`)).not.toContain(success);
    expect(enters('soporte', `${domain}-1108`)).toContain(success);
  });

  it('typos and successes without a brute force alert on nothing of the family', () => {
    const lines = [
      logon(4625, START, '10.20.10.87'),
      logon(4625, START + 4_000, '10.20.10.87'),
      logon(4624, START + 9_000, '10.20.10.87'),
    ];
    const fired = alerting(lines);
    expect(fired.filter((name) => name.startsWith('centinela-win-'))).toEqual([]);
  });

  it('many accounts from one address, slowly and on any host, are a spraying (S62, S63)', () => {
    const spraying = 'centinela-win-password-spraying';
    const tries = (count: number, everyMs: number, ip = '10.20.10.87') =>
      Array.from({ length: count }, (_, i) =>
        logon(4625, START + i * everyMs, ip, `persona${i + 1}`),
      );
    // One a minute: the ten in five minutes of a brute force never come.
    expect(alerting(tries(5, 60_000))).toEqual([spraying]);
    expect(alerting(tries(4, 60_000))).toEqual([]);
    expect(alerting(tries(9, 80_000))).toEqual([]);
    // Neither one user many times, nor what has no address.
    expect(alerting(failures(30, '10.20.10.87', 15_000))).not.toContain(spraying);
    expect(alerting(tries(30, 5_000, '-'))).not.toContain(spraying);
  });

  it('failures at the console carry no address and never add up', () => {
    expect(alerting(failures(30, '-'))).not.toContain('centinela-win-bruteforce');
  });

  it('failures against two hosts do not add up', () => {
    const lines = Array.from({ length: 10 }, (_, i) =>
      securityLine(
        4625,
        START + i * 5_000,
        {
          TargetUserName: 'administrador',
          IpAddress: '198.51.100.77',
          IpPort: '50123',
          LogonType: '3',
        },
        { computer: i % 2 === 0 ? 'ws-0187' : 'ws-0142' },
      ),
    );
    expect(alerting(lines)).not.toContain('centinela-win-bruteforce');
  });
});

describe('the accounts of a domain, as its controller sees them (S63)', () => {
  const SPRAYING = 'centinela-win-password-spraying';
  const NO_ADDRESS = 'centinela-win-password-spraying-no-address';
  const BRUTE_FORCE = 'centinela-win-kerberos-bruteforce';
  const GOT_IN = 'centinela-win-kerberos-bruteforce-success';
  const DC = { computer: 'dc-01.andes.example' };
  const FROM = '10.20.10.87';

  /** Event 4768, or 4771 when the password is wrong, as a controller writes them. */
  const ticket = (atMs: number, user: string, status: string, ip = FROM) =>
    securityLine(
      status === '0x18' ? 4771 : 4768,
      atMs,
      {
        TargetUserName: user,
        TargetSid: 'S-1-0-0',
        ServiceName: 'krbtgt/ANDES.EXAMPLE',
        TicketOptions: '0x40810010',
        Status: status,
        PreAuthType: '2',
        IpAddress: `::ffff:${ip}`,
        IpPort: '55967',
      },
      { ...DC, keywords: status === '0x0' ? SUCCESS : FAILURE },
    );
  /** Event 4776. */
  const checked = (atMs: number, user: string, workstation = 'WS-0142', status = '0xc000006a') =>
    securityLine(
      4776,
      atMs,
      {
        PackageName: 'MICROSOFT_AUTHENTICATION_PACKAGE_V1_0',
        TargetUserName: user,
        Workstation: workstation,
        Status: status,
      },
      { ...DC, keywords: FAILURE },
    );
  const people = (count: number, line: (atMs: number, user: string, i: number) => string) =>
    Array.from({ length: count }, (_, i) => line(START + i * 5_000, `persona${i + 1}`, i));

  it('five accounts tried by Kerberos from one address, whatever was wrong with each one', () => {
    const codes = ['0x18', '0x6', '0x12'];
    const tries = (count: number) =>
      people(count, (at, user, i) => ticket(at, user, codes[i % codes.length] ?? ''));
    expect(alerting(tries(5))).toEqual([SPRAYING]);
    expect(alerting(tries(4))).toEqual([]);
  });

  it('are the same spraying as the ones that failed on a server, from the same address', () => {
    const half = people(5, (at, user, i) =>
      i % 2 === 0 ? ticket(at, user, '0x18') : logon(4625, at, FROM, user),
    );
    expect(alerting(half)).toEqual([SPRAYING]);
  });

  it('takes neither machines nor a password that was right and is old', () => {
    expect(alerting(people(30, (at, user) => ticket(at, `${user}$`, '0x18')))).toEqual([]);
    expect(alerting(people(30, (at, user) => ticket(at, user, '0x17')))).toEqual([]);
    expect(alerting(people(30, (at, user) => checked(at, `${user}$`)))).toEqual([]);
    expect(alerting(people(30, (at, user) => checked(at, user, 'WS-0142', '0xc0000071')))).toEqual(
      [],
    );
  });

  it('five accounts checked by NTLM have no address, and the machine can give any name', () => {
    expect(alerting(people(5, (at, user) => checked(at, user)))).toEqual([NO_ADDRESS]);
    expect(alerting(people(5, (at, user) => checked(at, user, '')))).toEqual([NO_ADDRESS]);
    expect(alerting(people(5, (at, user, i) => checked(at, user, `PC-${i}`)))).toEqual([
      NO_ADDRESS,
    ]);
    expect(alerting(people(4, (at, user) => checked(at, user)))).toEqual([]);
  });

  it('five accounts that a program of the machine tries leave no address either', () => {
    expect(alerting(people(5, (at, user) => logon(4625, at, '-', user)))).toEqual([NO_ADDRESS]);
    // Or the one that every machine calls itself by.
    for (const itself of ['127.0.0.1', '::1']) {
      expect(alerting(people(5, (at, user) => logon(4625, at, itself, user)))).toEqual([
        NO_ADDRESS,
      ]);
    }
    // With an address it is the other alert, and only that one.
    expect(alerting(people(5, (at, user) => logon(4625, at, FROM, user)))).toEqual([SPRAYING]);
  });

  it('people who mistype when the day begins, each one at their machine, are nobody', () => {
    const morning = (ip: string) =>
      people(30, (at, user, i) =>
        securityLine(
          4625,
          at,
          { TargetUserName: user, LogonType: '2', IpAddress: ip, IpPort: '0' },
          { computer: `ws-${i}.andes.example` },
        ),
      );
    expect(alerting(morning('127.0.0.1'))).toEqual([]);
    expect(alerting(morning('-'))).toEqual([]);
  });

  it('sees the ones of two public captures, which tried seven accounts and nine', () => {
    // PurpleSharp on a workstation, all of them in one second: the workstation and the controller
    // write it, and none of the two has an address.
    const onBoth = people(7, (_at, user) => logon(4625, START, '-', user)).concat(
      people(7, (_at, user) => checked(START + 100, user, 'WS-0187')),
    );
    expect(alerting(onBoth)).toEqual([NO_ADDRESS, NO_ADDRESS]);
    // By Kerberos, in twenty milliseconds, and the tenth account gets in.
    const byKerberos = [
      ...people(9, (_at, user, i) => ticket(START, user, i < 7 ? '0x6' : '0x18')),
      ticket(START + 20, 'persona10', '0x0'),
    ];
    expect(alerting(byKerberos)).toEqual([SPRAYING]);
  });

  it('twenty tries at one account by Kerberos are a brute force, and then it gets in', () => {
    const tries = (count: number, ip = FROM) =>
      Array.from({ length: count }, (_, i) => ticket(START + i * 5_000, 'soporte', '0x18', ip));
    expect(alerting(tries(19))).toEqual([]);
    expect(alerting(tries(20))).toEqual([BRUTE_FORCE]);
    const after = START + 200_000;
    expect(alerting([...tries(20), ticket(after, 'soporte', '0x0')])).toEqual([
      BRUTE_FORCE,
      GOT_IN,
    ]);
    // The account is the same however it is written, and whoever tries it writes it.
    const written = ['soporte', 'SOPORTE', 'Soporte', 'soportE'];
    const varied = Array.from({ length: 20 }, (_, i) =>
      ticket(START + i * 5_000, written[i % 4] ?? '', '0x18'),
    );
    expect(alerting([...varied, ticket(after, 'Soporte', '0x0')])).toEqual([BRUTE_FORCE, GOT_IN]);
    // Whoever works on the machine that something tries from, and whoever has the account.
    expect(alerting([...tries(20), ticket(after, 'ana.torres', '0x0')])).toEqual([BRUTE_FORCE]);
    expect(alerting([...tries(20), ticket(after, 'soporte', '0x0', '10.20.10.5')])).toEqual([
      BRUTE_FORCE,
    ]);
  });
});

describe('Windows rules that alert on their own', () => {
  it('the Security log cleared (1102 from the event log service)', () => {
    const cleared = securityLine(
      1102,
      START,
      {
        SubjectUserSid: 'S-1-5-21-1-2-3-1105',
        SubjectUserName: 'j.mamani',
        SubjectDomainName: 'ANDES',
        SubjectLogonId: '0x5d3a1',
      },
      { provider: 'Microsoft-Windows-Eventlog', userData: true },
    );
    expect(alerting([cleared])).toContain('centinela-win-audit-log-cleared');
    // The same event ID from another provider is not the cleared log.
    const other = securityLine(
      1102,
      START,
      { SubjectUserName: 'j.mamani' },
      { provider: 'Someone' },
    );
    expect(alerting([other])).not.toContain('centinela-win-audit-log-cleared');
  });

  const added = (group: string, sid: string) =>
    securityLine(4732, START, {
      MemberName: '-',
      MemberSid: 'S-1-5-21-9-9-9-1013',
      TargetUserName: group,
      TargetDomainName: 'Builtin',
      TargetSid: sid,
      SubjectUserName: 'j.mamani',
      SubjectDomainName: 'ANDES',
      SubjectLogonId: '0x5d3a1',
    });

  it.each([
    ['Administrators', 'S-1-5-32-544', true],
    // Spanish Windows names the group differently; the SID is the same.
    ['Administradores', 'S-1-5-32-544', true],
    ['Remote Desktop Users', 'S-1-5-32-555', false],
  ])('an account added to %s (%s)', (group, sid, expected) => {
    expect(
      alerting([added(group, sid)]).includes('centinela-win-local-admin-group-member-added'),
    ).toBe(expected);
  });
});
