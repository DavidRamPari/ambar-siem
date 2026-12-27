/**
 * Whoever takes a MikroTik (S66, ARCHITECTURE §6.1). The two attacks are the ones that were
 * published, line by line, with documentation addresses: CARNet told in 2018 what WinBox let in,
 * and the owner of a router did in October 2026 what SSH did.
 */
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { createDetector, loadRuleSet } from '../../src/detection/index.js';
import { parseMikrotik } from '../../src/parsers/mikrotik/index.js';
import { repoRoot } from '../../src/paths.js';

const rulesDir = join(repoRoot, 'rules');
const ruleSet = loadRuleSet(rulesDir);
const nameOf = new Map(ruleSet.rules.map(({ meta }) => [meta.id, meta.name ?? meta.id]));

const START = Date.parse('2026-12-07T13:00:00Z');
const OUTSIDE = '198.51.100.7';
const INSIDE = '10.20.0.15';

/** Seconds from the start, and what the router writes. */
type Line = readonly [seconds: number, text: string];

const failed = (seconds: number, user: string, ip = OUTSIDE, how = 'ssh'): Line => [
  seconds,
  `system,error,critical login failure for user ${user} from ${ip} via ${how}`,
];
const loggedIn = (seconds: number, user: string, ip = OUTSIDE, how = 'ssh'): Line => [
  seconds,
  `system,info,account user ${user} logged in from ${ip} via ${how}`,
];
const did = (seconds: number, change: string, by: string, command?: string): Line => [
  seconds,
  `system,info ${change} by ${by}${command === undefined ? '' : ` (${command})`}`,
];

/** The names of the rules that alert, in order. */
function alerting(lines: readonly Line[]): string[] {
  const detector = createDetector({ rulesDir });
  const events = [...lines]
    .sort((a, b) => a[0] - b[0])
    .map(([seconds, text], i) => {
      const at = new Date(START + seconds * 1000);
      const parsed = parseMikrotik(text, {
        source: 'mikrotik',
        host: 'rb-01',
        receivedAt: at,
        timezone: 'UTC',
      });
      if (!parsed.ok) throw new Error(parsed.reason);
      return {
        ...parsed.event,
        id: `01930f6e-8a4b-7c2d-9e1f-${i.toString(16).padStart(12, '0')}`,
        ingestedAt: at.toISOString(),
      };
    });
  const candidates = events.flatMap((one) => detector.process(one));
  const last = events[events.length - 1];
  if (last) candidates.push(...detector.flush(new Date(last.ts)));
  return candidates.map((candidate) => nameOf.get(candidate.rule.id) ?? candidate.rule.id);
}

const FROM_INTERNET = 'centinela-mikrotik-admin-login-from-internet';
const ATTEMPT = 'centinela-mikrotik-ssh-bypass-attempt';
const TAKEN = 'centinela-mikrotik-ssh-bypass';
const WAY_IN = 'centinela-mikrotik-way-in-opened';
const TASK = 'centinela-mikrotik-script-scheduled';
const USER = 'centinela-mikrotik-user-added';
const LOG = 'centinela-mikrotik-log-changed';
const ADMIN = 'centinela-firewall-admin-bruteforce';

/** Each rule once, whichever order they come in. */
const once = (names: readonly string[]) => [...new Set(names)].sort();

describe('the attacks that were published', () => {
  it('the one of 2018, in through WinBox with a password that it had read', () => {
    const lines = [
      failed(0, 'admin', OUTSIDE, 'winbox'),
      loggedIn(1, 'admin', OUTSIDE, 'winbox'),
      did(1, 'socks config changed', 'admin'),
      did(2, 'new script added', 'admin'),
      did(2, 'new script scheduled', 'admin'),
      did(2, 'new script added', 'admin'),
    ];
    expect(alerting(lines)).toEqual([FROM_INTERNET, WAY_IN, TASK]);
  });

  it('the one of 2026, in through SSH without any', () => {
    const by = `ssh:-2@${OUTSIDE}`;
    const lines = [
      failed(0, '-2'),
      did(11, 'log rule added', by, '/system logging add action=disk disabled=yes topics=account'),
      did(12, 'pool P00LTP added', by, '/ip pool add name=P00LTP ranges=10.99.0.2-10.99.0.9'),
      did(14, 'ppp profile <ZPPTP> added', by, '/ppp profile add name=ZPPTP'),
      did(15, 'ppp secret <wtn> added', by, '/ppp secret add name=wtn profile=ZPPTP service=pptp'),
      did(16, 'PPTP Server settings changed', by, '/interface pptp-server server set enabled=yes'),
      did(17, 'nat rule added', by, '/ip firewall nat add action=masquerade chain=srcnat'),
      did(20, 'cloud settings changed', by, '/ip cloud set ddns-enabled=yes'),
    ];
    const names = alerting(lines);
    expect(names[0]).toBe(ATTEMPT);
    expect(once(names)).toEqual([ATTEMPT, TAKEN, LOG, WAY_IN].sort());
  });

  it('and its first one, that left an account to come back', () => {
    const lines = [
      failed(0, '-2'),
      loggedIn(1, '-2'),
      did(2, 'user ops added', `ssh:-2@${OUTSIDE}`),
    ];
    expect(once(alerting(lines))).toEqual([ATTEMPT, FROM_INTERNET, TAKEN, USER].sort());
  });

  it('a router that finds what they left says it when it starts', () => {
    const lines: Line[] = [
      [0, 'system,info router rebooted'],
      [
        9,
        'system,error,critical configuration flagged, check all router configuration for unauthorized changes and update device-mode',
      ],
    ];
    expect(alerting(lines)).toEqual(['centinela-mikrotik-flagged']);
  });

  it('a router that is corrected only has the try', () => {
    expect(once(alerting([failed(0, '-2'), failed(600, '-f')]))).toEqual([ATTEMPT]);
    // Whoever has a name with a dash inside is somebody.
    expect(alerting([failed(0, 'ana-maria'), loggedIn(9, 'ana-maria', INSIDE)])).toEqual([]);
  });
});

describe('the administration', () => {
  it('ten failures from one address are somebody who tries, by whichever way in', () => {
    const tries = (count: number) =>
      Array.from({ length: count }, (_, i) =>
        failed(i * 20, `user${i}`, INSIDE, i % 2 === 0 ? 'winbox' : 'api'),
      );
    expect(alerting(tries(10))).toEqual([ADMIN]);
    expect(alerting(tries(9))).toEqual([]);
    expect(alerting([...tries(10), loggedIn(400, 'admin', INSIDE, 'winbox')])).toEqual([
      ADMIN,
      'centinela-mikrotik-admin-bruteforce-success',
    ]);
    // Somebody else who gets in meanwhile is not that.
    expect(alerting([...tries(10), loggedIn(400, 'admin', '10.20.0.16', 'winbox')])).toEqual([
      ADMIN,
    ]);
  });

  it('a day of whoever looks after the router raises nothing', () => {
    const changes = [
      'filter rule added',
      'filter rule moved',
      'nat rule changed',
      'mangle rule removed',
      'address changed',
      'dhcp lease added',
      'static dns entry added',
      'simple queue changed',
      'device changed',
      'item added',
      'user aaa settings changed',
    ];
    const day = [
      failed(0, 'ana', INSIDE, 'winbox'),
      loggedIn(8, 'ana', INSIDE, 'winbox'),
      ...changes.map((change, i) => did(60 + i * 30, change, `winbox:ana@${INSIDE}`)),
      loggedIn(900, 'ana', '100.71.2.3', 'ssh'),
      [990, 'system,info,account user admin logged in via local'] as const,
      [999, 'system,info router rebooted'] as const,
    ];
    expect(alerting(day)).toEqual([]);
  });

  it('nor does connecting the router to Ámbar, as the page says', () => {
    const by = `winbox:ana@${INSIDE}`;
    expect(
      alerting([
        did(0, 'log action added', by, '/system logging action add name=ambar target=remote'),
        did(1, 'log rule added', by, '/system logging add action=ambar topics=info'),
        did(2, 'log rule added', by, '/system logging add action=ambar topics=critical'),
      ]),
    ).toEqual([]);
    // Taking it out does, which is the last thing that arrives.
    expect(alerting([did(0, 'log rule removed', by)])).toEqual([LOG]);
  });

  it('who gives an account, a task or the VPN is said', () => {
    const by = `winbox:ana@${INSIDE}`;
    expect(alerting([did(0, 'user luis added', by)])).toEqual([USER]);
    expect(alerting([did(0, 'changed scheduled script settings', by)])).toEqual([TASK]);
    expect(alerting([did(0, 'script removed from scheduler', by)])).toEqual([]);
    expect(alerting([did(0, 'dns changed', by)])).toEqual(['centinela-mikrotik-dns-changed']);
    for (const [change, command] of [
      ['ppp secret <luis> added', undefined],
      ['L2TP Server settings changed', undefined],
      ['l2tp-client changed', '/interface l2tp-client add connect-to=203.0.113.9 name=lvpn'],
      ['settings changed', '/ip socks set enabled=yes port=5678'],
    ] as const) {
      expect(alerting([did(0, change, by, command)]), change).toEqual([WAY_IN]);
    }
    expect(alerting([did(0, 'ppp secret <luis> removed', by)])).toEqual([]);
    // Turning one off is what somebody does when they find it.
    expect(
      alerting([did(0, 'socks config changed', by, '/ip socks set enabled=no port=1080')]),
    ).toEqual([]);
  });
});

describe('the VPN', () => {
  const vpnFailed = (seconds: number, user: string, tunnel = 'l2tp'): Line => [
    seconds,
    `${tunnel},ppp,error <${2_000 + seconds}>: user ${user} authentication failed`,
  ];
  const vpnUp = (seconds: number, user: string, ip = OUTSIDE): Line => [
    seconds,
    `l2tp,ppp,info,account ${user} logged in, 10.99.0.5 from ${ip}`,
  ];

  it('one account that fails ten times is somebody who guesses it', () => {
    const tries = (count: number) =>
      Array.from({ length: count }, (_, i) => vpnFailed(i * 100, 'ana'));
    expect(alerting(tries(10))).toEqual(['centinela-vpn-bruteforce']);
    expect(alerting(tries(9))).toEqual([]);
    expect(alerting([...tries(10), vpnUp(1_800, 'ana')])).toEqual([
      'centinela-vpn-bruteforce',
      'centinela-mikrotik-vpn-bruteforce-success',
    ]);
    expect(alerting([...tries(10), vpnUp(1_800, 'luis')])).toEqual(['centinela-vpn-bruteforce']);
  });

  it('twenty names in an hour are machines that try them, though it says no address', () => {
    const tries = (count: number) =>
      Array.from({ length: count }, (_, i) => vpnFailed(i * 120, `user${i}`, 'pptp'));
    expect(alerting(tries(20))).toEqual(['centinela-vpn-password-spraying-distributed']);
    expect(alerting(tries(19))).toEqual([]);
  });

  it('the lines of the customers of a provider are not a VPN', () => {
    const day = Array.from({ length: 300 }, (_, i): Line[] => [
      [i, `pppoe,ppp,error <${i}>: user casa-${i % 30} authentication failed`],
      [i + 0.5, `pppoe,ppp,info,account casa-${i} logged in, 100.64.${i >> 8}.${i % 256}`],
    ]).flat();
    expect(alerting(day)).toEqual([]);
  });
});
