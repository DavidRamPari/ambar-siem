/**
 * Whoever comes in by the firewall (S64, ARCHITECTURE §6.1): the rules of the VPN and of the
 * administration of a FortiGate, on lines of the form that FortiOS documents, with devices,
 * people and addresses that do not exist.
 */
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { createDetector, loadRuleSet } from '../../src/detection/index.js';
import { IndicatorFilter } from '../../src/indicators/filter.js';
import { createIndicatorMatcher } from '../../src/indicators/matcher.js';
import { parseFortigate } from '../../src/parsers/fortigate/index.js';
import { repoRoot } from '../../src/paths.js';

const rulesDir = join(repoRoot, 'rules');
const ruleSet = loadRuleSet(rulesDir);
const nameOf = new Map(ruleSet.rules.map(({ meta }) => [meta.id, meta.name ?? meta.id]));

const START = Date.parse('2026-12-07T13:00:00Z');
const OUTSIDE = '203.0.113.77';

/** Seconds from the start, and the rest of the message. */
type Line = readonly [seconds: number, pairs: string, host?: string];

const event = (id: string, subtype: string, pairs: string) =>
  `logid="${id}" type="event" subtype="${subtype}" vd="root" ${pairs}`;

const vpnFailed = (seconds: number, user: string, ip = OUTSIDE): Line => [
  seconds,
  event(
    '0101039426',
    'vpn',
    `logdesc="SSL VPN login fail" action="ssl-login-fail" tunneltype="ssl-web" tunnelid=0 remip=${ip} user="${user}" group="N/A" reason="sslvpn_login_permission_denied" msg="SSL user failed to logged in"`,
  ),
];
const vpnUp = (seconds: number, user: string, ip = OUTSIDE): Line => [
  seconds,
  event(
    '0101039947',
    'vpn',
    `logdesc="SSL VPN tunnel up" action="tunnel-up" tunneltype="ssl-tunnel" tunnelid=856124655 remip=${ip} tunnelip=10.212.134.200 user="${user}" group="vpn" reason="tunnel established" msg="SSL tunnel established"`,
  ),
];
const admin = (seconds: number, status: 'success' | 'failed', ip: string, how = 'https'): Line => [
  seconds,
  event(
    status === 'success' ? '0100032001' : '0100032002',
    'system',
    `logdesc="Admin login ${status}" user="admin" ui="${how}(${ip})" method="${how}" srcip=${ip} dstip=192.0.2.10 action="login" status="${status}" msg="Administrator admin login ${status}"`,
  ),
];
const blocked = (seconds: number, ip: string): Line => [
  seconds,
  event(
    '0100032021',
    'system',
    `logdesc="Admin login disabled" ui="${ip}" action="login" status="failed" reason="exceed_limit" msg="Login disabled from IP ${ip} for 60 seconds because of 3 bad attempts"`,
  ),
];

/** The names of the rules that alert, in order. */
function alerting(lines: readonly Line[]): string[] {
  const detector = createDetector({ rulesDir });
  const events = [...lines]
    .sort((a, b) => a[0] - b[0])
    .map(([seconds, pairs, host = 'fw-01'], i) => {
      const at = new Date(START + seconds * 1000);
      const parsed = parseFortigate(
        `<189>date=2026-12-07 time=08:00:00 devname="${host}" devid="FGT60FTK00000001" eventtime=${at.getTime()}000000 tz="-0500" ${pairs}`,
        { source: 'fortigate', host, receivedAt: at, timezone: 'UTC' },
      );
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

const SPRAYING = 'centinela-vpn-password-spraying';
const FROM_EVERYWHERE = 'centinela-vpn-password-spraying-distributed';
const ONE_ACCOUNT = 'centinela-vpn-bruteforce';
const ADMIN = 'centinela-firewall-admin-bruteforce';
const FROM_INTERNET = 'centinela-fortigate-admin-login-from-internet';

/** Two tries, and a minute in which the FortiGate does not take more from that address. */
const atItsPace = (i: number) => Math.floor(i / 2) * 60 + (i % 2) * 5;
/** Three tries, for the administrators. */
const adminPace = (i: number) => Math.floor(i / 3) * 60 + (i % 3) * 5;

describe('the VPN', () => {
  it('five accounts from one address are somebody who tries them, at the pace that it is let', () => {
    const tries = (count: number, pace: (i: number) => number = atItsPace) =>
      Array.from({ length: count }, (_, i) => vpnFailed(pace(i), `user${i}`));
    expect(alerting(tries(5))).toEqual([SPRAYING]);
    expect(alerting(tries(4))).toEqual([]);
    // With ten minutes of block for every two failures, and with an hour.
    expect(alerting(tries(5, (i) => Math.floor(i / 2) * 600))).toEqual([SPRAYING]);
    expect(alerting(tries(5, (i) => Math.floor(i / 2) * 3600))).toEqual([]);
  });

  it('and whoever gets in after it, from that address, has a password', () => {
    const tries = Array.from({ length: 5 }, (_, i) => vpnFailed(atItsPace(i), `user${i}`));
    expect(alerting([...tries, vpnUp(900, 'user9')])).toEqual([
      SPRAYING,
      'centinela-vpn-password-spraying-success',
    ]);
    // Somebody of the organization who connects from their home meanwhile is not that.
    expect(alerting([...tries, vpnUp(900, 'ana', '198.51.100.20')])).toEqual([SPRAYING]);
  });

  it('twenty accounts from as many addresses are many machines that try them', () => {
    const tries = (count: number) =>
      Array.from({ length: count }, (_, i) => vpnFailed(i * 120, `user${i}`, `203.0.113.${i + 1}`));
    expect(alerting(tries(20))).toEqual([FROM_EVERYWHERE]);
    expect(alerting(tries(19))).toEqual([]);
    // The ones of each firewall apart.
    const two = tries(30).map(([seconds, pairs], i): Line => [
      seconds,
      pairs,
      i % 2 === 0 ? 'fw-01' : 'fw-02',
    ]);
    expect(alerting(two)).toEqual([]);
  });

  it('one account that fails ten times is somebody who guesses it, from wherever', () => {
    const tries = (count: number) =>
      Array.from({ length: count }, (_, i) =>
        vpnFailed(i * 100, i % 2 === 0 ? 'ana' : 'ANA', `203.0.113.${i + 1}`),
      );
    expect(alerting(tries(10))).toEqual([ONE_ACCOUNT]);
    expect(alerting(tries(9))).toEqual([]);
    expect(alerting([...tries(10), vpnUp(1_800, 'ana', '198.51.100.20')])).toEqual([
      ONE_ACCOUNT,
      'centinela-vpn-bruteforce-success',
    ]);
    // Somebody else who gets in is not that account.
    expect(alerting([...tries(10), vpnUp(1_800, 'luis', '198.51.100.20')])).toEqual([ONE_ACCOUNT]);
  });

  it('IPsec counts the same, by who asks and not by what the other end calls itself', () => {
    const failed = (i: number): Line => [
      i * 30,
      event(
        '0101037121',
        'vpn',
        `logdesc="Negotiate IPsec phase 1" action="negotiate" remip=${OUTSIDE} user="vpn-users" xauthuser="user${i}" vpntunnel="remotos" status="failure" result="N/A"`,
      ),
    ];
    const tries = Array.from({ length: 5 }, (_, i) => failed(i));
    expect(alerting(tries)).toEqual([SPRAYING]);
    const up: Line = [
      600,
      event(
        '0101037138',
        'vpn',
        `logdesc="IPsec connection status changed" action="tunnel-up" remip=${OUTSIDE} user="${OUTSIDE}" eapuser="user3" vpntunnel="remotos_0" tunneltype="ipsec"`,
      ),
    ];
    expect(alerting([...tries, up])).toEqual([SPRAYING, 'centinela-vpn-password-spraying-success']);
  });

  it('a morning of an office that works from home raises nothing', () => {
    const people = Array.from({ length: 19 }, (_, i) => `user${i}`);
    const morning = people.flatMap((user, i) => {
      const home = `198.51.100.${i + 1}`;
      // One in three mistypes twice before getting in.
      const typos =
        i % 3 === 0 ? [vpnFailed(i * 40, user, home), vpnFailed(i * 40 + 9, user, home)] : [];
      return [...typos, vpnUp(i * 40 + 80, user, home)];
    });
    expect(alerting(morning)).toEqual([]);
  });

  it('two offices whose tunnel goes up and down all day raise nothing', () => {
    const tunnel = (i: number): Line => [
      i * 60,
      event(
        '0101037138',
        'vpn',
        `action="tunnel-${i % 2 === 0 ? 'up' : 'down'}" remip=198.51.100.9 user="198.51.100.9" xauthuser="N/A" vpntunnel="norte" tunneltype="ipsec"`,
      ),
    ];
    const asks = (i: number): Line => [
      i * 60 + 30,
      event(
        '0101037124',
        'vpn',
        `action="negotiate" remip=203.0.113.${i + 1} user="N/A" xauthuser="N/A" vpntunnel="N/A" status="negotiate_error" reason="peer SA proposal not match local policy"`,
      ),
    ];
    const day = Array.from({ length: 60 }, (_, i) => [tunnel(i), asks(i)]).flat();
    expect(alerting(day)).toEqual([]);
  });
});

describe('the administration', () => {
  it('ten failures from one address are somebody who tries, at the pace that it is let', () => {
    const tries = (count: number) =>
      Array.from({ length: count }, (_, i) => admin(adminPace(i), 'failed', OUTSIDE));
    expect(alerting(tries(10))).toEqual([ADMIN]);
    expect(alerting(tries(9))).toEqual([]);
    // Three passwords in one connection of SSH leave a failure and a block, and nothing else.
    const bySsh = Array.from({ length: 5 }, (_, i) => [
      admin(i * 75, 'failed', OUTSIDE, 'ssh'),
      blocked(i * 75 + 10, OUTSIDE),
    ]).flat();
    expect(alerting(bySsh)).toEqual([ADMIN]);
  });

  it('and whoever gets in after them is very likely the same one', () => {
    const tries = Array.from({ length: 10 }, (_, i) => admin(adminPace(i), 'failed', '10.20.0.99'));
    expect(alerting([...tries, admin(600, 'success', '10.20.0.99')])).toEqual([
      ADMIN,
      'centinela-firewall-admin-bruteforce-success',
    ]);
    expect(alerting([...tries, admin(600, 'success', '10.20.0.5')])).toEqual([ADMIN]);
  });

  it('a FortiAnalyzer with an old password is not an attacker of its own firewall', () => {
    const itself = Array.from({ length: 40 }, (_, i) =>
      admin(i * 20, 'failed', '127.0.0.1', 'http'),
    );
    expect(alerting(itself)).toEqual([]);
  });

  it('a sign-in that comes from the Internet is said, with a password or without', () => {
    for (const how of ['https', 'ssh', 'sso', 'jsconsole']) {
      expect(alerting([admin(0, 'success', OUTSIDE, how)]), how).toEqual([FROM_INTERNET]);
      expect(alerting([admin(0, 'failed', OUTSIDE, how)]), how).toEqual([]);
    }
    for (const inside of [
      '10.20.0.5',
      '192.168.1.10',
      '172.20.0.4',
      '100.71.2.3',
      '127.0.0.1',
      'fd00::5',
    ]) {
      expect(alerting([admin(0, 'success', inside)]), inside).toEqual([]);
    }
    // By the cable of the console there is no address.
    const console_: Line = [
      0,
      event(
        '0100032001',
        'system',
        'user="admin" ui="console" method="console" action="login" status="success"',
      ),
    ];
    expect(alerting([console_])).toEqual([]);
  });

  it('what the attacks of 2025 and 2026 left is three alerts in a minute', () => {
    // As they were told: in with an account of FortiCloud, the configuration out, and an account to come back.
    const attack: Line[] = [
      admin(0, 'success', OUTSIDE, 'sso'),
      [
        4,
        event(
          '0100032095',
          'system',
          `logdesc="Admin performed an action from GUI" user="admin" ui="GUI(${OUTSIDE})" action="download" status="success" msg="System config file has been downloaded by user admin via GUI(${OUTSIDE})"`,
        ),
      ],
      [
        9,
        event(
          '0100044547',
          'system',
          `logdesc="Object attribute configured" user="admin" ui="GUI(${OUTSIDE})" action="Add" cfgtid=1 cfgpath="system.admin" cfgobj="respaldo" cfgattr="accprofile[super_admin]" msg="Add system.admin respaldo"`,
        ),
      ],
    ];
    expect(alerting(attack)).toEqual([
      FROM_INTERNET,
      'centinela-fortigate-config-downloaded',
      // The rule of SigmaHQ for a new administrator has no name, only its id.
      'cd0a4943-0edd-42cf-b50c-06f77a10d4c1',
    ]);
  });
});

describe('an address of a list of threats', () => {
  /** The rules that alert on one line when the address of outside is in a list. */
  const listed = async (line: Line): Promise<string[]> => {
    const at = new Date(START);
    const parsed = parseFortigate(`<189>devname="fw-01" eventtime=${START}000000 ${line[1]}`, {
      source: 'fortigate',
      host: 'fw-01',
      receivedAt: at,
      timezone: 'UTC',
    });
    if (!parsed.ok) throw new Error(parsed.reason);
    const event = {
      ...parsed.event,
      id: '01930f6e-8a4b-7c2d-9e1f-000000000001',
      ingestedAt: at.toISOString(),
    };
    const bots = [{ kind: 'address', value: OUTSIDE, list: 'Bots' } as const];
    const matcher = createIndicatorMatcher({
      read: () => Promise.resolve([...bots]),
      count: () => Promise.resolve(),
      onError: (err) => {
        throw err;
      },
    });
    const filter = new IndicatorFilter();
    for (const one of bots) filter.add(one);
    matcher.use(filter);
    await matcher.complete([event]);
    const detector = createDetector({ rulesDir });
    return [...detector.process(event), ...detector.flush(at)].map(
      (candidate) => nameOf.get(candidate.rule.id) ?? candidate.rule.id,
    );
  };

  it('that gets into the VPN is an entry like any other (S27, S64)', async () => {
    expect(await listed(vpnUp(0, 'ana'))).toEqual(['centinela-threat-indicator-sign-in']);
    // It tries all day on anything that is on the Internet, and that alone raises nothing.
    expect(await listed(vpnFailed(0, 'ana'))).toEqual([]);
  });

  it('that gets into the administration is that and an administrator from the Internet', async () => {
    expect((await listed(admin(0, 'success', OUTSIDE))).sort()).toEqual([
      FROM_INTERNET,
      'centinela-threat-indicator-sign-in',
    ]);
  });
});
