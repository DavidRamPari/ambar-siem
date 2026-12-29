/**
 * `fortigate` parser (ARCHITECTURE §4.6) on lines built from the FortiOS Log Message
 * Reference (field names, quoting, `logid` values) with fictional devices and documentation
 * addresses, and SigmaHQ's FortiGate rules on what it produces.
 */
import { join } from 'node:path';
import { normalizedEventSchema, type NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { logsourcesFor } from '../../src/db/logsources.js';
import { createDetector, loadRuleSet } from '../../src/detection/index.js';
import {
  eventTimeMs,
  fortigateLogsources,
  parseFortigate,
} from '../../src/parsers/fortigate/index.js';
import { MAX_PAIRS, readPairs } from '../../src/parsers/fortigate/pairs.js';
import { parserInputOf } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';
import type { IngestContext } from '../../src/pipeline/types.js';

const ctx: IngestContext = {
  source: 'fortigate',
  host: 'fallback-host',
  receivedAt: new Date('2026-10-21T19:05:00Z'),
  timezone: 'UTC',
};

type Event = Omit<NormalizedEvent, 'id' | 'ingestedAt'>;

function parse(line: string, context: IngestContext = ctx): Event {
  const result = parseFortigate(line, context);
  if (!result.ok) throw new Error(`rejected: ${result.reason}`);
  normalizedEventSchema.parse({
    ...result.event,
    id: '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f',
    ingestedAt: '2026-10-21T19:05:00.000Z',
  });
  return result.event;
}

function rejection(line: string): string {
  const result = parseFortigate(line, ctx);
  if (result.ok) throw new Error('expected a rejection');
  return result.reason;
}

/** `eventtime` in nanoseconds, as FortiOS 7 writes it. */
const nanos = (iso: string) => String(BigInt(Date.parse(iso)) * 1_000_000n + 123_456n);
const AT = '2026-10-21T19:03:12.000Z';
const HEAD = `date=2026-10-21 time=14:03:12 devname="fw-01" devid="FGT60FTK00000001" eventtime=${nanos(AT)} tz="-0500"`;

const traffic = (action: string, extra = '') =>
  `<189>${HEAD} logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" ` +
  'srcip=10.20.0.15 srcname="ws-0142" srcport=51734 srcintf="internal" srcintfrole="lan" ' +
  'dstip=198.51.100.20 dstport=443 dstintf="wan1" dstintfrole="wan" sessionid=8058 proto=6 ' +
  `action="${action}" policyid=1 policytype="policy" service="HTTPS" trandisp="snat" ` +
  `transip=192.0.2.10 transport=51734 duration=2 sentbyte=1850 rcvdbyte=39898${extra}`;

const adminLogin = (status: 'success' | 'failed', user = 'admin') =>
  `<185>${HEAD} logid="${status === 'success' ? '0100032001' : '0100032002'}" type="event" ` +
  `subtype="system" level="${status === 'success' ? 'information' : 'alert'}" vd="root" ` +
  `logdesc="Admin login ${status === 'success' ? 'successful' : 'failed'}" sn="0" user="${user}" ` +
  'ui="https(203.0.113.9)" method="https" srcip=203.0.113.9 dstip=10.20.0.1 action="login" ' +
  `status="${status}" reason="${status === 'success' ? 'none' : 'passwd_invalid'}" ` +
  `msg="Administrator ${user} login ${status} from https(203.0.113.9)"`;

const vpnLoginFail = (user: string) =>
  `<185>${HEAD} logid="0101039426" type="event" subtype="vpn" level="alert" vd="root" ` +
  'logdesc="SSL VPN login fail" action="ssl-login-fail" tunneltype="ssl-web" tunnelid=0 ' +
  `remip=203.0.113.77 user="${user}" group="N/A" dst_host="N/A" reason="sslvpn_login_unknown_user" ` +
  'msg="SSL user failed to logged in"';

const configChange = (action: string, cfgpath: string, cfgobj: string) =>
  `<190>${HEAD} logid="0100044547" type="event" subtype="system" level="information" vd="root" ` +
  `logdesc="Object attribute configured" user="admin" ui="GUI(10.20.0.5)" action="${action}" ` +
  `cfgtid=1234 cfgpath="${cfgpath}" cfgobj="${cfgobj}" cfgattr="accprofile[super_admin]" ` +
  `msg="${action} ${cfgpath} ${cfgobj}"`;

describe('fortigate parser', () => {
  it('reads envelopes whole, so it takes objects', () => {
    expect(parserInputOf('fortigate')).toBe('object');
  });

  it('reads a forward traffic log', () => {
    const line = traffic('close');
    const event = parse(line);
    expect(event).toMatchObject({
      ts: AT,
      source: 'fortigate',
      host: 'fw-01',
      logsources: [
        { product: 'fortigate', service: 'traffic' },
        { product: 'fortigate', category: 'firewall' },
      ],
      category: 'network',
      action: 'firewall_traffic',
      outcome: 'success',
      srcIp: '10.20.0.15',
      srcPort: 51734,
      message: line,
    });
    expect(event.fields).toMatchObject({
      type: 'traffic',
      subtype: 'forward',
      action: 'close',
      srcip: '10.20.0.15',
      dstport: '443',
      service: 'HTTPS',
      'destination.ip': '198.51.100.20',
      'destination.port': 443,
      'network.transport': 'tcp',
      'observer.vendor': 'Fortinet',
      'observer.product': 'FortiGate',
      'observer.name': 'fw-01',
      'observer.serial_number': 'FGT60FTK00000001',
      'log.syslog.priority': 189,
      'log.syslog.facility.name': 'local7',
    });
  });

  it('marks denied traffic as a failure', () => {
    expect(parse(traffic('deny')).outcome).toBe('failure');
    expect(parse(traffic('ip-conn')).outcome).toBe('unknown');
  });

  it('reads an administrator login, failed and successful', () => {
    const failed = parse(adminLogin('failed'));
    expect(failed).toMatchObject({
      action: 'admin_login',
      outcome: 'failure',
      category: 'authentication',
      user: 'admin',
      srcIp: '203.0.113.9',
      logsources: [{ product: 'fortigate', service: 'event' }],
    });
    expect(failed.fields).toMatchObject({ status: 'failed', reason: 'passwd_invalid' });
    expect(parse(adminLogin('success'))).toMatchObject({
      action: 'admin_login',
      outcome: 'success',
    });
  });

  it('takes the address in ui when srcip is missing', () => {
    const line = adminLogin('failed').replace('srcip=203.0.113.9 ', '');
    expect(parse(line).srcIp).toBe('203.0.113.9');
  });

  it('reads a failed SSL VPN login with the remote address', () => {
    expect(parse(vpnLoginFail('soporte'))).toMatchObject({
      action: 'vpn_login',
      outcome: 'failure',
      category: 'authentication',
      user: 'soporte',
      srcIp: '203.0.113.77',
    });
  });

  it('cuts the user name an attacker typed to what its index can hold (S16-R01)', () => {
    const typed = 'x'.repeat(4000);
    const event = parse(vpnLoginFail(typed));
    expect(event.user).toBe(typed.slice(0, 512));
    expect(event.fields['user.name']).toBe(event.user);
    // The pair itself keeps the usual 8,192 characters, for rules that read it.
    expect(event.fields.user).toBe(typed);
  });

  it('reads VPN tunnels coming up and going down', () => {
    const tunnel = (action: string) =>
      `<189>${HEAD} type="event" subtype="vpn" action="${action}" tunneltype="ssl-tunnel" remip=203.0.113.80 user="ana"`;
    expect(parse(tunnel('tunnel-up'))).toMatchObject({
      action: 'vpn_tunnel_up',
      // Whoever opens a tunnel has just signed in (S64).
      category: 'authentication',
      outcome: 'success',
      user: 'ana',
      srcIp: '203.0.113.80',
    });
    expect(parse(tunnel('tunnel-down'))).toMatchObject({
      action: 'vpn_tunnel_down',
      category: 'session',
    });
  });

  describe('IPsec (S64)', () => {
    const ipsec = (id: string, action: string, rest: string) =>
      `<189>${HEAD} logid="${id}" type="event" subtype="vpn" level="notice" vd="root" ` +
      `action="${action}" remip=203.0.113.81 locip=192.0.2.10 remport=4500 locport=4500 ` +
      `outintf="wan1" cookies="c99940a897c297bd/52c2d9a16a3964b0" ${rest}`;
    const up = (rest: string) =>
      ipsec('0101037138', 'tunnel-up', `${rest} vpntunnel="remotos_0" tunneltype="ipsec"`);
    const failed = (rest: string) =>
      ipsec('0101037121', 'negotiate', `${rest} vpntunnel="remotos" status="failure" result="N/A"`);

    it('has the person apart: with IKEv2 in eapuser and with IKEv1 in xauthuser', () => {
      for (const rest of [
        'user="203.0.113.81" group="N/A" eapuser="ana" eapauthgroup="vpn"',
        'user="vpn-users" group="N/A" xauthuser="ana" xauthgroup="vpn"',
      ]) {
        expect(parse(up(rest)), rest).toMatchObject({
          action: 'vpn_tunnel_up',
          category: 'authentication',
          outcome: 'success',
          user: 'ana',
          srcIp: '203.0.113.81',
        });
      }
    });

    it('is nobody in a tunnel between two offices, whatever the other end calls itself', () => {
      for (const peer of ['203.0.113.81', 'sucursal-norte', 'N/A']) {
        const event = parse(up(`user="${peer}" group="N/A" xauthuser="N/A" xauthgroup="N/A"`));
        expect(event, peer).toMatchObject({ action: 'vpn_tunnel_up', category: 'session' });
        expect(event.user, peer).toBeUndefined();
        expect(event.fields['user.name'], peer).toBeUndefined();
        // What it says stays in its own field.
        expect(event.fields['user'], peer).toBe(peer);
      }
    });

    // What a tunnel says of itself every few minutes, and each step of the two ends (S89).
    it('has the other end and the person in every other message too', () => {
      const statistics = (rest: string) =>
        parse(ipsec('0101037141', 'tunnel-stats', `${rest} vpntunnel="remotos_0" duration=919`));
      expect(statistics('user="vpn-users" xauthuser="ana" xauthgroup="vpn"')).toMatchObject({
        action: 'firewall_event',
        category: 'other',
        user: 'ana',
        srcIp: '203.0.113.81',
      });
      const offices = statistics('user="sucursal-norte" xauthuser="N/A" xauthgroup="N/A"');
      expect(offices.srcIp).toBe('203.0.113.81');
      expect(offices.user).toBeUndefined();
      expect(offices.fields['user']).toBe('sucursal-norte');
    });

    it('is a sign-in that failed when somebody gave a name, and not when two ends do not agree', () => {
      expect(parse(failed('user="vpn-users" xauthuser="soporte" xauthgroup="N/A"'))).toMatchObject({
        action: 'vpn_login',
        category: 'authentication',
        outcome: 'failure',
        user: 'soporte',
        srcIp: '203.0.113.81',
      });
      // Anybody on the Internet who asks for a tunnel leaves one of these.
      const proposal = failed('user="N/A" xauthuser="N/A" xauthgroup="N/A"').replace(
        'status="failure"',
        'status="negotiate_error"',
      );
      expect(parse(proposal)).toMatchObject({ action: 'firewall_event', category: 'other' });
    });
  });

  it('reads that the firewall stopped taking sign-ins from an address (S64)', () => {
    const line =
      `<185>${HEAD} logid="0100032021" type="event" subtype="system" level="alert" vd="root" ` +
      'logdesc="Admin login disabled" ui="203.0.113.9" action="login" status="failed" ' +
      'reason="exceed_limit" msg="Login disabled from IP 203.0.113.9 for 60 seconds because of 3 bad attempts"';
    expect(parse(line)).toMatchObject({
      action: 'admin_login_blocked',
      category: 'authentication',
      outcome: 'failure',
      srcIp: '203.0.113.9',
    });
    expect(parse(line).user).toBeUndefined();
  });

  it('says how the sign-in of an administrator ended by its number when it has no status', () => {
    for (const status of ['success', 'failed'] as const) {
      const line = adminLogin(status).replace(/ status="\w+"/, '');
      expect(parse(line).outcome).toBe(status === 'success' ? 'success' : 'failure');
    }
  });

  it('reads an administrator who signs in with an account of FortiCloud (S64)', () => {
    const line = adminLogin('success')
      .replace('ui="https(203.0.113.9)" method="https"', 'ui="sso(203.0.113.9)" method="sso"')
      .replace('srcip=203.0.113.9 ', '');
    expect(parse(line)).toMatchObject({ action: 'admin_login', srcIp: '203.0.113.9' });
  });

  it('reads somebody who signs in to go through the firewall (S64)', () => {
    const line = (status: string) =>
      `<189>${HEAD} logid="0102043009" type="event" subtype="user" level="notice" vd="root" ` +
      'logdesc="Authentication failed" srcip=10.20.0.31 dstip=198.51.100.20 policyid=7 ' +
      `interface="internal" user="ana" group="N/A" authproto="HTTP(10.20.0.31)" ` +
      `action="authentication" status="${status}" reason="N/A" msg="User ana failed in authentication"`;
    expect(parse(line('failure'))).toMatchObject({
      action: 'firewall_login',
      category: 'authentication',
      outcome: 'failure',
      user: 'ana',
      srcIp: '10.20.0.31',
    });
    expect(parse(line('success')).outcome).toBe('success');
    expect(parse(line('timed_out')).outcome).toBe('unknown');
  });

  describe('the configuration taken out (S64)', () => {
    const fromPage = (action: string, what: string) =>
      `<188>${HEAD} logid="0100032095" type="event" subtype="system" level="warning" vd="root" ` +
      'logdesc="Admin performed an action from GUI" user="admin" ui="GUI(203.0.113.9)" ' +
      `action="${action}" status="success" msg="${what} by user admin via GUI(203.0.113.9)"`;
    const other = (id: string, logdesc: string, status = '') =>
      `<185>${HEAD} logid="01000${id}" type="event" subtype="system" level="alert" vd="root" ` +
      `logdesc="${logdesc}" user="admin" ui="ssh(10.20.0.5)" action="backup"${status} msg="x"`;

    it('is a download from the page, or a copy by SCP', () => {
      expect(parse(fromPage('download', 'System config file has been downloaded'))).toMatchObject({
        action: 'config_download',
        category: 'configuration',
        outcome: 'success',
        user: 'admin',
        srcIp: '203.0.113.9',
      });
      for (const [id, logdesc] of [
        ['32143', 'System configuration backed up by SCP'],
        ['32145', 'System configuration backed up alert'],
      ] as const) {
        expect(parse(other(id, logdesc)), id).toMatchObject({
          action: 'config_download',
          outcome: 'success',
          user: 'admin',
          srcIp: '10.20.0.5',
        });
      }
      expect(
        parse(other('32143', 'System configuration backed up by SCP', ' status="failure"')).outcome,
      ).toBe('failure');
    });

    it('is not another download, another action of the page, nor the copy of its own disk', () => {
      for (const line of [
        fromPage('download', 'Disk log file has been downloaded'),
        fromPage('restore', 'System config file has been restored'),
        other('32144', 'System configuration backed up error', ' status="failure"'),
      ]) {
        expect(parse(line).action, line).toBe('firewall_event');
      }
    });
  });

  it('reads a configuration change', () => {
    expect(parse(configChange('Add', 'system.admin', 'backup-admin'))).toMatchObject({
      action: 'config_change',
      category: 'configuration',
      outcome: 'success',
      user: 'admin',
      srcIp: '10.20.0.5',
    });
  });

  it('reads UTM logs by subtype', () => {
    const line =
      `<185>${HEAD} logid="0419016384" type="utm" subtype="ips" eventtype="signature" level="alert" ` +
      'severity="critical" srcip=203.0.113.66 dstip=10.20.0.30 dstport=8080 proto=6 action="dropped" ' +
      'attack="Example.Remote.Code.Execution"';
    expect(parse(line)).toMatchObject({
      action: 'utm_ips',
      category: 'network',
      logsources: [{ product: 'fortigate', service: 'utm' }],
    });
    expect(parse(line.replace('subtype="ips"', 'subtype="app-ctrl"')).action).toBe('utm_app_ctrl');
  });

  it('keeps an event it does not classify', () => {
    const line = `<189>${HEAD} logid="0100022921" type="event" subtype="system" logdesc="Routing information changed"`;
    expect(parse(line)).toMatchObject({
      action: 'firewall_event',
      outcome: 'unknown',
      category: 'other',
    });
  });

  describe('time', () => {
    it('reads eventtime in seconds, milliseconds, microseconds and nanoseconds', () => {
      const ms = Date.parse(AT);
      expect(eventTimeMs(String(ms / 1000))).toBe(ms);
      expect(eventTimeMs(String(ms))).toBe(ms);
      expect(eventTimeMs(`${ms}123`)).toBe(ms);
      expect(eventTimeMs(`${ms}123456`)).toBe(ms);
      expect(eventTimeMs('12345')).toBeUndefined();
      expect(eventTimeMs('99999999999999999999')).toBeUndefined();
      // Out of range: year 1973.
      expect(eventTimeMs('100000000')).toBeUndefined();
    });

    it('falls back to date and time with tz, then the configured zone, then the receive time', () => {
      const noEventTime = traffic('close').replace(/eventtime=\d+ /, '');
      expect(parse(noEventTime).ts).toBe(AT);
      const noTz = noEventTime.replace(' tz="-0500"', '');
      expect(parse(noTz, { ...ctx, timezone: 'America/Lima' }).ts).toBe(AT);
      expect(parse(noTz).ts).toBe('2026-10-21T14:03:12.000Z');
      const noTime = noTz.replace('date=2026-10-21 time=14:03:12 ', '');
      expect(parse(noTime).ts).toBe(ctx.receivedAt.toISOString());
    });
  });

  describe('formats', () => {
    it('reads the pairs behind an RFC 5424 header', () => {
      const event = parse(`<189>1 2026-10-21T19:03:12Z fw-02 - - - - ${traffic('close').slice(5)}`);
      expect(event.action).toBe('firewall_traffic');
      expect(event.host).toBe('fw-01');
      expect(event.fields['log.syslog.version']).toBe(1);
    });

    it('reads the pairs behind an RFC 3164 header added by a relay', () => {
      const line = `<189>Oct 21 14:03:12 10.20.0.1 ${traffic('close')
        .slice(5)
        .replace(/devname="fw-01" /, '')}`;
      const event = parse(line);
      expect(event.host).toBe('10.20.0.1');
      expect(event.action).toBe('firewall_traffic');
    });

    it('reads the collector envelope', () => {
      const line = JSON.stringify({
        message: adminLogin('failed'),
        transport: 'udp',
        peer: '10.20.0.1',
        received: '2026-10-21T19:03:13.000Z',
      });
      const event = parse(line);
      expect(event.fields).toMatchObject({ 'syslog.transport': 'udp', 'syslog.peer': '10.20.0.1' });
      expect(event.message).toBe(adminLogin('failed'));
      expect(event.fields['syslog.product']).toBeUndefined();
    });

    it('is of the one host that its sender is, and keeps what the device calls itself (S65)', () => {
      const event = parse(JSON.stringify({ message: traffic('accept'), host: 'firewall.lima' }));
      expect(event.host).toBe('firewall.lima');
      expect(event.fields).toMatchObject({ devname: 'fw-01', 'observer.name': 'fw-01' });
    });

    it("rejects a device name or a header host outside its sender's hosts (S16-R08)", () => {
      const envelope = (message: string, hosts: string[]) =>
        JSON.stringify({ message, transport: 'udp', peer: '10.20.0.1', hosts });
      const NOT_ALLOWED = 'host not allowed for this sender';
      // HEAD names fw-01 in devname.
      expect(parse(envelope(traffic('accept'), ['fw-01'])).host).toBe('fw-01');
      expect(parse(envelope(traffic('accept'), ['FW-*'])).host).toBe('fw-01');
      expect(rejection(envelope(traffic('accept'), ['fw-02']))).toBe(NOT_ALLOWED);
      // Without a device name the header's host is the event's, and it is checked.
      const relayed = (host: string) =>
        `<189>Oct 21 14:03:12 ${host} date=2026-10-21 time=14:03:12 logid="0000000013" type="traffic"`;
      expect(parse(envelope(relayed('fw-01'), ['fw-01'])).host).toBe('fw-01');
      expect(rejection(envelope(relayed('bastion-01'), ['fw-01']))).toBe(NOT_ALLOWED);
      // The device name decides when both are there: a relay's own name is only a field.
      const both = `<189>Oct 21 14:03:12 relay-01 ${HEAD} logid="0000000013" type="traffic"`;
      const event = parse(envelope(both, ['fw-01']));
      expect(event.host).toBe('fw-01');
      expect(event.fields['log.syslog.hostname']).toBe('relay-01');
      // A message that names no host takes the request's.
      const bare = '<189>date=2026-10-21 time=14:03:12 logid="0000000013" type="traffic"';
      expect(parse(envelope(bare, ['fw-01'])).host).toBe('fallback-host');
      // A device name that is not a host name is not the event's host.
      const odd = '<189>devname="fw 01 <b>" logid="0000000013" type="traffic"';
      expect(parse(envelope(odd, ['fw-01'])).host).toBe('fallback-host');
    });

    it('refuses CEF and CSV with the reason, and lines that are not FortiGate logs', () => {
      expect(
        rejection('<189>CEF:0|Fortinet|Fortigate|v7.4.1|00013|traffic:forward close|3|'),
      ).toMatch(/CEF format is not supported/);
      expect(
        rejection('<189>date=2026-10-21,time=14:03:12,devname="fw-01",type="traffic"'),
      ).toMatch(/CSV format is not supported/);
      expect(rejection('<189>Oct 21 14:03:12 host sshd[1]: Accepted password for x')).toBe(
        'not a FortiGate log line',
      );
    });
  });

  describe('pairs', () => {
    it('reads quoted values with escapes and unquoted values up to the next space', () => {
      const pairs = readPairs(
        'a="x \\"y\\" \\\\z" b=1.2.3.4 url=/p?q=1&r=2 empty= c="unterminated',
      );
      expect(Object.fromEntries(pairs)).toEqual({
        a: 'x "y" \\z',
        b: '1.2.3.4',
        url: '/p?q=1&r=2',
        empty: '',
        c: 'unterminated',
      });
    });

    it('skips keys that are not field names and keeps the first of two', () => {
      const pairs = readPairs(
        '1a=x __proto__=y a.b=z type="event" type="traffic" junk constructor=c',
      );
      expect(Object.fromEntries(pairs)).toEqual({ type: 'event', constructor: 'c' });
      const event = parse(`<189>${HEAD} type="event" constructor="c" toString="t"`);
      expect(Object.entries(event.fields)).toContainEqual(['constructor', 'c']);
      expect(Object.entries(event.fields)).toContainEqual(['toString', 't']);
      expect(Object.keys(Object.prototype)).toEqual([]);
    });

    it(`reads at most ${MAX_PAIRS} pairs`, () => {
      const many = Array.from({ length: 1000 }, (_, i) => `k${i}=${i}`).join(' ');
      expect(readPairs(many).size).toBe(MAX_PAIRS);
    });

    it('stays linear on long runs of quotes, backslashes and equals signs', () => {
      const inputs = [
        `a="${'\\'.repeat(60_000)}`,
        `a=${'='.repeat(60_000)}`,
        `${'"'.repeat(60_000)}`,
        `${'a='.repeat(30_000)}`,
        `<189>${HEAD} type="event" msg="${'\\"'.repeat(30_000)}"`,
      ];
      const started = performance.now();
      for (const input of inputs) {
        readPairs(input);
        parseFortigate(input, ctx);
      }
      expect(performance.now() - started).toBeLessThan(1000);
    });
  });

  it('gives each log type its logsource and rebuilds it from the stored fields', () => {
    const event = [{ product: 'fortigate', service: 'event' }];
    expect(fortigateLogsources({ type: 'Event' })).toEqual(event);
    expect(fortigateLogsources({ type: 'event', subtype: 'dns', virus: 'x' })).toEqual(event);
    expect(fortigateLogsources({ type: 'anomaly' })).toEqual([{ product: 'fortigate' }]);
    expect(fortigateLogsources({})).toEqual([{ product: 'fortigate' }]);
    expect(fortigateLogsources({ type: 'UTM', subtype: 'WebFilter' })).toEqual([
      { product: 'fortigate', service: 'utm' },
      { product: 'fortigate', category: 'proxy' },
    ]);
    for (const line of [
      traffic('close'),
      adminLogin('failed'),
      configChange('Edit', 'user.group', 'vpn'),
    ]) {
      const { action, fields, logsources } = parse(line);
      expect(logsourcesFor('fortigate', action, fields)).toEqual(logsources);
    }
  });
});

describe("SigmaHQ's FortiGate rules", () => {
  const rulesDir = join(repoRoot, 'rules');
  const ruleSet = loadRuleSet(rulesDir);
  const titleOf = new Map(ruleSet.rules.map(({ meta }) => [meta.id, meta.title]));

  function fired(line: string): string[] {
    const detector = createDetector({ rulesDir });
    const event = {
      ...parse(line),
      id: '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f',
      ingestedAt: '2026-10-21T19:05:00.000Z',
    };
    return detector.process(event).map((candidate) => titleOf.get(candidate.rule.id) ?? '');
  }

  it.each([
    ['Add', 'system.admin', 'FortiGate - New Administrator Account Created'],
    ['Add', 'firewall.address', 'FortiGate - Firewall Address Object Added'],
    ['Add', 'firewall.policy', 'FortiGate - New Firewall Policy Added'],
    ['Add', 'user.local', 'FortiGate - New Local User Created'],
    ['Add', 'vpn.ssl.web.portal', 'FortiGate - New VPN SSL Web Portal Added'],
    ['Edit', 'user.group', 'FortiGate - User Group Modified'],
    ['Edit', 'vpn.ssl.settings', 'FortiGate - VPN SSL Settings Modified'],
  ])('%s %s fires %s', (action, cfgpath, title) => {
    expect(fired(configChange(action, cfgpath, 'x'))).toContain(title);
  });

  it('a deletion or another path fires none of them', () => {
    expect(fired(configChange('Delete', 'system.admin', 'x'))).toEqual([]);
    expect(fired(configChange('Add', 'system.interface', 'x'))).toEqual([]);
    expect(fired(traffic('close'))).toEqual([]);
  });

  it('every one of them loads and carries its author', () => {
    const fortigate = ruleSet.rules.filter(({ meta }) => meta.path.includes('fortinet/fortigate'));
    expect(fortigate).toHaveLength(7);
    for (const { meta } of fortigate) {
      expect(meta.author).toMatch(/Marco Pedrinazzi/);
      expect(meta.supported).toBe(true);
    }
  });
});
