/**
 * `mikrotik` parser (ARCHITECTURE §4.10). The forms of the lines are the ones of MikroTik's own
 * documentation, and the ones that were published of routers that somebody took, in 2018 through
 * WinBox and in 2026 through SSH, with other names and with documentation addresses.
 */
import { normalizedEventSchema, type NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { logsourcesFor } from '../../src/db/logsources.js';
import { parseMikrotik } from '../../src/parsers/mikrotik/index.js';
import { parserInputOf } from '../../src/parsers/index.js';
import type { IngestContext } from '../../src/pipeline/types.js';

const RECEIVED = '2026-12-27T14:03:12.000Z';
const ctx: IngestContext = {
  source: 'mikrotik',
  host: 'router-01',
  receivedAt: new Date(RECEIVED),
  timezone: 'America/Lima',
};

type Event = Omit<NormalizedEvent, 'id' | 'ingestedAt'>;

function parse(line: string): Event {
  const result = parseMikrotik(line, ctx);
  if (!result.ok) throw new Error(`rejected: ${result.reason}`);
  const { event } = result;
  normalizedEventSchema.parse({
    ...event,
    id: '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f',
    ingestedAt: RECEIVED,
  });
  // What the database keeps is enough to know which rules look at it.
  expect(logsourcesFor('mikrotik', event.action, event.fields)).toEqual(event.logsources);
  return event;
}

function rejection(line: string): string {
  const result = parseMikrotik(line, ctx);
  if (result.ok) throw new Error('expected a rejection');
  return result.reason;
}

describe('mikrotik parser', () => {
  it('reads envelopes whole, so it takes objects', () => {
    expect(parserInputOf('mikrotik')).toBe('object');
  });

  it('reads a sign-in that failed, as RouterOS sends it when nobody changed the format', () => {
    const line = 'system,error,critical login failure for user admin from 198.51.100.7 via winbox';
    const event = parse(line);
    expect(event).toMatchObject({
      // It says no time and no name: they are when it arrived and what its address is called.
      ts: RECEIVED,
      host: 'router-01',
      source: 'mikrotik',
      logsources: [{ product: 'mikrotik', service: 'system' }],
      category: 'authentication',
      action: 'admin_login',
      outcome: 'failure',
      user: 'admin',
      srcIp: '198.51.100.7',
      message: line,
    });
    expect(event.fields).toMatchObject({
      'mikrotik.topics': 'system,error,critical',
      'mikrotik.service': 'winbox',
      'log.level': 'critical',
      'observer.vendor': 'MikroTik',
      'observer.product': 'RouterOS',
    });
  });

  it('reads who gets in and who leaves', () => {
    expect(
      parse('system,info,account user ana.torres logged in from 10.20.0.15 via ssh'),
    ).toMatchObject({
      action: 'admin_login',
      outcome: 'success',
      user: 'ana.torres',
      srcIp: '10.20.0.15',
    });
    expect(
      parse('system,info,account user ana.torres logged out from 10.20.0.15 via ssh'),
    ).toMatchObject({ action: 'admin_logout', category: 'session', outcome: 'success' });
    // At its screen, and from the same network by the MAC.
    const here = parse('system,info,account user admin logged in via local');
    expect(here).toMatchObject({ action: 'admin_login', outcome: 'success', user: 'admin' });
    expect(here.srcIp).toBeUndefined();
    const byMac = parse(
      'system,info,account user admin logged in from 00:00:5E:00:53:01 via mac-winbox',
    );
    expect(byMac.srcIp).toBeUndefined();
    expect(byMac.fields['source.address']).toBe('00:00:5E:00:53:01');
  });

  it('takes the address that the router wrote, and not one that is in the name', () => {
    const event = parse(
      'system,error,critical login failure for user a from 192.0.2.1 via ssh from 198.51.100.7 via ssh',
    );
    expect(event).toMatchObject({
      outcome: 'failure',
      user: 'a from 192.0.2.1 via ssh',
      srcIp: '198.51.100.7',
    });
    // A computer says its name when it asks for an address, and it is in a message of DHCP.
    const dhcp = parse('dhcp,info user admin logged in from 192.0.2.1 via ssh');
    expect(dhcp).toMatchObject({ action: 'router_event', category: 'other' });
    expect(dhcp.srcIp).toBeUndefined();
  });

  it('reads the same message behind a header of syslog, with its time and its name', () => {
    // As MikroTik documents `remote-log-format=syslog`: daemon and error, and no topics.
    const event = parse(
      '<27>Dec 27 09:03:10 MikroTik login failure for user guest from 198.51.100.7 via ssh',
    );
    expect(event).toMatchObject({
      ts: '2026-12-27T14:03:10.000Z',
      host: 'MikroTik',
      logsources: [{ product: 'mikrotik' }],
      action: 'admin_login',
      outcome: 'failure',
      user: 'guest',
      srcIp: '198.51.100.7',
    });
    expect(event.fields).toMatchObject({
      'log.syslog.priority': 27,
      'log.syslog.severity.name': 'error',
      'observer.name': 'MikroTik',
    });
    // With `add-topics-string=yes`, and with the time in ISO 8601.
    expect(
      parse(
        '<30>2026-12-27T09:03:10-05:00 MikroTik system,info,account user admin logged in from 10.20.0.15 via web',
      ),
    ).toMatchObject({
      ts: '2026-12-27T14:03:10.000Z',
      logsources: [{ product: 'mikrotik', service: 'system' }],
      action: 'admin_login',
      outcome: 'success',
    });
  });

  it('reads what is changed, by whom and with which command', () => {
    const event = parse(
      'system,info user soporte added by ssh:ana.torres@10.20.0.15 (/user add name=soporte group=full)',
    );
    expect(event).toMatchObject({
      category: 'configuration',
      action: 'config_change',
      outcome: 'success',
      user: 'ana.torres',
      srcIp: '10.20.0.15',
    });
    expect(event.fields).toMatchObject({
      'mikrotik.change': 'user soporte added',
      'mikrotik.command': '/user add name=soporte group=full',
      'mikrotik.service': 'ssh',
    });
    // As older versions say it, without the way in nor the command.
    for (const change of [
      'filter rule added',
      'mangle rule moved',
      'new script scheduled',
      'changed scheduled script settings',
      'script removed from scheduler',
      'socks config changed',
      'PPTP Server settings changed',
      'device changed',
    ]) {
      const old = parse(`system,info ${change} by admin`);
      expect(old, change).toMatchObject({ action: 'config_change', user: 'admin' });
      expect(old.fields['mikrotik.change'], change).toBe(change);
      expect(old.srcIp, change).toBeUndefined();
    }
  });

  it('reads that the router found something in itself', () => {
    expect(
      parse(
        'system,error,critical configuration flagged, check all router configuration for unauthorized changes and update device-mode',
      ),
    ).toMatchObject({ category: 'configuration', action: 'config_flagged', outcome: 'unknown' });
  });

  it('does not take the name of a task for the one of a person', () => {
    const event = parse(
      'system,info static dns entry added by scheduler:add-nas-dns (*2 = /ip dns static add address=10.20.0.9 name=nas.lan)',
    );
    expect(event.user).toBeUndefined();
    expect(event.fields).toMatchObject({
      'mikrotik.change': 'static dns entry added',
      'mikrotik.service': 'scheduler',
      'mikrotik.task': 'add-nas-dns',
      'mikrotik.command': '*2 = /ip dns static add address=10.20.0.9 name=nas.lan',
    });
  });

  it('reads who skipped the sign-in, as it was published in 2026', () => {
    const lines = [
      'system,error,critical login failure for user -2 from 198.51.100.7 via ssh',
      'system,info,account user -2 logged in from 198.51.100.7 via ssh',
      'system,info user ops added by ssh:-2@198.51.100.7 (/user add name=ops group=full)',
      'system,info ppp secret <wtn> added by ssh:-2@198.51.100.7 (/ppp secret add name=wtn service=pptp)',
    ].map(parse);
    expect(lines.map(({ action, outcome }) => `${action} ${outcome}`)).toEqual([
      'admin_login failure',
      'admin_login success',
      'config_change success',
      'config_change success',
    ]);
    for (const { user, srcIp } of lines) expect([user, srcIp]).toEqual(['-2', '198.51.100.7']);
    expect(lines[3]?.fields['mikrotik.change']).toBe('ppp secret <wtn> added');
  });

  it('reads the VPN, and leaves the lines of the customers of a provider apart', () => {
    const failed = parse('pptp,ppp,error <2861>: user admin authentication failed');
    expect(failed).toMatchObject({
      category: 'authentication',
      action: 'vpn_login',
      outcome: 'failure',
      user: 'admin',
      logsources: [{ product: 'mikrotik', service: 'pptp' }],
    });
    // RouterOS does not say from where.
    expect(failed.srcIp).toBeUndefined();
    const opened = parse('l2tp,ppp,info,account ana.torres logged in, 10.99.0.5 from 203.0.113.40');
    expect(opened).toMatchObject({
      category: 'authentication',
      action: 'vpn_tunnel_up',
      outcome: 'success',
      user: 'ana.torres',
      srcIp: '203.0.113.40',
    });
    expect(opened.fields).toMatchObject({
      'mikrotik.tunnel': 'l2tp',
      'client.address': '10.99.0.5',
    });
    expect(parse('l2tp,ppp,info,account ana.torres logged in, 10.99.0.5').srcIp).toBeUndefined();
    expect(
      parse('l2tp,ppp,info,account ana.torres logged out, 83 25132 284340 298 298'),
    ).toMatchObject({ action: 'vpn_tunnel_down', category: 'session', user: 'ana.torres' });

    expect(parse('pppoe,ppp,info,account casa-14 logged in, 10.64.0.14')).toMatchObject({
      action: 'ppp_login',
      outcome: 'success',
      user: 'casa-14',
    });
    expect(parse('pppoe,ppp,error <3f2>: user casa-14 authentication failed')).toMatchObject({
      action: 'ppp_login',
      outcome: 'failure',
    });
  });

  it('reads who knocks on the VPN', () => {
    for (const line of [
      'l2tp,info first L2TP UDP packet received from 198.51.100.7',
      'pptp,info TCP connection established from 198.51.100.7',
      'ovpn,info : connection established from 198.51.100.7, port: 50123 to 192.0.2.10',
    ]) {
      expect(parse(line), line).toMatchObject({
        category: 'network',
        action: 'vpn_connection',
        srcIp: '198.51.100.7',
      });
    }
  });

  it('reads what a rule of the firewall writes down', () => {
    const event = parse(
      'firewall,info drop-in input: in:ether1-WAN out:(unknown 0), connection-state:new src-mac 00:00:5e:00:53:01, proto TCP (SYN), 198.51.100.7:59388->192.0.2.10:23, len 40',
    );
    expect(event).toMatchObject({
      category: 'network',
      action: 'firewall_traffic',
      // What the rule did is not written.
      outcome: 'unknown',
      srcIp: '198.51.100.7',
      srcPort: 59388,
      logsources: [{ product: 'mikrotik', service: 'firewall' }],
    });
    expect(event.fields).toMatchObject({
      'mikrotik.chain': 'input',
      'mikrotik.prefix': 'drop-in',
      'mikrotik.connection_state': 'new',
      'mikrotik.in': 'ether1-WAN',
      'mikrotik.out': '(unknown 0)',
      'source.mac': '00:00:5e:00:53:01',
      'network.transport': 'tcp',
      'destination.ip': '192.0.2.10',
      'destination.port': 23,
    });
    // IPv6, without a prefix nor a MAC.
    expect(
      parse(
        'firewall,info forward: in:WAN out:LAN, connection-state:new proto UDP, [2001:db8:1234::1]:17850->[2001:db8:1234::2]:51413, len 112',
      ),
    ).toMatchObject({
      srcIp: '2001:db8:1234::1',
      srcPort: 17850,
      fields: { 'destination.ip': '2001:db8:1234::2', 'destination.port': 51413 },
    });
    // An older version, ICMP and NAT.
    expect(
      parse(
        'firewall,info input: in:ether1 out:(none), src-mac 00:00:5e:00:53:01, proto UDP, 10.1.101.1:520->10.1.101.255:520, len 452',
      ),
    ).toMatchObject({ srcIp: '10.1.101.1', srcPort: 520 });
    const ping = parse(
      'firewall,info input: in:ether1 out:(unknown 0), proto ICMP (type 8, code 0), 198.51.100.7->192.0.2.10, len 84',
    );
    expect(ping).toMatchObject({ srcIp: '198.51.100.7' });
    expect(ping.srcPort).toBeUndefined();
    expect(ping.fields['network.transport']).toBe('icmp');
    expect(
      parse(
        'firewall,info srcnat: in:(unknown 0) out:ether1, proto TCP (SYN), 10.20.0.15:51234->203.0.113.80:443, NAT (10.20.0.15:51234->192.0.2.10:51234)->203.0.113.80:443, len 52',
      ),
    ).toMatchObject({
      srcIp: '10.20.0.15',
      fields: { 'destination.ip': '203.0.113.80', 'destination.port': 443 },
    });
  });

  it('keeps everything else that the router says', () => {
    for (const line of [
      'system,info router rebooted',
      'interface,info ether2 link up (speed 1G, full duplex)',
      'dhcp,info defconf assigned 10.20.0.41 for 00:00:5E:00:53:02 LAPTOP-14',
      'ssh,error signature verification failed for user: admin',
      'ipsec,error phase1 negotiation failed due to time up 192.0.2.10[500]<=>198.51.100.7[500]',
    ]) {
      expect(parse(line), line).toMatchObject({ action: 'router_event', outcome: 'unknown' });
    }
  });

  it('is of one host when the collector says so, whatever name the router has', () => {
    const envelope = JSON.stringify({
      message:
        '<27>Dec 27 09:03:10 MikroTik login failure for user guest from 198.51.100.7 via ssh',
      transport: 'udp',
      peer: '10.20.0.1',
      received: RECEIVED,
      hosts: ['rb-oficina'],
      host: 'rb-oficina',
    });
    const event = parse(envelope);
    expect(event.host).toBe('rb-oficina');
    expect(event.fields).toMatchObject({ 'observer.name': 'MikroTik', 'syslog.peer': '10.20.0.1' });
  });

  it('rejects the format that it does not read, and says which one to use', () => {
    expect(
      rejection(
        'Dec 27 09:03:10 MikroTik CEF:0|MikroTik|CHR|7.25.1|10|system,error,critical|High|dvchost=MikroTik msg=login failure for user guest from 198.51.100.7 via ssh',
      ),
    ).toBe('MikroTik CEF format is not supported; use the default format');
    expect(rejection('')).toBe('empty line');
  });

  it('takes a time in proportion to what it reads', () => {
    const start = performance.now();
    for (const line of [
      `system,error,critical login failure for user ${' from a via b'.repeat(4_000)}`,
      `system,info ${'x added by y '.repeat(4_000)}`,
      `system,info ${'a'.repeat(60_000)} added by`,
      `firewall,info ${'input: in:a out:b, '.repeat(3_000)}proto TCP, ${'1.1.1.1->'.repeat(500)}`,
      `pptp,ppp,error <${'2'.repeat(60_000)}: user a authentication failed`,
      `${'a,'.repeat(30_000)}info x`,
    ]) {
      parseMikrotik(line, ctx);
    }
    expect(performance.now() - start).toBeLessThan(2_000);
  });
});
