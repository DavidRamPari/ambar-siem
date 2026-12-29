/** Which logsources an event can have here (S31): what decides the rules that are taken. */
import type { Feed, LogSource } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { feedOf, feedsFor, givenLogsources, isGiven } from '../../src/parsers/given.js';

describe('the logsources of what is read', () => {
  it.each<[LogSource, boolean]>([
    [{ product: 'windows', category: 'process_creation' }, true],
    [{ product: 'windows', category: 'registry_delete' }, true],
    [{ product: 'windows', category: 'ps_script' }, true],
    [{ product: 'windows', service: 'security' }, true],
    [{ product: 'windows', service: 'taskscheduler' }, true],
    [{ product: 'windows' }, true],
    [{ product: 'Windows', category: 'Process_Creation' }, true],
    [{ category: 'process_creation' }, true],
    [{ product: 'linux', category: 'process_creation' }, true],
    [{ product: 'linux', service: 'sshd' }, true],
    [{ product: 'linux', service: 'vsftpd' }, true],
    [{ product: 'linux' }, true],
    [{ category: 'webserver' }, true],
    [{ service: 'nginx' }, true],
    [{ product: 'fortigate', service: 'event' }, true],
    [{ product: 'm365', service: 'audit' }, true],
    [{ product: 'mikrotik' }, true],
    // Any of its topics.
    [{ product: 'mikrotik', service: 'system' }, true],
    [{ product: 'mikrotik', category: 'firewall' }, false],
    // For no product: what a source calls otherwise has these names too (S25).
    [{ category: 'proxy' }, true],
    [{ category: 'dns' }, true],
    [{ category: 'antivirus' }, true],
    [{ category: 'firewall' }, true],
    [{ product: 'windows', category: 'antivirus' }, true],
    [{ product: 'fortigate', category: 'antivirus' }, true],
    // Its records have a format of their own.
    [{ product: 'linux', service: 'auditd' }, false],
    [{ product: 'windows', category: 'file_access' }, false],
    [{ product: 'windows', category: 'ps_module' }, false],
    [{ product: 'windows', service: 'sense2' }, false],
    [{ product: 'windows', category: 'process_creation', service: 'security' }, false],
    [{ product: 'm365', service: 'threat_management' }, false],
    [{ product: 'macos', category: 'process_creation' }, false],
    [{ product: 'aws', service: 'cloudtrail' }, false],
    [{ category: 'database' }, false],
    // Sysmon for Linux writes a few of the events of the one for Windows.
    [{ product: 'linux', category: 'dns_query' }, false],
    [{ product: 'linux', category: 'registry_set' }, false],
  ])('%j: %s', (logsource, expected) => {
    expect(isGiven(logsource)).toBe(expected);
  });

  it.each<[LogSource, Feed[]]>([
    [{ product: 'windows', category: 'process_creation' }, ['windows_sysmon', 'windows_security']],
    [{ product: 'windows', category: 'dns_query' }, ['windows_sysmon']],
    [{ product: 'windows', category: 'ps_script' }, ['windows_powershell']],
    [{ product: 'windows', service: 'security' }, ['windows_security']],
    [{ product: 'windows', service: 'windefend' }, ['windows_channels']],
    [{ product: 'linux', category: 'process_creation' }, ['linux_sysmon']],
    [{ product: 'linux', service: 'clamav' }, ['linux_logs']],
    // Any line of a Linux.
    [{ product: 'linux' }, ['linux_sysmon', 'linux_logs']],
    [{ service: 'apache' }, ['web_access']],
    [{ category: 'dns' }, ['windows_sysmon', 'fortigate']],
    [{ category: 'antivirus' }, ['windows_channels', 'fortigate']],
    [{ product: 'm365', service: 'audit' }, ['m365']],
    [{ product: 'linux', service: 'auditd' }, []],
  ])('%j: %j', (logsource, feeds) => {
    expect(feedsFor(logsource)).toEqual(feeds);
  });

  // What somebody connected, which the page about coverage counts by machine.
  it.each<[LogSource[], Feed]>([
    [[{ product: 'linux', service: 'sshd' }], 'linux_logs'],
    // The OpenSSH of a Windows has the logsource of the one of Linux too (S83).
    [
      [
        { product: 'windows', service: 'openssh' },
        { product: 'linux', service: 'sshd' },
      ],
      'windows_channels',
    ],
  ])('%j comes from %s', (logsources, feed) => {
    expect(feedOf(logsources)).toBe(feed);
  });

  it('are each there once', () => {
    const all = givenLogsources().map((entry) => JSON.stringify(entry));
    expect(new Set(all).size).toBe(all.length);
  });
});
