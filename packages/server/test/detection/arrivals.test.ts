/**
 * What is written down of the events that arrive (S29, ARCHITECTURE §5.11), on what the parsers
 * make of real lines and with the rules of the repository.
 */
import { join } from 'node:path';
import type { SourceType } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createArrivalReader, readArrivalKey } from '../../src/detection/arrivals.js';
import { loadRuleSet } from '../../src/detection/index.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';
import type { IngestContext } from '../../src/pipeline/types.js';

const parsers = createParserRegistry();
const arrivals = createArrivalReader(
  loadRuleSet(join(repoRoot, 'rules')).sigma.map(({ logsource }) => logsource),
);

function of(source: SourceType, line: string | object, more: Partial<IngestContext> = {}) {
  const context: IngestContext = {
    source,
    host: 'srv-1',
    receivedAt: new Date('2026-12-23T15:00:00Z'),
    timezone: 'UTC',
    ...more,
  };
  const text = typeof line === 'string' ? line : JSON.stringify(line);
  const result = parsers.get(source)?.parse(text, context);
  if (!result?.ok) throw new Error(`rejected: ${result?.reason ?? 'no parser'}`);
  return [...arrivals(result.event.logsources)].sort();
}

const windows = (
  channel: string,
  provider: string,
  id: number,
  data: Record<string, string> = {},
) =>
  of('windows_event', {
    Event: {
      System: {
        Provider: { '#attributes': { Name: provider } },
        EventID: id,
        TimeCreated: { '#attributes': { SystemTime: '2026-12-23T14:59:00Z' } },
        Channel: channel,
        Computer: 'PC-1',
      },
      EventData: data,
    },
  });

describe('what an event is for the rules', () => {
  it('is the logsources that they ask for, with what somebody connected', () => {
    expect(
      of('linux_auth', 'Dec 23 14:59:00 srv-1 sshd[812]: Invalid user admin from 203.0.113.9'),
    ).toEqual(['linux_logs linux|auth|', 'linux_logs linux|sshd|', 'linux_logs linux||']);
    expect(
      windows('Security', 'Microsoft-Windows-Security-Auditing', 4624, { LogonType: '3' }),
    ).toEqual(['windows_security windows|security|', 'windows_security windows||']);
    expect(windows('System', 'Service Control Manager', 7045)).toEqual([
      'windows_channels windows|system|',
      'windows_channels windows||',
    ]);
  });

  it('tells Sysmon from the Security log when both say that a process began', () => {
    expect(
      windows('Security', 'Microsoft-Windows-Security-Auditing', 4688, {
        NewProcessName: 'C:\\Windows\\System32\\cmd.exe',
      }),
    ).toContain('windows_security windows||process_creation');
    expect(
      windows('Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-Sysmon', 1, {
        Image: 'C:\\Windows\\System32\\cmd.exe',
      }),
    ).toContain('windows_sysmon windows||process_creation');
  });

  it('says nothing of a program that no rule asks for', () => {
    const line = (program: string) =>
      of('linux_auth', `Dec 23 14:59:00 srv-1 ${program}[812]: anything at all`);
    // Whoever can write in the log chooses the name, so the names of the log are not kept.
    const seen = new Set(Array.from({ length: 3000 }, (_, i) => line(`made-up-${i}`)).flat());
    expect([...seen]).toEqual(['linux_logs linux|auth|', 'linux_logs linux||']);
  });

  it('says nothing of a device that nobody said what it is', () => {
    // A program with the name that a rule asks for, in a line of who knows what.
    expect(of('syslog', '<13>Dec 23 14:59:00 fw-9 nginx: anything at all')).toEqual([]);
  });

  it('does not take for Sysmon a line that says that it is', () => {
    const journal = { MESSAGE: 'nothing', SYSLOG_IDENTIFIER: 'sysmon', _HOSTNAME: 'srv-1' };
    const entry = { ...journal, __REALTIME_TIMESTAMP: '1798037940000000' };
    expect(of('journald', entry).every((key) => key.startsWith('linux_logs '))).toBe(true);
  });
});

describe('a stored key', () => {
  it('is read back in its two parts', () => {
    expect(readArrivalKey('windows_sysmon windows||dns_query')).toEqual({
      feed: 'windows_sysmon',
      logsource: 'windows||dns_query',
    });
  });

  it('is nothing when another version wrote it', () => {
    expect(readArrivalKey('macos_logs macos||process_creation')).toBeNull();
    expect(readArrivalKey('')).toBeNull();
  });
});
