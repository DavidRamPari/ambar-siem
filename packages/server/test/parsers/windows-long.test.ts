/**
 * An event of Windows that whoever runs a command made long (S69). Windows takes 32,767
 * characters in a command. Fluent Bit writes the text of an event twice, in `Message` and in
 * `EventData`, and as JSON a quote takes two characters and a letter that is not of English six.
 * So a command with some five thousand of those made a line of more than 65,536 characters, which
 * was rejected: for the rules it did not run. The same with a script of PowerShell, which comes in
 * pieces of up to 20,000 characters whatever anybody wants. Once read, a field was looked at up to
 * 8,192 characters, and what came after was as good as not there (S70).
 */
import { join } from 'node:path';
import { MAX_MESSAGE_LENGTH, type NormalizedEvent } from '@centinela/shared';
import { beforeAll, describe, expect, it } from 'vitest';
import { createDetector, loadRuleSet } from '../../src/detection/index.js';
import { MAX_FIELD_LENGTH, MAX_LINE_LENGTH } from '../../src/parsers/common.js';
import { MAX_JSON_LINE_LENGTH } from '../../src/parsers/json-line.js';
import { sysmonParser, windowsEventParser } from '../../src/parsers/windows/index.js';
import { repoRoot } from '../../src/paths.js';
import type { IngestContext, Parser } from '../../src/pipeline/types.js';

const ctx: IngestContext = {
  source: 'windows_event',
  host: 'ws-0187',
  receivedAt: new Date('2026-12-27T15:00:00Z'),
  timezone: 'UTC',
};

interface Provider {
  name: string;
  channel: string;
}
const SYSMON: Provider = {
  name: 'Microsoft-Windows-Sysmon',
  channel: 'Microsoft-Windows-Sysmon/Operational',
};
const SECURITY: Provider = {
  name: 'Microsoft-Windows-Security-Auditing',
  channel: 'Security',
};
const POWERSHELL: Provider = {
  name: 'Microsoft-Windows-PowerShell',
  channel: 'Microsoft-Windows-PowerShell/Operational',
};

/** The record that Fluent Bit makes of an event, with the text that Windows writes of it. */
function written({ name, channel }: Provider, eventId: number, data: Record<string, unknown>) {
  const text = Object.entries(data).map(([key, value]) => `${key}: ${String(value)}`);
  const record = {
    ProviderName: name,
    ProviderGuid: '{5770385F-C22A-43E0-BF4C-06F5698FFBD9}',
    Qualifiers: '',
    EventID: eventId,
    Version: 5,
    Level: 4,
    Task: 1,
    Opcode: 0,
    Keywords: '0x8020000000000000',
    TimeCreated: '2026-12-27 09:59:07 -0500',
    EventRecordID: 98213,
    ActivityID: '',
    RelatedActivityID: '',
    ProcessID: 652,
    ThreadID: 4120,
    Channel: channel,
    Computer: 'ws-0187',
    UserID: 'NT AUTHORITY\\SYSTEM',
    Message: text.join('\r\n'),
    EventData: data,
  };
  return JSON.stringify(record).replace(
    /[\u0080-\uffff]/g,
    (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`,
  );
}

const COMMAND = 'whoami.exe /priv';
const process = (command: string) => ({
  RuleName: '-',
  UtcTime: '2026-12-27 14:59:07.130',
  ProcessGuid: '{5A2C9F10-E8FA-6718-9E41-58A7B2550000}',
  ProcessId: 7412,
  Image: 'C:\\Windows\\System32\\whoami.exe',
  OriginalFileName: 'whoami.exe',
  CommandLine: command,
  User: 'ACME\\ana.quispe',
  IntegrityLevel: 'High',
  ParentImage: 'C:\\Windows\\System32\\cmd.exe',
  ParentCommandLine: 'cmd.exe',
});

/** What Windows takes in a command, but for the one that runs. */
const ROOM = 32_767 - COMMAND.length - 1;

describe('an event of Windows that somebody made long', () => {
  const rulesDir = join(repoRoot, 'rules');
  let titles: Map<string, string>;
  beforeAll(() => {
    titles = new Map(loadRuleSet(rulesDir).rules.map(({ meta }) => [meta.id, meta.title]));
  });

  function read(parser: Parser, line: string) {
    const result = parser.parse(line, { ...ctx, source: parser.source });
    if (!result.ok) throw new Error(`rejected: ${result.reason}`);
    return result.event;
  }

  function rulesFor(line: string): string[] {
    const event: NormalizedEvent = {
      ...read(windowsEventParser, line),
      id: '01930f6e-8a4b-7c2d-9e1f-000000000001',
      ingestedAt: ctx.receivedAt.toISOString(),
    };
    return createDetector({ rulesDir })
      .process(event)
      .map(({ rule }) => titles.get(rule.id) ?? rule.id)
      .sort();
  }

  it.each([
    ['5,500 letters that are not of English', 'é'.repeat(5_500)],
    ['17,000 quotes', '"'.repeat(17_000)],
    ['as many letters as Windows takes', 'x'.repeat(ROOM)],
    ['as many that take six characters', '漢'.repeat(ROOM)],
    ['as many that are not letters', '\u0001'.repeat(ROOM)],
  ])('is read, and the rules see what ran: %s', (_name, padding) => {
    const line = written(SYSMON, 1, process(`${COMMAND} ${padding}`));
    expect(line.length).toBeGreaterThan(MAX_LINE_LENGTH);
    expect(line.length).toBeLessThan(MAX_JSON_LINE_LENGTH);
    for (const parser of [windowsEventParser, sysmonParser]) {
      const event = read(parser, line);
      expect(event).toMatchObject({
        host: 'ws-0187',
        action: 'process_start',
        user: 'ana.quispe',
        fields: { Image: 'C:\\Windows\\System32\\whoami.exe' },
      });
      expect(event.fields.CommandLine).toBe(`${COMMAND} ${padding}`.slice(0, MAX_FIELD_LENGTH));
      expect(event.fields).not.toHaveProperty(['log.flags']);
    }
    const plain = rulesFor(written(SYSMON, 1, process(COMMAND)));
    expect(plain).toContain('Security Privileges Enumeration Via Whoami.EXE');
    expect(rulesFor(line)).toEqual(expect.arrayContaining(plain));
  });

  it.each([
    ['20,000 letters', 'x'.repeat(20_000)],
    ['20,000 spaces', ' '.repeat(20_000)],
    ['20,000 quotes', '"'.repeat(20_000)],
    ['20,000 that are not of English', 'é'.repeat(20_000)],
    ['as many letters as Windows takes', 'x'.repeat(ROOM)],
  ])('is read to its end, and the rules see what is behind %s', (_name, padding) => {
    const command = `whoami.exe ${padding} /priv`;
    const line = written(SYSMON, 1, process(command));
    for (const parser of [windowsEventParser, sysmonParser]) {
      const { fields } = read(parser, line);
      expect(fields).toMatchObject({ CommandLine: command, 'process.command_line': command });
      expect(fields).not.toHaveProperty(['log.flags']);
    }
    const plain = rulesFor(written(SYSMON, 1, process(COMMAND)));
    expect(rulesFor(line)).toEqual(expect.arrayContaining(plain));
  });

  it('is read when Windows itself writes it, in the Security log', () => {
    const line = written(SECURITY, 4688, {
      SubjectUserSid: 'S-1-5-21-1-2-3-1104',
      SubjectUserName: 'ana.quispe',
      SubjectDomainName: 'ACME',
      SubjectLogonId: '0x3e7',
      NewProcessId: '0x1cf4',
      NewProcessName: 'C:\\Windows\\System32\\whoami.exe',
      CommandLine: `${COMMAND} ${'é'.repeat(5_500)}`,
      ParentProcessName: 'C:\\Windows\\System32\\cmd.exe',
    });
    expect(line.length).toBeGreaterThan(MAX_LINE_LENGTH);
    expect(rulesFor(line)).toContain('Security Privileges Enumeration Via Whoami.EXE');
  });

  it.each([
    ['before', (lines: string) => `Invoke-Mimikatz -DumpCreds\r\n${lines}`],
    ['after', (lines: string) => `${lines}Invoke-Mimikatz -DumpCreds`],
  ])(
    'is read when it is a piece of a script, as PowerShell cuts it: %s the rest',
    (_at, script) => {
      // A script of somebody who writes with quotes and has comments in another alphabet.
      const lines = 'Write-Host "Проверка"\r\n'.repeat(1_000).slice(0, 19_900);
      const line = written(POWERSHELL, 4104, {
        MessageNumber: 1,
        MessageTotal: 1,
        ScriptBlockText: script(lines),
        ScriptBlockId: '5a2c9f10-e8fa-6718-9e41-58a7b2550000',
        Path: '',
      });
      expect(line.length).toBeGreaterThan(MAX_LINE_LENGTH);
      expect(rulesFor(line)).toContain('Malicious PowerShell Keywords');
    },
  );

  it('is read up to a megabyte, and says that it was cut', () => {
    const data = { ...process(COMMAND), Hashes: 'x'.repeat(MAX_JSON_LINE_LENGTH) };
    const line = JSON.stringify({
      ProviderName: SYSMON.name,
      EventID: 1,
      TimeCreated: '2026-12-27 09:59:07 -0500',
      Channel: SYSMON.channel,
      Computer: 'ws-0187',
      EventData: data,
    });
    const event = read(windowsEventParser, line);
    expect(event.fields).toMatchObject({ CommandLine: COMMAND, 'log.flags': 'truncated' });
    expect(event.message).toHaveLength(MAX_MESSAGE_LENGTH);
  });
});
