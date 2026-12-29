/**
 * The rules that look at the data of an event as one text (`Data`), or at the process of a logon
 * (`LogonProcessName`), on the event each one is for, in each way a program writes it: the page
 * that reads an event log, `evtx_dump`, Fluent Bit and Winlogbeat. S73 changed how both fields
 * are read; the review before the next version found that nothing a rule saw was lost, and that
 * Winlogbeat's way had no `Data` in a log that is not Application's.
 */
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { EventView } from '../../src/detection/event-view.js';
import { loadRuleSet } from '../../src/detection/index.js';
import { windowsEventParser } from '../../src/parsers/windows/index.js';
import { repoRoot } from '../../src/paths.js';

const ruleSet = loadRuleSet(join(repoRoot, 'rules'));
const fileOf = (path: string): string => path.split('/').pop() ?? path;

interface Case {
  rule: string;
  provider: string;
  channel: string;
  id: number;
  /** The data without names, in their order. */
  texts?: string[];
  /** The data with names. */
  named?: Record<string, string>;
}

const APPLICATION = 'Application';
const EXCHANGE = { provider: 'MSExchange CmdletLogs', channel: 'MSExchange Management' };
const SECURITY = { provider: 'Microsoft-Windows-Security-Auditing', channel: 'Security' };
const MSI = { provider: 'MsiInstaller', channel: APPLICATION };
const SQL_AUDIT = { provider: 'MSSQLSERVER$AUDIT', channel: APPLICATION, id: 33205 };

/** SQL Server writes what its audit saw as one text, a name and a value in each line. */
const audit = (...lines: string[]): string[] => [
  [
    'audit_schema_version:1',
    'event_time:2026-12-28 12:00:00.1234567',
    'action_id:AL',
    'succeeded:true',
    'server_principal_name:CONTOSO\\ana',
    'database_name:master',
    ...lines,
    'additional_information:',
  ].join('\n'),
];

/** An installer, and what else Windows says of it. */
const installed = (path: string): string[] => [
  path,
  '2128',
  '(NULL)',
  '(NULL)',
  '(NULL)',
  '(NULL)',
];

const CASES: Case[] = [
  {
    rule: 'win_vul_cve_2021_41379.yml',
    ...MSI,
    id: 1033,
    texts: ['test pkg', '1.0.0', '1033', '1603', 'Microsoft', '(NULL)'],
  },
  {
    rule: 'win_exchange_cve_2021_42321.yml',
    ...EXCHANGE,
    id: 6,
    texts: [
      'Get-App',
      '-Mailbox "ana"',
      'contoso.local/Users/ana',
      'S-1-5-21-1-2-3-1104',
      'Remote-PowerShell-Unknown',
      '4736 w3wp#MSExchangePowerShellAppPool',
      '44',
      'Cmdlet failed. Cmdlet Get-App, parameters -Mailbox "ana".',
    ],
  },
  {
    rule: 'win_exchange_cve_2021_42321.yml',
    ...EXCHANGE,
    id: 8,
    texts: ['Task Get-App throwing unhandled exception: System.InvalidCastException: no', 'x'],
  },
  {
    rule: 'win_exchange_transportagent_failed.yml',
    ...EXCHANGE,
    id: 6,
    texts: [
      'Install-TransportAgent',
      '-Name "x" -TransportAgentFactory "y" -AssemblyPath "c:\\z.dll"',
      'contoso.local/Users/ana',
      'System.Exception',
    ],
  },
  {
    rule: 'win_application_error_exploit_cve_2024_49113_ldap_nightmare.yml',
    provider: 'Application Error',
    channel: APPLICATION,
    id: 1000,
    texts: ['lsass.exe', '10.0.20348.2849', '5ac1c23f', 'WLDAP32.dll', 'c0000005', '2a4'],
  },
  {
    rule: 'win_application_error_exploit_cve_2024_49113_ldap_nightmare.yml',
    provider: 'Application Error',
    channel: APPLICATION,
    id: 1000,
    named: { AppName: 'lsass.exe', ModuleName: 'WLDAP32.dll', ExceptionCode: 'c0000005' },
  },
  {
    rule: 'win_wsus_exploit_cve_2025_59287.yml',
    provider: 'Windows Server Update Services',
    channel: APPLICATION,
    id: 7053,
    texts: [
      'The WSUS administration console has encountered an unexpected error. ' +
        "System.InvalidCastException -- Unable to cast object of type 'System.Windows.Data." +
        "ObjectDataProvider' to type 'System.Windows.Media.Brush'.\nSource\nMicrosoft.UpdateServices",
    ],
  },
  {
    rule: 'win_application_error_msmpeng_crash.yml',
    provider: 'Application Error',
    channel: APPLICATION,
    id: 1000,
    texts: ['MsMpEng.exe', '4.18.2008.9', '5f1b4f3c', 'mpengine.dll', '1.1.17500.4', 'c0000005'],
  },
  {
    rule: 'win_application_error_msmpeng_crash.yml',
    provider: 'Application Error',
    channel: APPLICATION,
    id: 1000,
    named: { AppName: 'MsMpEng.exe', ModuleName: 'mpengine.dll', ExceptionCode: 'c0000005' },
  },
  {
    rule: 'win_application_msmpeng_crash_wer.yml',
    provider: 'Windows Error Reporting',
    channel: APPLICATION,
    id: 1001,
    texts: ['1234', '4', 'APPCRASH', 'Not available', '0', 'MsMpEng.exe', 'mpengine.dll'],
  },
  {
    rule: 'win_esent_ntdsutil_abuse.yml',
    provider: 'ESENT',
    channel: APPLICATION,
    id: 216,
    texts: ['ntdsutil', '3940', '', 'C:\\Windows\\NTDS\\ntds.dit', 'C:\\$SNAP_1$\\NTDS\\ntds.dit'],
  },
  {
    rule: 'win_esent_ntdsutil_abuse_susp_location.yml',
    provider: 'ESENT',
    channel: APPLICATION,
    id: 325,
    texts: ['ntdsutil', '3940', '', 'C:\\Users\\Public\\dump\\Active Directory\\ntds.dit', '1'],
  },
  {
    rule: 'win_esent_ntdsutil_abuse_susp_location.yml',
    provider: 'ESENT',
    channel: APPLICATION,
    id: 325,
    texts: ['ntdsutil', '3940', '', 'E:\\ntds.dit', '1'],
  },
  // Each place that the rule calls suspicious. As JSON, where each `\` is two, the first was never
  // seen and the second, a share of the network, was every path there is (S73-04).
  ...[
    'C:\\Windows\\TEMP\\a.msi',
    '\\\\192.0.2.7\\share\\a.msi',
    'C:\\Users\\ana\\Desktop\\a.msi',
    'C:\\PerfLogs\\a.msi',
    'C:\\Users\\Public\\a.msi',
  ].map((path) => ({
    rule: 'win_msi_install_from_susp_locations.yml',
    ...MSI,
    id: 1040,
    texts: installed(path),
  })),
  {
    rule: 'win_msi_install_from_web.yml',
    ...MSI,
    id: 1042,
    texts: installed('http://192.0.2.7/a.msi'),
  },
  {
    rule: 'win_mssql_add_sysadmin_account.yml',
    ...SQL_AUDIT,
    texts: audit(
      'object_name:sysadmin',
      'statement:alter server role [sysadmin] add member [CONTOSO\\eva]',
    ),
  },
  {
    rule: 'win_mssql_destructive_query.yml',
    ...SQL_AUDIT,
    texts: audit('object_name:sales', 'statement:DROP TABLE sales'),
  },
  {
    rule: 'win_mssql_disable_audit_settings.yml',
    ...SQL_AUDIT,
    provider: 'MSSQL$SQLEXPRESS$AUDIT',
    texts: audit('object_name:Audit1', 'statement:ALTER SERVER AUDIT [Audit1] WITH (STATE = OFF)'),
  },
  {
    rule: 'win_mssql_sp_procoption_set.yml',
    ...SQL_AUDIT,
    texts: audit('object_name:sp_procoption', "statement:EXEC sp_procoption @ProcName = 'x'"),
  },
  {
    rule: 'win_mssql_xp_cmdshell_audit_log.yml',
    ...SQL_AUDIT,
    texts: audit('object_name:xp_cmdshell', "statement:EXEC xp_cmdshell 'whoami'"),
  },
  {
    rule: 'win_mssql_xp_cmdshell_change.yml',
    provider: 'MSSQLSERVER',
    channel: APPLICATION,
    id: 15457,
    texts: ['xp_cmdshell', '0', '1'],
  },
  {
    rule: 'win_mssql_failed_logon_from_external_network.yml',
    provider: 'MSSQLSERVER',
    channel: APPLICATION,
    id: 18456,
    texts: [
      'sa',
      ' Reason: Password did not match that for the login provided.',
      ' [CLIENT: 203.0.113.5]',
    ],
  },
  {
    rule: 'win_app_remote_access_tools_screenconnect_command_exec.yml',
    provider: 'ScreenConnect',
    channel: APPLICATION,
    id: 200,
    texts: ['Executed command of length: 6'],
  },
  {
    rule: 'win_app_remote_access_tools_screenconnect_file_transfer.yml',
    provider: 'ScreenConnect',
    channel: APPLICATION,
    id: 201,
    texts: ["Transferred files with action 'Transfer': a.exe"],
  },
  {
    rule: 'win_security_register_new_logon_process_by_rubeus.yml',
    ...SECURITY,
    id: 4611,
    named: { SubjectUserSid: 'S-1-5-18', LogonProcessName: 'User32LogonProcesss' },
  },
  {
    rule: 'win_security_overpass_the_hash.yml',
    ...SECURITY,
    id: 4624,
    named: {
      SubjectUserSid: 'S-1-5-21-1-2-3-1104',
      TargetUserName: 'ana',
      LogonType: '9',
      LogonProcessName: 'seclogo',
      AuthenticationPackageName: 'Negotiate',
    },
  },
  // Windows ends the name of these two with spaces, and the rules do not (S73-05).
  {
    rule: 'win_security_pass_the_hash_2.yml',
    ...SECURITY,
    id: 4624,
    named: {
      SubjectUserSid: 'S-1-0-0',
      TargetUserName: 'ana',
      LogonType: '3',
      LogonProcessName: 'NtLmSsp ',
      KeyLength: '0',
    },
  },
  {
    rule: 'win_security_pass_the_hash_2.yml',
    ...SECURITY,
    id: 4624,
    named: { TargetUserName: 'ana', LogonType: '9', LogonProcessName: 'seclogo' },
  },
  {
    rule: 'win_security_access_token_abuse.yml',
    ...SECURITY,
    id: 4624,
    named: {
      TargetUserName: 'ana',
      LogonType: '9',
      LogonProcessName: 'Advapi  ',
      AuthenticationPackageName: 'Negotiate',
      ImpersonationLevel: '%%1833',
    },
  },
];

const TIME = '2026-12-28T12:00:00.000Z';

/** The same event as each program writes it. */
function waysOf({ provider, channel, id, texts, named = {} }: Case): Array<[string, unknown]> {
  const nested = (data: unknown) => ({
    Event: {
      System: {
        Provider: { '#attributes': { Name: provider } },
        EventID: id,
        Channel: channel,
        Computer: 'pc-1',
        TimeCreated: { '#attributes': { SystemTime: TIME } },
      },
      EventData: data,
    },
  });
  const fluentBit = (data: object) => ({
    ProviderName: provider,
    EventID: id,
    Channel: channel,
    Computer: 'pc-1',
    TimeCreated: '2026-12-28 12:00:00 +0000',
    EventRecordID: 7,
    ...data,
  });
  const winlogbeat = (data: object) => ({
    '@timestamp': TIME,
    winlog: {
      event_id: String(id),
      channel,
      provider_name: provider,
      computer_name: 'pc-1',
      event_data: data,
    },
  });
  if (texts) {
    // Winlogbeat names what has no name by its place, and leaves out what is empty.
    const byPlace = texts.flatMap((text, at): Array<[string, string]> =>
      text === '' ? [] : [[`param${at + 1}`, text]],
    );
    return [
      ['the page that reads an event log', nested({ Data: texts, Binary: null })],
      ['evtx_dump', nested({ Data: { '#text': texts } })],
      ['Fluent Bit', fluentBit({ StringInserts: texts })],
      ['Winlogbeat', winlogbeat(Object.fromEntries(byPlace))],
    ];
  }
  const list = Object.entries(named).map(([Name, text]) => ({
    '#attributes': { Name },
    '#text': text,
  }));
  return [
    ['the page that reads an event log', nested(named)],
    ['evtx_dump', nested({ Data: list })],
    ['Fluent Bit', fluentBit({ EventData: named })],
    ['Winlogbeat', winlogbeat(named)],
  ];
}

function sees(rule: string, written: unknown): boolean {
  const parsed = windowsEventParser.parse(JSON.stringify(written), {
    source: 'windows_event',
    host: 'pc-1',
    receivedAt: new Date(TIME),
    timezone: 'UTC',
  });
  if (!parsed.ok) throw new Error(`rejected: ${parsed.reason}`);
  const event = { ...parsed.event, id: '01930f6e-8a4b-7c2d-9e1f-000000000001', ingestedAt: TIME };
  const view = new EventView(event);
  return ruleSet.router
    .route(event.logsources)
    .some(({ meta, detection }) => fileOf(meta.path) === rule && detection.matches(view));
}

describe('the rules that look at the data of a Windows event as one text', () => {
  it('have here the event that each one is for', () => {
    const asking = ruleSet.rules.flatMap(({ meta, compiled }) =>
      compiled?.kind === 'sigma' &&
      compiled.detection.fields.some((field) => field === 'Data' || field === 'LogonProcessName')
        ? [fileOf(meta.path)]
        : [],
    );
    // A rule that comes later and asks for one of them needs its event here.
    expect([...new Set(CASES.map(({ rule }) => rule))].sort()).toEqual(asking.sort());
  });

  const each = CASES.flatMap((one, at) =>
    waysOf(one).map(([way, written]) => ({ rule: one.rule, at, way, written })),
  );
  it.each(each)('$rule sees its event $at as $way writes it', ({ rule, written }) => {
    expect(sees(rule, written)).toBe(true);
  });

  it('does not take a path for a share of the network (S73-04)', () => {
    const one: Case = {
      rule: 'win_msi_install_from_susp_locations.yml',
      ...MSI,
      id: 1040,
      texts: installed('C:\\Program Files\\Google\\Update\\1.3.33.23\\GoogleUpdateHelper.msi'),
    };
    for (const [, written] of waysOf(one)) expect(sees(one.rule, written)).toBe(false);
  });
});

// Review of version 0.4.4, R04. Windows writes some values as a code, `%%8448`, and shows the text
// of that code in the language of the machine. So does Winlogbeat, in the document that it sends:
// of the 340 events of its own tests, read here from their log and from its documents, the rules
// said the same of all but the one with those codes. A rule of SigmaHQ asks for the code, which is
// the same on every Windows. DETECTION.md says so among the known gaps.
describe('a value that Windows writes as a code', () => {
  const policy = (changes: string): Case => ({
    rule: 'win_security_disable_event_auditing.yml',
    ...SECURITY,
    id: 4719,
    named: {
      SubcategoryGuid: '{0CCE9226-69AE-11D9-BED3-505054503030}',
      AuditPolicyChanges: changes,
    },
  });

  it('is seen as Windows wrote it, and not as Winlogbeat says it', () => {
    for (const [, written] of waysOf(policy('%%8448, %%8450'))) {
      expect(sees(policy('').rule, written)).toBe(true);
    }
    // What Winlogbeat 9 writes for the same event on a Windows in English.
    const [, said] = waysOf(policy('Success removed, Failure removed')).at(-1) ?? [];
    expect(sees(policy('').rule, said)).toBe(false);
  });

  it('is asked for by thirteen rules, as DETECTION.md says', () => {
    // Of the Security log and of Defender's. Elsewhere `%%` is of an address or of a command.
    const asking = ruleSet.rules.filter(
      ({ meta, source }) =>
        meta.origin === 'sigmahq' &&
        meta.logsource?.product === 'windows' &&
        meta.logsource.service !== undefined &&
        /%%\d{3,5}/.test(source),
    );
    expect(asking).toHaveLength(13);
  });
});
