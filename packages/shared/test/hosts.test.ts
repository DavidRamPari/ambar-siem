/**
 * Host schemas, system alerts and the Fluent Bit setup commands (S14): what the hosts API
 * accepts, and the values the configuration file and the add-host screen share.
 */
import { describe, expect, it } from 'vitest';
import {
  ALERT_RULE_TYPES,
  BUILT_IN_WINDOWS_CHANNELS,
  FLUENT_BIT_FILE,
  FLUENT_BIT_STATE_DIR,
  RULE_TYPES,
  SHIPPER_SOURCES,
  WINDOWS_CHANNELS,
  alertSchema,
  deviceCreateBodySchema,
  fluentBitCommands,
  fluentBitRemoval,
  hostCreateBodySchema,
  hostNameParamsSchema,
  hostNameSchema,
  ingestQuerySchema,
  hostPatchBodySchema,
  isMonitorId,
  monitorMetaSchema,
  ruleMetaSchema,
  sameEventsMessage,
  sourcesWithSameEvents,
  windowsAuditCommands,
} from '../src/index.js';
import { validAlert, validRule } from './fixtures.js';

const linux = {
  name: 'web-01',
  system: 'linux',
  sources: ['linux_auth', 'nginx_access'],
  serverUrl: 'https://siem.example.org',
} as const;
const device = { name: 'fw-01', address: '10.20.0.1', kind: 'fortigate', timezone: 'UTC' } as const;

describe('host schemas', () => {
  it('take host names as the ingest endpoint does', () => {
    // Surrounding whitespace is trimmed, as the ingest endpoint does; inside, it is refused.
    expect(hostNameSchema.parse(' web-01.example.org\n')).toBe('web-01.example.org');
    for (const bad of ['', 'web 01', 'web\n01', 'a/b', '<b>', 'x'.repeat(256), 'ñandú']) {
      expect(hostNameSchema.safeParse(bad).success, bad).toBe(false);
    }
  });

  it('take no name that the address of its page cannot have (review)', () => {
    // A browser reads them as "this folder" and "the one above": what the dashboard asks for
    // `/api/hosts/..` goes to `/api/`, so such a host could be added and never changed or retired.
    for (const name of ['.', '..']) {
      expect(
        new URL(`/api/hosts/${encodeURIComponent(name)}/retire`, 'https://siem.example').pathname,
      ).not.toContain(name);
      expect(hostNameSchema.safeParse(name).success, name).toBe(false);
      expect(hostCreateBodySchema.safeParse({ ...linux, name }).success, name).toBe(false);
      expect(deviceCreateBodySchema.safeParse({ ...device, name }).success, name).toBe(false);
      expect(ingestQuerySchema.safeParse({ source: 'linux_auth', host: name }).success).toBe(false);
      // One that is there since before can still be named by a program that writes its address.
      expect(hostNameParamsSchema.parse({ name })).toEqual({ name });
    }
    for (const name of ['...', 'a..b', '.a', 'web-01.', '-']) {
      expect(hostNameSchema.parse(name)).toBe(name);
      expect(
        new URL(`/api/hosts/${encodeURIComponent(name)}`, 'https://siem.example').pathname,
      ).toBe(`/api/hosts/${name}`);
    }
  });

  it('accept a Linux host with its sources and a Windows host with its channels', () => {
    expect(hostCreateBodySchema.parse(linux)).toEqual(linux);
    expect(
      hostCreateBodySchema.parse({
        name: 'ws-0187',
        system: 'windows',
        sources: ['windows_event'],
        channels: ['security', 'sysmon'],
        serverUrl: 'https://siem.example.org',
      }).channels,
    ).toEqual(['security', 'sysmon']);
  });

  it('accept every Windows channel at once', () => {
    expect(
      hostCreateBodySchema.parse({
        name: 'ws-0187',
        system: 'windows',
        sources: ['windows_event'],
        channels: [...WINDOWS_CHANNELS],
        serverUrl: 'https://siem.example.org',
      }).channels,
    ).toEqual(['security', 'system', 'powershell', 'defender', 'openssh', 'sysmon']);
  });

  it('know which channels a Windows has without installing anything: all but Sysmon', () => {
    expect(WINDOWS_CHANNELS.filter((c) => !BUILT_IN_WINDOWS_CHANNELS.includes(c))).toEqual([
      'sysmon',
    ]);
  });

  it.each([
    ['a Windows source on Linux', { sources: ['windows_event'] }],
    [
      'a Linux source on Windows',
      { system: 'windows', sources: ['linux_auth'], channels: ['security'] },
    ],
    ['a source twice', { sources: ['linux_auth', 'linux_auth'] }],
    ['the auth log and the journal together', { sources: ['linux_auth', 'journald'] }],
    ['every Linux source', { sources: [...SHIPPER_SOURCES.linux] }],
    ['the journal on Windows', { system: 'windows', sources: ['journald'], channels: ['sysmon'] }],
    ['Sysmon for Linux, which the journal carries', { sources: ['sysmon_linux'] }],
    ['no source', { sources: [] }],
    ['channels on Linux', { channels: ['security'] }],
    ['Windows without channels', { system: 'windows', sources: ['windows_event'] }],
    ['an unknown channel', { system: 'windows', sources: ['windows_event'], channels: ['dns'] }],
    ['an unknown key', { token: 'cnt_x' }],
    ['a server address over 2,048 characters', { serverUrl: `https://${'a'.repeat(2048)}` }],
  ])('refuse %s', (_name, change) => {
    expect(hostCreateBodySchema.safeParse({ ...linux, ...change }).success).toBe(false);
  });

  it('accept the systemd journal in place of the auth log, and say why not both', () => {
    for (const sources of [['journald'], ['journald', 'nginx_access', 'apache_access']]) {
      expect(hostCreateBodySchema.parse({ ...linux, sources }).sources).toEqual(sources);
    }
    const both = hostCreateBodySchema.safeParse({ ...linux, sources: ['journald', 'linux_auth'] });
    expect(both.error?.issues).toEqual([
      expect.objectContaining({
        path: ['sources'],
        message: 'linux_auth and journald carry the same events: choose one',
      }),
    ]);
    expect(sourcesWithSameEvents(['journald', 'nginx_access', 'linux_auth'])).toEqual([
      'linux_auth',
      'journald',
    ]);
    expect(sourcesWithSameEvents(['journald', 'nginx_access'])).toBeUndefined();
    expect(sourcesWithSameEvents([])).toBeUndefined();
    expect(sameEventsMessage(['linux_auth', 'journald'])).toBe(
      'linux_auth and journald carry the same events: choose one',
    );
  });

  it('take a limit from a minute to a year, or null, and a note up to 1,000 characters', () => {
    expect(hostPatchBodySchema.parse({ silentAfterSeconds: null })).toEqual({
      silentAfterSeconds: null,
    });
    expect(hostPatchBodySchema.parse({ silentAfterSeconds: 60, note: 'n'.repeat(1000) })).toEqual({
      silentAfterSeconds: 60,
      note: 'n'.repeat(1000),
    });
    for (const bad of [
      {},
      { silentAfterSeconds: 59 },
      { silentAfterSeconds: 31_536_001 },
      { note: 'n'.repeat(1001) },
      { other: 1 },
    ]) {
      expect(hostPatchBodySchema.safeParse(bad).success, JSON.stringify(bad)).toBe(false);
    }
  });
});

describe('system alerts', () => {
  it('are an alert rule type, never a rule type', () => {
    expect(ALERT_RULE_TYPES).toEqual(['sigma', 'correlation', 'system']);
    expect(RULE_TYPES).toEqual(['sigma', 'correlation']);
    expect(
      alertSchema.parse({ ...validAlert, ruleType: 'system', ruleId: 'centinela-host-silent' })
        .ruleType,
    ).toBe('system');
    expect(ruleMetaSchema.safeParse({ ...validRule, type: 'system' }).success).toBe(false);
  });

  it('name a monitor with a centinela- id, never a rule id', () => {
    expect(isMonitorId('centinela-host-silent')).toBe(true);
    expect(isMonitorId('6c1f0b6e-5f5a-4e61-9a0e-1f2b3c4d5e6f')).toBe(false);
    expect(isMonitorId('centinela-')).toBe(false);
    expect(isMonitorId('centinela-Host')).toBe(false);
    expect(
      monitorMetaSchema.safeParse({
        id: 'centinela-host-silent',
        level: 'medium',
        title: { en: 'x', es: 'x' },
        description: { en: 'x', es: '' },
        techniques: ['T1685'],
        tactics: [],
      }).success,
    ).toBe(false);
  });
});

describe('Fluent Bit setup commands', () => {
  it('leave the file where its service reads it, for administrators only, on Linux', () => {
    expect(fluentBitCommands('linux')).toEqual({
      place: [
        'sudo install -d -m 700 /var/lib/fluent-bit/ambar',
        'sudo install -D -m 600 ambar.yaml /etc/fluent-bit/ambar.yaml && rm ambar.yaml',
      ].join('\n'),
      authority: 'sudo install -m 644 ambar-ca.crt /var/lib/fluent-bit/ambar/ && rm ambar-ca.crt',
      check: 'sudo /opt/fluent-bit/bin/fluent-bit --dry-run -c /etc/fluent-bit/ambar.yaml',
      service: [
        // What the steps of before 0.5 left, which would send everything twice.
        'if [ -e /etc/systemd/system/fluent-bit.service.d/ambar.conf ]; then sudo systemctl disable --now fluent-bit; sudo rm /etc/systemd/system/fluent-bit.service.d/ambar.conf /etc/fluent-bit/fluent-bit.yaml; fi',
        String.raw`printf '[Unit]\nDescription=What this machine sends to Ambar\nAfter=network.target\n\n[Service]\nExecStart=/opt/fluent-bit/bin/fluent-bit -c /etc/fluent-bit/ambar.yaml\nRestart=always\n\n[Install]\nWantedBy=multi-user.target\n' | sudo tee /etc/systemd/system/ambar-fluent-bit.service`,
        'sudo systemctl daemon-reload',
        'sudo systemctl enable ambar-fluent-bit',
        'sudo systemctl restart ambar-fluent-bit',
      ].join('\n'),
    });
  });

  it('use well-known SIDs on Windows, where the names of the groups change with the language', () => {
    expect(fluentBitCommands('windows')).toEqual({
      place: [
        String.raw`New-Item -ItemType Directory -Force "C:\Program Files\fluent-bit\ambar"`,
        String.raw`icacls "C:\Program Files\fluent-bit\ambar" /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F"`,
        String.raw`Move-Item -Force ambar.yaml "C:\Program Files\fluent-bit\ambar\ambar.yaml"`,
        String.raw`icacls "C:\Program Files\fluent-bit\ambar\ambar.yaml" /reset`,
      ].join('\n'),
      authority: String.raw`Copy-Item -Force ambar-ca.crt "C:\Program Files\fluent-bit\ambar"; if ($?) { Remove-Item ambar-ca.crt }`,
      check: String.raw`& "C:\Program Files\fluent-bit\bin\fluent-bit.exe" --dry-run -c "C:\Program Files\fluent-bit\ambar\ambar.yaml"`,
      service: [
        String.raw`if ((Get-CimInstance Win32_Service -Filter "Name='fluent-bit'").PathName -like '*C:\ProgramData\fluent-bit\fluent-bit.yaml*') { Stop-Service fluent-bit; sc.exe delete fluent-bit; Move-Item "C:\ProgramData\fluent-bit\ambar\*" "C:\Program Files\fluent-bit\ambar" -Exclude ambar-ca.crt; Remove-Item -Recurse -Force "C:\ProgramData\fluent-bit\fluent-bit.yaml", "C:\ProgramData\fluent-bit\ambar" }`,
        String.raw`if (Get-Service ambar-fluent-bit -ErrorAction Ignore) { Set-Service ambar-fluent-bit -StartupType Automatic } else { New-Service ambar-fluent-bit -StartupType Automatic -BinaryPathName '"C:\Program Files\fluent-bit\bin\fluent-bit.exe" -c "C:\Program Files\fluent-bit\ambar\ambar.yaml"' }`,
        'Restart-Service ambar-fluent-bit',
      ].join('\n'),
    });
  });

  // Windows keeps the name of a service that was deleted until each program that has it open closes
  // it, and the Services window is one. Adding a host again deleted it and made it again (S90).
  it('delete on Windows only what they do not make again', () => {
    const lines = fluentBitCommands('windows').service.split('\n');
    expect(lines.filter((line) => /delete ambar-fluent-bit/.test(line))).toEqual([]);
    expect(fluentBitRemoval('windows')).toContain('sc.exe delete ambar-fluent-bit');
  });

  it('name the logs that a Windows does not have, before Fluent Bit reads the file', () => {
    expect(
      fluentBitCommands('windows', ['security', 'defender', 'sysmon']).check.split('\n'),
    ).toEqual([
      '$logs = wevtutil el',
      '"Security", "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-Sysmon/Operational" | Where-Object { $_ -notin $logs }',
      expect.stringContaining('--dry-run'),
    ]);
  });

  // Somebody may send logs to another place with Fluent Bit already: its service and its file are
  // not touched by the steps nor by the ones that take Ámbar out (S78).
  it.each(['linux', 'windows'] as const)('touch nothing of another Fluent Bit on %s', (system) => {
    const { place, authority, check, service } = fluentBitCommands(system);
    const all = [place, authority, check, service, fluentBitRemoval(system)].join('\n').split('\n');
    // These two look first whether that service reads the file of an Ámbar of before: one of the
    // steps, and one of what takes it out.
    const guarded = all.filter((line) => /^if [([].*(ambar\.conf|fluent-bit\.yaml)/.test(line));
    expect(guarded).toHaveLength(2);
    const rest = all.filter((line) => !guarded.includes(line)).join('\n');
    expect(rest).not.toMatch(/fluent-bit\.(yaml|conf|service\.d)/);
    expect(rest).not.toMatch(/(systemctl [a-z -]+|Service|delete) fluent-bit\b/);
  });

  // Any account of a Windows can make a folder in C:\ProgramData. Whoever makes it is its owner, and
  // an owner takes back whatever icacls takes away: they read the key, and write what the service
  // does as SYSTEM (S87).
  it('leave nothing on Windows where any account can have made the folder before', () => {
    const { place, authority, check, service } = fluentBitCommands('windows', WINDOWS_CHANNELS);
    const lines = [place, authority, check, service].join('\n').split('\n');
    const ofBefore = lines.filter((line) => line.includes('ProgramData'));
    // The only one looks for what an Ámbar of before left there, and leaves nothing.
    expect(ofBefore).toEqual([
      expect.stringMatching(/^if .*fluent-bit\.yaml.*Remove-Item [^;]*}$/),
    ]);
    for (const path of [FLUENT_BIT_STATE_DIR.windows, FLUENT_BIT_FILE.windows])
      expect(path.startsWith('C:\\Program Files\\')).toBe(true);
  });

  it('take its place in each log to the folder of now, only when it goes on sending', () => {
    const moved = String.raw`Move-Item "C:\ProgramData\fluent-bit\ambar\*" "${FLUENT_BIT_STATE_DIR.windows}" -Exclude ambar-ca.crt; `;
    const [again] = fluentBitCommands('windows').service.split('\n');
    const [out] = fluentBitRemoval('windows').split('\n');
    expect(again).toContain(`sc.exe delete fluent-bit; ${moved}Remove-Item`);
    expect(out).toBe(again?.replace(moved, ''));
  });
});

describe('what a Windows is asked to write down', () => {
  it('is each thing by its GUID, because the names change with the language', () => {
    const text = windowsAuditCommands(['security', 'sysmon']) ?? '';
    expect(text.split('\n').slice(0, 2)).toEqual(['@(', "  '0CCE9215' # Logon"]);
    expect(text).toContain(
      ') | ForEach-Object {\n  auditpol /set /subcategory:"{$_-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable\n}',
    );
    const asked = [...text.matchAll(/^ {2}'(0CCE92[0-9A-F]{2})' # (.+)$/gm)];
    expect(asked).toHaveLength(11);
    expect(new Set(asked.map(([, guid]) => guid)).size).toBe(asked.length);
    // The sign-ins of a domain, which only its controllers see.
    expect(asked.map(([, , name]) => name)).toEqual(
      expect.arrayContaining(['Credential Validation', 'Kerberos Authentication Service']),
    );
  });

  it('asks for the programs that start when there is no Sysmon to say it', () => {
    const text = windowsAuditCommands(['security']) ?? '';
    expect(text).toContain("  '0CCE922B' # Process Creation");
    expect(text).toContain(
      String.raw`reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f`,
    );
    expect(windowsAuditCommands(['security', 'sysmon'])).not.toMatch(/Process ?Creation/);
  });

  it('asks for whole scripts only of a host that sends the log of PowerShell', () => {
    const scripts = String.raw`reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f`;
    expect(windowsAuditCommands(['powershell'])).toBe(scripts);
    expect(windowsAuditCommands([...WINDOWS_CHANNELS])).toContain(scripts);
    expect(windowsAuditCommands(['security'])).not.toContain('ScriptBlockLogging');
  });

  it('is nothing for the channels that Windows writes by itself', () => {
    expect(windowsAuditCommands(['system', 'defender', 'openssh', 'sysmon'])).toBeNull();
    expect(windowsAuditCommands([])).toBeNull();
  });
});
