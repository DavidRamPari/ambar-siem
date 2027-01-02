/**
 * Hosts (S14, ARCHITECTURE §8.3 and §9): what Centinela observes about each machine that
 * sends events, what an analyst states about it, and the request that adds a machine with
 * its token and its Fluent Bit configuration.
 */
import { z } from 'zod';
import { NOT_ADDRESSABLE, isAddressable } from './api.js';
import { ingestTokenSchema } from './auth.js';
import {
  sourceTypeSchema,
  utcTimestampSchema,
  WEB_LOG_SOURCES,
  type SourceType,
  type WebLogSource,
} from './events.js';

/** The name of a host as the list has it: letters, digits, ".", "_" and "-". */
const hostNameLettersSchema = z
  .string()
  .trim()
  .min(1)
  .max(255)
  .regex(/^[A-Za-z0-9._-]+$/, 'host may contain letters, digits, ".", "_" and "-"');

/**
 * The name of a host that is added or that sends, by the ingest endpoint's rule for `host`
 * (`ingestQuerySchema`). It is not "." nor "..", which the address of its page cannot have.
 */
export const hostNameSchema = hostNameLettersSchema.refine(isAddressable, NOT_ADDRESSABLE);

/**
 * `ok`: a signal within `silentAfterSeconds`; `silent`: none for longer; `waiting`: added
 * but nothing received yet; `retired`: somebody said that it is not going to send any more, and
 * it has not (S67). A host without a limit is never silent.
 */
export const HOST_STATUSES = ['ok', 'silent', 'waiting', 'retired'] as const;
export const hostStatusSchema = z.enum(HOST_STATUSES);
export type HostStatus = z.infer<typeof hostStatusSchema>;

/** A host without a stated limit is silent after a day without a signal. */
export const DEFAULT_SILENT_AFTER_SECONDS = 24 * 60 * 60;
export const MIN_SILENT_AFTER_SECONDS = 60;
export const MAX_SILENT_AFTER_SECONDS = 365 * 24 * 60 * 60;
export const MAX_HOST_NOTE_LENGTH = 1000;

export const hostSummarySchema = z.object({
  name: z.string().min(1),
  /** Source types it sends, from its delivery streams. */
  sources: z.array(sourceTypeSchema),
  /**
   * The ones that were chosen when it was added and of which nothing has ever come: a log that is
   * in another place, or that nobody writes. The others may come, and hide it (S68).
   */
  awaited: z.array(sourceTypeSchema),
  firstSeenAt: utcTimestampSchema.nullable(),
  /** When Centinela last received something from it. */
  lastSeenAt: utcTimestampSchema.nullable(),
  /** The newest event time it sent. */
  lastEventAt: utcTimestampSchema.nullable(),
  /** `lastSeenAt − lastEventAt`, in seconds: how far behind its events arrive. */
  lagSeconds: z.number().nullable(),
  eventsLast24h: z.number().int().nonnegative(),
  /**
   * Lines refused since it was first seen: lines Centinela could not read, or for another
   * host than the token allows (the name typed when it was added differs from the one in
   * its logs).
   */
  linesRejected: z.number().int().nonnegative(),
  /** When the last of them came, of those of the last thirty days; null for none (S59). */
  lastRejectedAt: utcTimestampSchema.nullable(),
  /** Null: never silent. */
  silentAfterSeconds: z.number().int().nullable(),
  note: z.string().nullable(),
  /** Whether an analyst added it or stated something about it. */
  declared: z.boolean(),
  /**
   * When somebody retired it, and who. One that has sent since then says so too, with the status
   * of any other host (S67).
   */
  retiredAt: utcTimestampSchema.nullable(),
  retiredBy: z.string().nullable(),
  status: hostStatusSchema,
});
export type HostSummary = z.infer<typeof hostSummarySchema>;

export const hostListSchema = z.object({ items: z.array(hostSummarySchema) });
export type HostList = z.infer<typeof hostListSchema>;

/**
 * What still lets a retired host send, because it is not only of that host (S67): a key that is
 * also of others, by its label; `INGEST_TOKEN`; or a connector, which goes on asking for its log.
 */
export const stillAllowedSchema = z.object({
  by: z.enum(['token', 'environment', 'connector']),
  /** The label of the key; null for the others. */
  label: z.string().nullable(),
});
export type StillAllowed = z.infer<typeof stillAllowedSchema>;

/** `POST /api/hosts/:name/retire`: what was done, and what it could not do. */
export const hostRetiredSchema = z.object({
  host: hostSummarySchema,
  /** Keys that were only of this host, and are not valid any more. */
  revoked: z.number().int().nonnegative(),
  stillAllowed: z.array(stillAllowedSchema),
});
export type HostRetired = z.infer<typeof hostRetiredSchema>;

/** In the address of a request: one that got another name before that rule can still be named. */
export const hostNameParamsSchema = z.object({ name: hostNameLettersSchema });

/** How many lines are kept of the first ones of a reason, and as many of the last ones (S59). */
export const UNREAD_KEPT_AT_EACH_END = 3;

/** A line that could not be read, as it came: whoever sends it writes what they want in it. */
export const unreadSampleSchema = z.object({
  /** When it came. */
  at: utcTimestampSchema,
  text: z.string(),
  /** It was longer, and this is how it began. */
  cut: z.boolean(),
});
export type UnreadSample = z.infer<typeof unreadSampleSchema>;

/**
 * What a host sent in the last thirty days that is no event, by its log and by the reason (S59).
 * No rule saw these lines and no search finds them. The last ones first.
 */
export const unreadLinesSchema = z.object({
  items: z.array(
    z.object({
      source: z.string(),
      /** As whoever sent them was told. */
      reason: z.string(),
      lines: z.number().int().positive(),
      firstAt: utcTimestampSchema,
      lastAt: utcTimestampSchema,
      /** The first ones and the last ones, the oldest first. */
      samples: z.array(unreadSampleSchema),
    }),
  ),
});
export type UnreadLines = z.infer<typeof unreadLinesSchema>;

export const hostPatchBodySchema = z
  .object({
    silentAfterSeconds: z
      .number()
      .int()
      .min(MIN_SILENT_AFTER_SECONDS)
      .max(MAX_SILENT_AFTER_SECONDS)
      .nullable()
      .optional(),
    note: z.string().max(MAX_HOST_NOTE_LENGTH).nullable().optional(),
  })
  .strict()
  .refine((body) => body.silentAfterSeconds !== undefined || body.note !== undefined, {
    message: 'send silentAfterSeconds, note or both',
  });
export type HostPatchBody = z.infer<typeof hostPatchBodySchema>;

export const SHIPPER_SYSTEMS = ['linux', 'windows'] as const;
export const shipperSystemSchema = z.enum(SHIPPER_SYSTEMS);
export type ShipperSystem = z.infer<typeof shipperSystemSchema>;

/** What Fluent Bit reads on each system (ARCHITECTURE §2.5). */
export const SHIPPER_SOURCES: Readonly<Record<ShipperSystem, readonly SourceType[]>> = {
  linux: ['linux_auth', 'journald', ...WEB_LOG_SOURCES],
  windows: ['windows_event'],
};

/**
 * Where each web log is when nobody says another place (S68): on Debian and Ubuntu first, then on
 * Red Hat and its family. A server with several sites has a log of each, and Apache one more for
 * HTTPS, so it is every file that says `access` in its name. One that was rotated has another
 * ending (`access.log.1`), and is not among them.
 */
export const WEB_LOG_PATHS: Readonly<Record<WebLogSource, readonly string[]>> = {
  nginx_access: ['/var/log/nginx/*access*.log'],
  apache_access: [
    '/var/log/apache2/*access*.log',
    '/var/log/httpd/*access*.log',
    '/var/log/httpd/*access_log',
  ],
  caddy_access: ['/var/log/caddy/*access*.log'],
  traefik_access: ['/var/log/traefik/*access*.log'],
};

/** How many paths a log can have, and how long each can be. */
export const MAX_LOG_PATHS = 16;
export const MAX_LOG_PATH_LENGTH = 512;

/**
 * The whole path of a log, where `*` and `?` stand for part of a name, as Fluent Bit reads it: a
 * comma would begin another one, and `${` a variable of its configuration.
 */
const LOG_PATH = /^(?:\/[\p{L}\p{N}._@+~=:*?-]+)+$/u;
export const logPathSchema = z
  .string()
  .trim()
  .max(MAX_LOG_PATH_LENGTH)
  .regex(LOG_PATH, 'a path begins with "/" and may contain letters, digits and ._@+~=:*?-')
  .refine((path) => !/\/\.{1,2}(?:\/|$)/.test(path), 'write the path without "." or ".."');

/** The paths in what somebody wrote, with commas, spaces or lines between them. */
export const splitPaths = (text: string): string[] => [
  ...new Set(text.split(/[\s,]+/u).filter((path) => path !== '')),
];

/**
 * Sources of one host that carry the same events. The systemd journal holds what
 * `/var/log/auth.log` holds (sshd, sudo and the rest log to both where both exist), so a
 * host that sent the two would have every sign-in stored twice, and a rule that counts
 * failures would reach its threshold with half of them. A host reads one of the pair.
 */
export const SAME_EVENTS_SOURCES: ReadonlyArray<readonly [SourceType, SourceType]> = [
  ['linux_auth', 'journald'],
];

/** The first pair of `sources` that carry the same events, if any. */
export function sourcesWithSameEvents(
  sources: readonly SourceType[],
): readonly [SourceType, SourceType] | undefined {
  return SAME_EVENTS_SOURCES.find(([a, b]) => sources.includes(a) && sources.includes(b));
}

/** Why a host cannot read both sources of such a pair, in the API's words. */
export function sameEventsMessage(pair: readonly [SourceType, SourceType]): string {
  return `${pair[0]} and ${pair[1]} carry the same events: choose one`;
}

/** Windows channels Fluent Bit reads into `windows_event`, in the order the form offers them. */
export const WINDOWS_CHANNELS = [
  'security',
  'system',
  'powershell',
  'defender',
  'openssh',
  'sysmon',
] as const;
export const windowsChannelSchema = z.enum(WINDOWS_CHANNELS);
export type WindowsChannel = z.infer<typeof windowsChannelSchema>;

/**
 * The channel of each choice, as Windows names it. `powershell` is Windows PowerShell's:
 * PowerShell 7 writes to `PowerShellCore/Operational`, which exists only where its event
 * provider was registered.
 */
export const WINDOWS_CHANNEL_NAMES: Readonly<Record<WindowsChannel, string>> = {
  security: 'Security',
  system: 'System',
  powershell: 'Microsoft-Windows-PowerShell/Operational',
  defender: 'Microsoft-Windows-Windows Defender/Operational',
  openssh: 'OpenSSH/Operational',
  sysmon: 'Microsoft-Windows-Sysmon/Operational',
};

/**
 * The channels a Windows has without installing anything, which the form ticks. Sysmon, which is
 * installed separately, is left to whoever has it (S14c-02). One that is not there is said by a
 * command of the steps, and the others are read (S78).
 */
export const BUILT_IN_WINDOWS_CHANNELS: readonly WindowsChannel[] = [
  'security',
  'system',
  'powershell',
  'defender',
  'openssh',
];

export const hostCreateBodySchema = z
  .object({
    name: hostNameSchema,
    system: shipperSystemSchema,
    sources: z.array(sourceTypeSchema).min(1).max(SHIPPER_SOURCES.linux.length),
    /** For Windows: the channels to read. */
    channels: z.array(windowsChannelSchema).max(WINDOWS_CHANNELS.length).optional(),
    /** For Linux: where each web log is, when it is not in `WEB_LOG_PATHS` (S68). */
    paths: z
      .partialRecord(z.enum(WEB_LOG_SOURCES), z.array(logPathSchema).min(1).max(MAX_LOG_PATHS))
      .optional(),
    /** Where Fluent Bit sends: Centinela's address as the host reaches it. */
    serverUrl: z.string().min(1).max(2048),
    /** The keys that were made for this host before and that it never used are not valid any more. */
    again: z.literal(true).optional(),
  })
  .strict()
  .superRefine((body, ctx) => {
    const allowed = SHIPPER_SOURCES[body.system];
    for (const source of body.sources) {
      if (!allowed.includes(source)) {
        ctx.addIssue({
          code: 'custom',
          path: ['sources'],
          message: `${source} is not read on ${body.system}`,
        });
      }
    }
    if (new Set(body.sources).size !== body.sources.length) {
      ctx.addIssue({ code: 'custom', path: ['sources'], message: 'a source is listed twice' });
    }
    const same = sourcesWithSameEvents(body.sources);
    if (same !== undefined) {
      ctx.addIssue({ code: 'custom', path: ['sources'], message: sameEventsMessage(same) });
    }
    if (body.system === 'windows' && (body.channels === undefined || body.channels.length === 0)) {
      ctx.addIssue({ code: 'custom', path: ['channels'], message: 'choose at least one channel' });
    }
    if (body.system === 'linux' && body.channels !== undefined) {
      ctx.addIssue({ code: 'custom', path: ['channels'], message: 'channels are for Windows' });
    }
    const paths = Object.entries(body.paths ?? {});
    for (const [source] of paths) {
      if (!(body.sources as string[]).includes(source)) {
        ctx.addIssue({
          code: 'custom',
          path: ['paths', source],
          message: `${source} is not among the sources`,
        });
      }
    }
    const all = paths.flatMap(([, list]) => list ?? []);
    if (new Set(all).size !== all.length) {
      ctx.addIssue({ code: 'custom', path: ['paths'], message: 'a path is listed twice' });
    }
  });
export type HostCreateBody = z.infer<typeof hostCreateBodySchema>;

/**
 * Fluent Bit's official pages, the ones that have what to verify a download with: the fingerprint
 * of the key of its packages, and the SHA-256 of each installer. The page where it all begins has
 * neither, and everybody who tried it looked for the fingerprint there (S92).
 */
export const FLUENT_BIT_INSTALL_URL: Readonly<Record<ShipperSystem, string>> = {
  linux: 'https://docs.fluentbit.io/manual/installation/downloads/linux',
  windows: 'https://docs.fluentbit.io/manual/installation/downloads/windows',
};

/**
 * Where Fluent Bit keeps its place in each log and its buffer, per system. Only an administrator
 * can make a folder in either place. Until S87 the one of Windows was in `C:\ProgramData`, where any
 * account can: whoever had made it before was its owner, and an owner can always take back what the
 * commands below take away. The service reads its configuration there and runs as SYSTEM.
 */
export const FLUENT_BIT_STATE_DIR: Readonly<Record<ShipperSystem, string>> = {
  linux: '/var/lib/fluent-bit/ambar',
  windows: 'C:\\Program Files\\fluent-bit\\ambar',
};

/** The name of the file with what a host sends, as it is downloaded and as it stays. */
export const SHIPPER_FILE = 'ambar.yaml';
/** Where it stays, and its service reads it (S54). */
export const FLUENT_BIT_FILE: Readonly<Record<ShipperSystem, string>> = {
  linux: `/etc/fluent-bit/${SHIPPER_FILE}`,
  windows: `${FLUENT_BIT_STATE_DIR.windows}\\${SHIPPER_FILE}`,
};

/**
 * The service that reads it. A machine that has Fluent Bit for something else goes on with the
 * service of the package and with the file of that one (S78): until then the steps made it read
 * Ámbar's, and what it sent somewhere else stopped without a word.
 */
export const FLUENT_BIT_SERVICE = 'ambar-fluent-bit';

/**
 * Where the official Linux packages install Fluent Bit. A host that reads its journal
 * leaves out the entries this program wrote, its own messages (S14b-R01).
 */
export const FLUENT_BIT_LINUX_PROGRAM = '/opt/fluent-bit/bin/fluent-bit';
const FLUENT_BIT_LINUX_UNIT = `/etc/systemd/system/${FLUENT_BIT_SERVICE}.service`;
/** Where its installer for Windows leaves it. Neither of the two is on the PATH. */
const FLUENT_BIT_WINDOWS_PROGRAM = 'C:\\Program Files\\fluent-bit\\bin\\fluent-bit.exe';

/**
 * The certificate of an authority that no machine knows by itself (S43), as the file that goes
 * with the configuration. Fluent Bit reads it in `FLUENT_BIT_STATE_DIR`: only it trusts that
 * authority, and not the whole machine.
 */
export const AUTHORITY_FILE = 'ambar-ca.crt';

/**
 * What takes out what the steps of before 0.5 left: the service of the package, which read
 * Ámbar's file. Two that read the same logs would send everything twice, and a rule that counts
 * would reach its number with half of it. It does nothing in a machine where they were not run.
 *
 * `goesOn`: the machine is added again, and its place in each log and what waited to be sent go to
 * the folder of now, so that nothing is missed in between. On Linux they are in it already.
 */
function takeOutTheOneOfBefore(system: ShipperSystem, goesOn: boolean): string {
  if (system === 'linux') {
    const unit = '/etc/systemd/system/fluent-bit.service.d/ambar.conf';
    return `if [ -e ${unit} ]; then sudo systemctl disable --now fluent-bit; sudo rm ${unit} /etc/fluent-bit/fluent-bit.yaml; fi`;
  }
  const folder = 'C:\\ProgramData\\fluent-bit';
  const file = `${folder}\\fluent-bit.yaml`;
  const steps = [
    'Stop-Service fluent-bit',
    'sc.exe delete fluent-bit',
    // The authority of now is there already, and the one of before may be another.
    ...(goesOn
      ? [
          `Move-Item "${folder}\\ambar\\*" "${FLUENT_BIT_STATE_DIR.windows}" -Exclude ${AUTHORITY_FILE}`,
        ]
      : []),
    `Remove-Item -Recurse -Force "${file}", "${folder}\\ambar"`,
  ];
  return `if ((Get-CimInstance Win32_Service -Filter "Name='fluent-bit'").PathName -like '*${file}*') { ${steps.join('; ')} }`;
}

export interface FluentBitCommands {
  /** The file goes to its place, and only administrators read it and what waits to be sent. */
  place: string;
  /** For a server whose certificate has an authority of its own. */
  authority: string;
  check: string;
  /** It runs now, and each time that the machine starts (S54). */
  service: string;
}

/**
 * The commands that set a configuration up on a host, which the add-host screen shows. They begin
 * in the folder where the files were downloaded. Windows commands are for PowerShell run as an
 * administrator.
 */
export function fluentBitCommands(
  system: ShipperSystem,
  channels: readonly WindowsChannel[] = [],
): FluentBitCommands {
  const dir = FLUENT_BIT_STATE_DIR[system];
  const file = FLUENT_BIT_FILE[system];
  const service = FLUENT_BIT_SERVICE;
  if (system === 'linux') {
    const unit = [
      '[Unit]',
      'Description=What this machine sends to Ambar',
      'After=network.target',
      '',
      '[Service]',
      `ExecStart=${FLUENT_BIT_LINUX_PROGRAM} -c ${file}`,
      'Restart=always',
      '',
      '[Install]',
      'WantedBy=multi-user.target',
      '',
    ].join('\\n');
    return {
      place: [
        `sudo install -d -m 700 ${dir}`,
        `sudo install -D -m 600 ${SHIPPER_FILE} ${file} && rm ${SHIPPER_FILE}`,
      ].join('\n'),
      // One of another installation that stays among the downloads is the one that is taken the
      // next time, when the browser calls the new one "ambar-ca (1).crt" (S92).
      authority: `sudo install -m 644 ${AUTHORITY_FILE} ${dir}/ && rm ${AUTHORITY_FILE}`,
      check: `sudo ${FLUENT_BIT_LINUX_PROGRAM} --dry-run -c ${file}`,
      service: [
        takeOutTheOneOfBefore(system, true),
        `printf '${unit}' | sudo tee ${FLUENT_BIT_LINUX_UNIT}`,
        'sudo systemctl daemon-reload',
        `sudo systemctl enable ${service}`,
        `sudo systemctl restart ${service}`,
      ].join('\n'),
    };
  }
  // Well-known SIDs (Administrators, SYSTEM): group names change with the language.
  const only = ['*S-1-5-32-544', '*S-1-5-18'].map((sid) => `"${sid}:(OI)(CI)F"`);
  return {
    place: [
      `New-Item -ItemType Directory -Force "${dir}"`,
      `icacls "${dir}" /inheritance:r /grant:r ${only.join(' ')}`,
      `Move-Item -Force ${SHIPPER_FILE} "${file}"`,
      // A file that is moved keeps who could read it, until it is told to do as its folder.
      `icacls "${file}" /reset`,
    ].join('\n'),
    authority: `Copy-Item -Force ${AUTHORITY_FILE} "${dir}"; if ($?) { Remove-Item ${AUTHORITY_FILE} }`,
    check: [
      // Names the ones that this Windows does not have, of which nothing is going to come.
      ...(channels.length === 0
        ? []
        : [
            '$logs = wevtutil el',
            `${channels.map((channel) => `"${WINDOWS_CHANNEL_NAMES[channel]}"`).join(', ')} | Where-Object { $_ -notin $logs }`,
          ]),
      `& "${FLUENT_BIT_WINDOWS_PROGRAM}" --dry-run -c "${file}"`,
    ].join('\n'),
    service: [
      takeOutTheOneOfBefore(system, true),
      // It is there already when a host is added again, and what it does is the same. It is not made
      // again: a service that is deleted stays until each program that has it open closes it, as the
      // Services window, and meanwhile no other can be made with its name (S90).
      `if (Get-Service ${service} -ErrorAction Ignore) { Set-Service ${service} -StartupType Automatic } else { New-Service ${service} -StartupType Automatic -BinaryPathName '"${FLUENT_BIT_WINDOWS_PROGRAM}" -c "${file}"' }`,
      `Restart-Service ${service}`,
    ].join('\n'),
  };
}

/**
 * The commands that take out of a machine what the ones above left in it (S67): the service, the
 * configuration with its key, its place in each log and what waited to be sent. The program
 * stays: whoever put it there knows whether something else uses it. A machine that was added
 * before 0.5 has other names, and the first line is for that one.
 */
export function fluentBitRemoval(system: ShipperSystem): string {
  const service = FLUENT_BIT_SERVICE;
  return system === 'linux'
    ? [
        takeOutTheOneOfBefore(system, false),
        `sudo systemctl disable --now ${service}`,
        `sudo rm -rf ${FLUENT_BIT_LINUX_UNIT} ${FLUENT_BIT_FILE.linux} ${FLUENT_BIT_STATE_DIR.linux}`,
        'sudo systemctl daemon-reload',
        // The folder that had that one, when it was only for it.
        `sudo rmdir --ignore-fail-on-non-empty ${FLUENT_BIT_STATE_DIR.linux.slice(0, FLUENT_BIT_STATE_DIR.linux.lastIndexOf('/'))}`,
      ].join('\n')
    : [
        takeOutTheOneOfBefore(system, false),
        `if (Get-Service ${service} -ErrorAction Ignore) { Stop-Service ${service}; sc.exe delete ${service} }`,
        `Remove-Item -Recurse -Force "${FLUENT_BIT_STATE_DIR.windows}"`,
      ].join('\n');
}

/**
 * What a Windows is asked to write in its Security log, by the first part of the GUID of each
 * subcategory: their names change with the language of Windows.
 */
const AUDITED = [
  ['0CCE9215', 'Logon'],
  ['0CCE9217', 'Account Lockout'],
  ['0CCE921B', 'Special Logon'],
  ['0CCE9235', 'User Account Management'],
  ['0CCE9237', 'Security Group Management'],
  ['0CCE9211', 'Security System Extension'],
  ['0CCE9227', 'Other Object Access Events'],
  ['0CCE922F', 'Audit Policy Change'],
  // On a domain controller, the sign-ins of the whole domain.
  ['0CCE923F', 'Credential Validation'],
  ['0CCE9242', 'Kerberos Authentication Service'],
  ['0CCE9240', 'Kerberos Service Ticket Operations'],
] as const;

/** What makes Windows write down each command whole, and each script of PowerShell. */
const WHOLE_COMMANDS =
  '"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit" /v ProcessCreationIncludeCmdLine_Enabled';
const WHOLE_SCRIPTS =
  '"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging" /v EnableScriptBlockLogging';
const turnOn = (value: string) => `reg add ${value} /t REG_DWORD /d 1 /f`;

/**
 * For whoever asked for them only because of Ámbar (S78): a command or a script can have a password
 * in it, and nobody reads that log any more. Nobody can say from here what the machine had before,
 * so they are offered and not among the commands that take Ámbar out. The rest of what is asked
 * for has names and hours, which a Windows is better off writing down.
 */
export const WINDOWS_WRITES_NO_MORE = [WHOLE_SCRIPTS, WHOLE_COMMANDS]
  .map((value) => `reg delete ${value} /f`)
  .join('\n');

/**
 * The commands that make a Windows write down what the rules look at in the channels that it sends
 * (S63), for PowerShell run as an administrator. Without Sysmon, that takes in the programs that
 * start, with how they were called. Null when there is nothing to ask for.
 */
export function windowsAuditCommands(channels: readonly WindowsChannel[]): string | null {
  const lines: string[] = [];
  const programs = !channels.includes('sysmon');
  if (channels.includes('security')) {
    const audited = programs ? [...AUDITED, ['0CCE922B', 'Process Creation'] as const] : AUDITED;
    lines.push(
      '@(',
      ...audited.map(([guid, name]) => `  '${guid}' # ${name}`),
      ') | ForEach-Object {',
      '  auditpol /set /subcategory:"{$_-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable',
      '}',
    );
    if (programs) {
      lines.push(turnOn(WHOLE_COMMANDS));
    }
  }
  if (channels.includes('powershell')) {
    lines.push(turnOn(WHOLE_SCRIPTS));
  }
  return lines.length === 0 ? null : lines.join('\n');
}

export const shipperConfigSchema = z.object({
  filename: z.string().min(1),
  text: z.string().min(1),
});
export type ShipperConfig = z.infer<typeof shipperConfigSchema>;

export const hostCreatedSchema = z.object({
  host: hostSummarySchema,
  token: ingestTokenSchema,
  /** Shown once, inside `config` too. */
  secret: z.string(),
  config: shipperConfigSchema,
  /**
   * What `config` needs next to it when the certificate of this server has an authority of its
   * own (S43): PEM, and its SHA-256. Null when every machine knows who signed it.
   */
  authority: shipperConfigSchema.extend({ fingerprint: z.string().min(1) }).nullable(),
});
export type HostCreated = z.infer<typeof hostCreatedSchema>;
