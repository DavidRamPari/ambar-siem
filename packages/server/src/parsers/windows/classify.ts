/**
 * Which provider wrote a Windows event, what it is (`action`, `category`, `outcome`) and
 * which Sigma logsources it belongs to (ARCHITECTURE §4, §4.4). One pure function of the
 * source type and four values the parser stores as fields, so reading an event back from
 * the database rebuilds the same logsources (`db/logsources.ts`, S1-06):
 *
 * - `event.provider` and `winlog.channel`: the envelope's provider and channel;
 * - `event.code`: the event ID as text;
 * - `EventType`: Sysmon's registry event subtype;
 * - `process`: which program of OpenSSH wrote an event of its log.
 *
 * The provider decides first: `Microsoft-Windows-Sysmon` is Sysmon whatever the channel
 * says. Then the channel, by its Sigma service (`channels.ts`). Without either, the
 * `sysmon` source type takes the event for Sysmon, as it always has; `windows_event`
 * cannot tell, so the event is `other` with `{product: windows}` only.
 */
import type { EventCategory, FieldValue, LogSource, Outcome, SourceType } from '@centinela/shared';
import {
  asciiLower,
  DEFENDER_CHANNEL,
  POWERSHELL_PROVIDERS,
  SECURITY_CHANNEL,
  SECURITY_PROVIDER,
  servicesOf,
  SYSMON_CHANNEL,
  SYSMON_PROVIDER,
} from './channels.js';
import { isSshd, OPENSSH_PROVIDER } from './openssh.js';
import { securityKind, SECURITY_OTHER, type SecurityKind } from './security.js';
import { sysmonKind, type WindowsKind } from './sysmon.js';

export type WindowsSource = Extract<SourceType, 'windows_event' | 'sysmon'>;

/** Where an event comes from. `foreign` is another provider's event sent as `sysmon`. */
export type Family =
  'sysmon' | 'security' | 'powershell' | 'openssh' | 'channel' | 'foreign' | 'unknown';

export interface Envelope {
  eventId: number;
  provider: string | undefined;
  channel: string | undefined;
  /** Sysmon's `EventType` (`CreateKey`, `DeleteValue`, ...), when the data has one. */
  eventType: string | undefined;
  /** What OpenSSH calls `process`: `sshd`, `sftp-server`, ... */
  program?: string | undefined;
}

export interface Classification {
  family: Family;
  kind: WindowsKind;
  /** The Security table's entry (account, network and group parts), when it has one. */
  security: SecurityKind | undefined;
  logsources: LogSource[];
}

const OTHER: WindowsKind = {
  action: 'other',
  category: 'other' satisfies EventCategory,
  outcome: 'unknown' satisfies Outcome,
  categories: [],
};

/** PowerShell's script block event (4104), the one PowerShell event S13 reads. */
const SCRIPT_BLOCK: WindowsKind = {
  action: 'powershell_script_block',
  category: 'process',
  outcome: 'success',
  categories: ['ps_script'],
};

/**
 * What Microsoft Defender says about a threat (S25): that it is there (1006, 1116), that it
 * behaves like one (1015), what was done about it (1007, 1117) and that it could not be done
 * (1008, 1118, 1119). All of them have its name and where it is, which is what the rules for an
 * antivirus look at.
 */
export const DEFENDER_THREAT_IDS: ReadonlySet<number> = new Set([
  1006, 1007, 1008, 1015, 1116, 1117, 1118, 1119,
]);

const SYSMON_PROVIDER_KEY = asciiLower(SYSMON_PROVIDER);
const SYSMON_CHANNEL_KEY = asciiLower(SYSMON_CHANNEL);
const SECURITY_PROVIDER_KEY = asciiLower(SECURITY_PROVIDER);
const OPENSSH_PROVIDER_KEY = asciiLower(OPENSSH_PROVIDER);
const DEFENDER_CHANNEL_KEY = asciiLower(DEFENDER_CHANNEL);
const POWERSHELL_PROVIDER_KEYS = new Set(POWERSHELL_PROVIDERS.map(asciiLower));

/**
 * Channel a provider writes to when the event does not name it. A `Map`, because the key
 * is the event's own text: a provider named `constructor` must find nothing.
 */
const CHANNEL_OF_PROVIDER: ReadonlyMap<string, string> = new Map([
  [SECURITY_PROVIDER_KEY, SECURITY_CHANNEL],
  ['microsoft-windows-powershell', 'Microsoft-Windows-PowerShell/Operational'],
  ['powershellcore', 'PowerShellCore/Operational'],
  [OPENSSH_PROVIDER_KEY, 'OpenSSH/Operational'],
]);

export function familyOf(
  source: WindowsSource,
  provider: string | undefined,
  channel: string | undefined,
): { family: Family; channel: string | undefined } {
  const providerKey = provider === undefined ? undefined : asciiLower(provider);
  const channelKey = channel === undefined ? undefined : asciiLower(channel);
  if (
    providerKey === SYSMON_PROVIDER_KEY ||
    (providerKey === undefined && channelKey === SYSMON_CHANNEL_KEY)
  ) {
    return { family: 'sysmon', channel: SYSMON_CHANNEL };
  }
  if (source === 'sysmon') {
    return providerKey === undefined && channelKey === undefined
      ? { family: 'sysmon', channel: SYSMON_CHANNEL }
      : { family: 'foreign', channel };
  }
  const resolved =
    channel ?? (providerKey === undefined ? undefined : CHANNEL_OF_PROVIDER.get(providerKey));
  if (resolved === undefined) return { family: 'unknown', channel: undefined };
  const services = servicesOf(resolved);
  // Its errors go to `OpenSSH/Admin`, which has no Sigma service.
  if (providerKey === OPENSSH_PROVIDER_KEY || services.includes('openssh')) {
    return { family: 'openssh', channel: resolved };
  }
  if (services.includes('security')) return { family: 'security', channel: resolved };
  if (services.includes('powershell')) return { family: 'powershell', channel: resolved };
  return { family: services.length === 0 ? 'unknown' : 'channel', channel: resolved };
}

const windows = (entry: { category?: string; service?: string }): LogSource => ({
  product: 'windows',
  ...entry,
});

export function classify(source: WindowsSource, envelope: Envelope): Classification {
  const { family, channel } = familyOf(source, envelope.provider, envelope.channel);
  const providerKey = envelope.provider === undefined ? undefined : asciiLower(envelope.provider);
  const services = channel === undefined ? [] : servicesOf(channel);
  let kind = OTHER;
  let security: SecurityKind | undefined;
  switch (family) {
    case 'sysmon':
      kind = sysmonKind(envelope.eventId, envelope.eventType);
      break;
    case 'security':
      security = securityKind(envelope.eventId, providerKey);
      kind = security ?? SECURITY_OTHER;
      break;
    case 'powershell':
      if (
        envelope.eventId === 4104 &&
        (providerKey === undefined || POWERSHELL_PROVIDER_KEYS.has(providerKey))
      ) {
        kind = SCRIPT_BLOCK;
      }
      break;
    // What an event of OpenSSH is depends on its message (`openssh.ts`).
    case 'openssh':
    case 'channel':
    case 'foreign':
    case 'unknown':
      break;
  }
  const logsources: LogSource[] = kind.categories.map((category) => windows({ category }));
  if (
    family === 'channel' &&
    channel !== undefined &&
    asciiLower(channel) === DEFENDER_CHANNEL_KEY &&
    DEFENDER_THREAT_IDS.has(envelope.eventId)
  ) {
    logsources.push(windows({ category: 'antivirus' }));
  }
  if (family === 'sysmon') logsources.push(windows({ service: 'sysmon' }));
  else if (family !== 'foreign') {
    for (const service of services) logsources.push(windows({ service }));
  }
  // The server is the one of Linux and writes the same, so the rules for it are for this one too.
  if (family === 'openssh' && isSshd(envelope.program)) {
    logsources.push({ product: 'linux', service: 'sshd' });
  }
  if (logsources.length === 0) logsources.push({ product: 'windows' });
  return { family, kind, security, logsources };
}

/** Fields the parser stores so that `envelopeFromFields` can read the envelope back. */
export function envelopeFields(envelope: Envelope): Record<string, FieldValue | undefined> {
  return {
    'event.code': String(envelope.eventId),
    'event.provider': envelope.provider,
    'winlog.channel': envelope.channel,
  };
}

function text(value: FieldValue | undefined): string | undefined {
  return typeof value === 'string' && value !== '' ? value : undefined;
}

/**
 * The envelope of a stored event, or undefined for an event stored before S13 (it has no
 * `event.code`).
 */
export function envelopeFromFields(
  fields: Readonly<Record<string, FieldValue>>,
): Envelope | undefined {
  const code = text(fields['event.code']);
  if (code === undefined || !/^\d{1,5}$/.test(code)) return undefined;
  const eventType = fields.EventType;
  return {
    eventId: Number(code),
    provider: text(fields['event.provider']),
    channel: text(fields['winlog.channel']),
    eventType: typeof eventType === 'string' ? eventType : undefined,
    program: text(fields.process),
  };
}
