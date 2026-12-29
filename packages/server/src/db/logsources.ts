/**
 * The `events` table stores no `logsources` (S1-06): they are a pure function of the
 * source and, for some sources, a field. This module rebuilds them when events are read
 * back, following ARCHITECTURE §4.
 */
import {
  SOURCE_TYPES,
  WEB_LOG_SOURCES,
  type FieldValue,
  type LogSource,
  type SourceType,
} from '@centinela/shared';
import { MAPPINGS } from '../detection/mapping.js';
import { withIndicatorLogsource } from '../indicators/values.js';
import {
  fortigateLogsources,
  journaldLogsources,
  linuxAuthLogsources,
  m365Logsources,
  mikrotikLogsources,
  syslogLogsources,
  sysmonLinuxLogsources,
  webLogsources,
  windowsLogsources,
} from '../parsers/index.js';

/**
 * The `product` of the logsources of each source: null when they have none, and undefined
 * when each log says its own (`syslog.product`).
 */
const PRODUCTS: Readonly<Record<SourceType, string | null | undefined>> = {
  linux_auth: 'linux',
  nginx_access: null,
  apache_access: null,
  caddy_access: null,
  traefik_access: null,
  sysmon: 'windows',
  windows_event: 'windows',
  syslog: undefined,
  fortigate: 'fortigate',
  mikrotik: 'mikrotik',
  sysmon_linux: 'linux',
  journald: 'linux',
  m365_audit: 'm365',
};
/** Of the categories that are for no product, the sources that have events of theirs. */
const OF_CATEGORY: ReadonlyMap<string, readonly SourceType[]> = new Map<
  string,
  readonly SourceType[]
>([
  ['webserver', WEB_LOG_SOURCES],
  ...MAPPINGS.map(({ category }): [string, SourceType[]] => [
    category,
    MAPPINGS.filter((other) => other.category === category).map(({ source }) => source),
  ]),
]);

/**
 * The sources that can hold an event for a rule with this logsource (S21). It may name one
 * that never does, and never leaves out one that does.
 */
export function sourcesFor({ product, category, service }: LogSource): readonly SourceType[] {
  if (product === undefined) return OF_CATEGORY.get(category?.toLowerCase() ?? '') ?? SOURCE_TYPES;
  const wanted = product.toLowerCase();
  // What the OpenSSH of a Windows says is for the rules of the one of Linux too (S83).
  const ofSshd =
    wanted === 'linux' && category === undefined && (service ?? 'sshd').toLowerCase() === 'sshd';
  return SOURCE_TYPES.filter((source) => {
    const own = PRODUCTS[source];
    return own === undefined || own === wanted || (ofSshd && source === 'windows_event');
  });
}

const text = (value: FieldValue | undefined) => (typeof value === 'string' ? value : undefined);
const integer = (value: FieldValue | undefined) =>
  typeof value === 'number' && Number.isInteger(value) ? value : undefined;

export const logsourcesFor = (
  source: SourceType,
  action: string,
  fields: Readonly<Record<string, FieldValue>>,
): LogSource[] => withIndicatorLogsource(ownLogsources(source, action, fields), fields);

function ownLogsources(
  source: SourceType,
  action: string,
  fields: Readonly<Record<string, FieldValue>>,
): LogSource[] {
  switch (source) {
    case 'linux_auth':
      return linuxAuthLogsources(text(fields['process.name']));
    case 'nginx_access':
    case 'apache_access':
    case 'caddy_access':
    case 'traefik_access':
      return webLogsources(source);
    case 'sysmon':
    case 'windows_event':
      return windowsLogsources(source, action, fields);
    case 'syslog':
      return syslogLogsources(
        text(fields['syslog.product']),
        text(fields['process.name']),
        integer(fields['log.syslog.facility.code']),
        action !== 'other',
      );
    case 'fortigate':
      return fortigateLogsources({
        type: text(fields.type),
        subtype: text(fields.subtype),
        virus: text(fields.virus),
      });
    case 'mikrotik':
      return mikrotikLogsources(text(fields['mikrotik.topics']));
    case 'sysmon_linux':
      return sysmonLinuxLogsources(fields);
    case 'journald':
      return journaldLogsources(action, fields);
    case 'm365_audit':
      return m365Logsources();
  }
}
