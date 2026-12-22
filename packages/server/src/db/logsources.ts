/**
 * The `events` table stores no `logsources` (S1-06): they are a pure function of the
 * source and, for some sources, a field. This module rebuilds them when events are read
 * back, following ARCHITECTURE §4.
 */
import { SOURCE_TYPES, type FieldValue, type LogSource, type SourceType } from '@centinela/shared';
import {
  fortigateLogsources,
  journaldLogsources,
  linuxAuthLogsources,
  m365Logsources,
  syslogLogsources,
  sysmonLinuxLogsources,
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
  sysmon: 'windows',
  windows_event: 'windows',
  syslog: undefined,
  fortigate: 'fortigate',
  sysmon_linux: 'linux',
  journald: 'linux',
  m365_audit: 'm365',
};
const WEB: readonly SourceType[] = ['nginx_access', 'apache_access'];

/**
 * The sources that can hold an event for a rule with this logsource (S21). It may name one
 * that never does, and never leaves out one that does.
 */
export function sourcesFor({ product, category }: LogSource): readonly SourceType[] {
  if (product === undefined) return category?.toLowerCase() === 'webserver' ? WEB : SOURCE_TYPES;
  const wanted = product.toLowerCase();
  return SOURCE_TYPES.filter((source) => {
    const own = PRODUCTS[source];
    return own === undefined || own === wanted;
  });
}

const text = (value: FieldValue | undefined) => (typeof value === 'string' ? value : undefined);
const integer = (value: FieldValue | undefined) =>
  typeof value === 'number' && Number.isInteger(value) ? value : undefined;

export function logsourcesFor(
  source: SourceType,
  action: string,
  fields: Readonly<Record<string, FieldValue>>,
): LogSource[] {
  switch (source) {
    case 'linux_auth':
      return linuxAuthLogsources(text(fields['process.name']));
    case 'nginx_access':
      return [{ category: 'webserver' }, { service: 'nginx' }];
    case 'apache_access':
      return [{ category: 'webserver' }, { service: 'apache' }];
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
      return fortigateLogsources(text(fields.type));
    case 'sysmon_linux':
      return sysmonLinuxLogsources(fields);
    case 'journald':
      return journaldLogsources(action, fields);
    case 'm365_audit':
      return m365Logsources();
  }
}
