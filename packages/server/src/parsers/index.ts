/**
 * Parser registry (ARCHITECTURE §2.3, §4): `linux_auth`, `nginx_access`, `apache_access`,
 * `caddy_access`, `traefik_access`, `sysmon`, `windows_event`, `syslog`, `fortigate`,
 * `mikrotik`, `sysmon_linux`, `journald` and `m365_audit`. Sources without a parser are rejected
 * by the orchestrator with `unknown source`.
 */
import type { SourceType } from '@centinela/shared';
import type { Parser, ParserInput, ParserRegistry } from '../pipeline/types.js';
import { MAX_LINE_LENGTH } from './common.js';
import { fortigateParser } from './fortigate/index.js';
import { journaldParser } from './journald.js';
import { MAX_JSON_LINE_LENGTH } from './json-line.js';
import { linuxAuthParser } from './linux-auth.js';
import { m365AuditParser } from './m365/index.js';
import { mikrotikParser } from './mikrotik/index.js';
import { sysmonLinuxParser } from './sysmon-linux/index.js';
import { syslogParser } from './syslog/index.js';
import { sysmonParser, windowsEventParser } from './windows/index.js';
import {
  apacheAccessParser,
  caddyAccessParser,
  nginxAccessParser,
  traefikAccessParser,
} from './web/index.js';

export { fortigateLogsources } from './fortigate/index.js';
export { journaldLogsources } from './journald.js';
export { linuxAuthLogsources } from './linux-auth.js';
export { m365Logsources } from './m365/index.js';
export { mikrotikLogsources } from './mikrotik/index.js';
export { sysmonLinuxLogsources } from './sysmon-linux/index.js';
export { syslogLogsources } from './syslog/index.js';
export { webLogsources } from './web/index.js';
export { windowsLogsources } from './windows/index.js';
export { MAX_LINE_LENGTH } from './common.js';

/** The sources whose lines are JSON, and longer than a line of text may be. */
const LONGER: Readonly<Partial<Record<SourceType, number>>> = {
  sysmon: MAX_JSON_LINE_LENGTH,
  windows_event: MAX_JSON_LINE_LENGTH,
  journald: MAX_JSON_LINE_LENGTH,
  m365_audit: MAX_JSON_LINE_LENGTH,
  caddy_access: MAX_JSON_LINE_LENGTH,
  traefik_access: MAX_JSON_LINE_LENGTH,
};

/**
 * The longest line of a source a file reader should hand to its parser. A journal entry
 * holds its message inside JSON and may be longer than the message read from it: cut at
 * the length of a line it would no longer be JSON (S15-R01). A request of Caddy or of Traefik
 * has its headers in it (S68), and an event of Windows its text twice (S69).
 */
export function maxLineLength(source: SourceType): number {
  return LONGER[source] ?? MAX_LINE_LENGTH;
}

export function createParserRegistry(): ParserRegistry {
  const parsers: Parser[] = [
    linuxAuthParser,
    nginxAccessParser,
    apacheAccessParser,
    caddyAccessParser,
    traefikAccessParser,
    sysmonParser,
    windowsEventParser,
    syslogParser,
    fortigateParser,
    mikrotikParser,
    sysmonLinuxParser,
    journaldParser,
    m365AuditParser,
  ];
  return new Map(parsers.map((parser) => [parser.source, parser]));
}

const registry = createParserRegistry();

/** What the source's parser reads; `line` for a source without one (it is rejected anyway). */
export function parserInputOf(source: SourceType): ParserInput {
  return registry.get(source)?.input ?? 'line';
}
