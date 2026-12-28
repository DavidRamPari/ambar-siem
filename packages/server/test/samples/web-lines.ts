/**
 * The test events of the guides of the web rules, as the lines that a server writes (S75).
 *
 * A guide has an event with the names that its rule uses, and the engine was asked about that
 * event. Nobody asked whether a line of nginx makes it. For SigmaHQ's rules `cs-uri-query` is the
 * whole address that was asked for, and here it was what comes after the `?`: a rule that looks for
 * `/cgi-bin/.%2e/` in it was right on its guide and never on a log.
 */
import { join } from 'node:path';
import type { FieldValue, WebLogSource } from '@centinela/shared';
import { fixtureFields } from '../../src/content/schema.js';
import { readContentDir } from '../../src/content/validate.js';
import { loadRuleSet } from '../../src/detection/index.js';
import { repoRoot } from '../../src/paths.js';

/** What a request says, whichever server writes it down. */
export interface Request {
  readonly method: string;
  /** The address as it was asked for, with its query. */
  readonly target: string;
  readonly status: number;
  readonly host: string;
  readonly user?: string | undefined;
  readonly referer?: string | undefined;
  readonly userAgent?: string | undefined;
}

const text = (value: FieldValue | undefined): string | undefined =>
  value === undefined || value === null || value === '' ? undefined : String(value);

/** `\x22` for what would end a text, and for what is not printable, as nginx writes them. */
const nginxText = (value: string | undefined): string =>
  [...Buffer.from(value ?? '-', 'utf8')]
    .map((byte) =>
      byte === 34 || byte === 92 || byte < 32 || byte > 126
        ? `\\x${byte.toString(16).toUpperCase().padStart(2, '0')}`
        : String.fromCharCode(byte),
    )
    .join('');
/** `\"`, `\\` and `\xhh`, as Apache does. */
const apacheText = (value: string | undefined): string =>
  [...Buffer.from(value ?? '-', 'utf8')]
    .map((byte) =>
      byte === 34 || byte === 92
        ? `\\${String.fromCharCode(byte)}`
        : byte < 32 || byte > 126
          ? `\\x${byte.toString(16).padStart(2, '0')}`
          : String.fromCharCode(byte),
    )
    .join('');

const ADDRESS = '203.0.113.45';

/** The line that each server writes of a request, in the format that Ámbar asks them for. */
export const LINES: Readonly<Record<WebLogSource, (request: Request) => string>> = {
  nginx_access: ({ method, target, status, user, referer, userAgent }) =>
    `${ADDRESS} - ${nginxText(user)} [27/Dec/2026:19:03:12 +0000] ` +
    `"${nginxText(`${method} ${target} HTTP/1.1`)}" ${status} 512 ` +
    `"${nginxText(referer)}" "${nginxText(userAgent)}"`,
  apache_access: ({ method, target, status, user, referer, userAgent }) =>
    `${ADDRESS} - ${apacheText(user)} [27/Dec/2026:19:03:12 +0000] ` +
    `"${apacheText(`${method} ${target} HTTP/1.1`)}" ${status} 512 ` +
    `"${apacheText(referer)}" "${apacheText(userAgent)}"`,
  caddy_access: ({ method, target, status, host, user, referer, userAgent }) =>
    JSON.stringify({
      ...{ level: 'info', ts: 1798398192.5, logger: 'http.log.access.log1' },
      msg: 'handled request',
      request: {
        ...{ remote_ip: ADDRESS, remote_port: '53750', client_ip: ADDRESS, proto: 'HTTP/1.1' },
        ...{ method, host, uri: target },
        headers: {
          ...(userAgent !== undefined && { 'User-Agent': [userAgent] }),
          ...(referer !== undefined && { Referer: [referer] }),
        },
      },
      ...{ bytes_read: 0, user_id: user ?? '', duration: 0.002, size: 512, status },
    }),
  traefik_access: ({ method, target, status, host, user, referer, userAgent }) =>
    JSON.stringify({
      ...{ ClientAddr: `${ADDRESS}:52508`, ClientHost: ADDRESS, ClientPort: '52508' },
      ...{ ClientUsername: user ?? '-', DownstreamContentSize: 512, DownstreamStatus: status },
      ...{ Duration: 2_312_786, OriginStatus: status, RequestHost: host, RequestMethod: method },
      ...{ RequestPath: target, RequestProtocol: 'HTTP/1.1', RequestScheme: 'https' },
      StartUTC: '2026-12-27T19:03:12.053204612Z',
      ...(referer !== undefined && { request_Referer: referer }),
      ...(userAgent !== undefined && { 'request_User-Agent': userAgent }),
      time: '2026-12-27T19:03:12Z',
    }),
};

export interface GuideRequest {
  /** The file of the rule. */
  readonly rule: string;
  readonly ruleId: string;
  /** Whether the rule has to match it. */
  readonly matches: boolean;
  readonly description: string;
  /** Null for a line that is not of a request, as those of the error log. */
  readonly request: Request | null;
}

/** Some guides have the line of nginx instead of its fields, or besides them. */
const COMBINED =
  /"([A-Z]+) (\S+)(?: HTTP\/[\d.]+)?" (\d{3}) \S+ "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)"/;
/** What IIS writes for nothing. */
const said = (value: FieldValue | undefined): string | undefined =>
  value === '-' ? undefined : text(value);
/** No client sends a space in an address, and no server takes one. */
const asSent = (target: string): string => target.replaceAll(' ', '%20');
/** Longer than what is kept of it. */
const LONG = `/a?b=${'c'.repeat(40_000)}`;

/** The request that a test event is about. */
function requestOf(event: Readonly<Record<string, FieldValue>>): Request | null {
  const host = said(event['cs-host']) ?? 'www.example.com';
  const line = COMBINED.exec(text(event['message']) ?? '');
  if (line !== null) {
    const [, method = '', target = '', status, referer, userAgent] = line;
    const others = { referer: said(referer), userAgent: said(userAgent) };
    return { method, target, status: Number(status), host, ...others };
  }
  const stem = said(event['cs-uri-stem']);
  const query = said(event['cs-uri-query']);
  if (stem === undefined && query === undefined && 'message' in event) return null;
  // Some guides write the address in one field and some in two, as the rules do.
  const whole = query?.startsWith('/') === true ? query : undefined;
  const asked = query === undefined ? '' : `?${query.replace(/^\?/, '')}`;
  return {
    method: said(event['cs-method']) ?? 'GET',
    target: event['log.flags'] === 'truncated' ? LONG : asSent(whole ?? `${stem ?? '/'}${asked}`),
    status: Number(event['sc-status'] ?? event['http.response.status_code'] ?? 200),
    host,
    user: said(event['cs-username']),
    referer: said(event['cs-referer'] ?? event['cs-referrer']),
    userAgent: said(event['cs-user-agent'] ?? event['cs(User-Agent)']),
  };
}

/** Every test event of the guides whose rules are for a web server. */
export function guideRequests(): GuideRequest[] {
  const { rules } = loadRuleSet(join(repoRoot, 'rules'));
  const content = new Map(
    ['sigma', 'centinela'].flatMap((folder) =>
      readContentDir(join(repoRoot, 'content', folder)).entries.map(
        (entry) => [entry.content.rule.id.toLowerCase(), entry.content] as const,
      ),
    ),
  );
  return rules.flatMap(({ meta: { id, path, logsource } }) => {
    const fixtures = content.get(id.toLowerCase())?.fixtures;
    if (logsource?.category !== 'webserver' || !fixtures) return [];
    return (['positive', 'negative'] as const).flatMap((kind) =>
      fixtures[kind].map(({ description, event }) => ({
        ...{ rule: path.split('/').at(-1) ?? path, ruleId: id, matches: kind === 'positive' },
        ...{ description, request: requestOf(fixtureFields(event)) },
      })),
    );
  });
}
