/**
 * What a line of a web log says of one request, whichever server wrote it, and the event that it
 * makes (ARCHITECTURE §4.2): the fields of Sigma's `webserver` category, which keep the raw,
 * URL-encoded text, and the ones of ECS beside them.
 */
import {
  MAX_MESSAGE_LENGTH,
  type FieldValue,
  type LogSource,
  type WebLogSource,
} from '@centinela/shared';
import type { IngestContext, ParseResult } from '../../pipeline/types.js';
import { addressRead } from './address.js';
import {
  buildEvent,
  LOG_FLAGS_FIELD,
  MAX_FIELD_LENGTH,
  normalizeIp,
  TRUNCATED_FLAG,
  withoutNul,
} from '../common.js';

export interface WebRequest {
  method: string;
  target: string;
  stem: string;
  query: string | undefined;
  /** Not there in a request that the cut fell in, nor in a format that does not write it. */
  version: string | undefined;
}

/** What a format says of a request. What it does not say is undefined. */
export interface WebLine {
  ts: number;
  /** Who asked, as the server wrote it: an address, or the name that it found for it. */
  client: string | undefined;
  /** That address, when it is not all that the server wrote there. */
  srcIp?: string | undefined;
  srcPort?: number | undefined;
  user?: string | undefined;
  /** Undefined when what came is not a request (a TLS handshake, the garbage of a scanner). */
  request: WebRequest | undefined;
  status?: number | undefined;
  bytes?: number | undefined;
  referer?: string | undefined;
  userAgent?: string | undefined;
  /** The site that was asked for: the `Host` of the request, or the server's own name for it. */
  site?: string | undefined;
  /** How long it took, in seconds. */
  seconds?: number | undefined;
  /** What the format says besides, by the names that it uses. */
  more?: Readonly<Record<string, FieldValue | undefined>>;
  /** Only the beginning of the line came. */
  cut?: boolean;
}

/** A value that the server had: it writes a dash, or nothing, for one that it did not. */
export function absent(value: string | undefined): string | undefined {
  return value === undefined || value === '-' || value === '' ? undefined : value;
}

/**
 * `http://site` at the beginning of a target. A client may ask for an address with its site in it
 * (`GET http://shop.example/admin HTTP/1.1`), and nginx, Apache and Caddy answer it as they answer
 * `/admin`: with it in the stem, a rule that asks for a path, or for how one begins, found nothing.
 */
const SITE = /^[A-Za-z][A-Za-z0-9+.-]{0,15}:\/\/[^/?#]*/;

/** The parts of the target of a request. The target stays as it was written. */
export function webRequest(
  method: string,
  target: string,
  version: string | undefined,
): WebRequest {
  const asked = target.slice(SITE.exec(target)?.[0].length ?? 0);
  const q = asked.indexOf('?');
  // An address that ends with its site asks for `/`.
  const stem = q === -1 ? asked : asked.slice(0, q);
  return {
    method,
    target,
    stem: stem === '' && asked !== target ? '/' : stem,
    query: q === -1 ? undefined : absent(asked.slice(q + 1)),
    version,
  };
}

/**
 * Best-effort decoding of a query string, for display only (`url.query_decoded`). `%00` is a NUL
 * character, which the database does not store: it is shown as U+FFFD, like one in the line.
 */
export function decodeQuery(query: string): string {
  const spaced = query.replaceAll('+', ' ');
  try {
    return withoutNul(decodeURIComponent(spaced));
  } catch {
    // Malformed escapes: decode the valid `%XX` sequences byte by byte (Latin-1).
    return withoutNul(
      spaced.replace(/%([0-9A-Fa-f]{2})/g, (_, hex: string) =>
        String.fromCharCode(parseInt(hex, 16)),
      ),
    );
  }
}

/** `Shop.example:8443` → `shop.example`: the name of a site without its port, in lower case. */
export function domainOf(site: string): string {
  return site
    .replace(/:\d{1,5}$/, '')
    .replace(/^\[(.*)\]$/, '$1')
    .toLowerCase();
}

/** Where the headers of a request are, when its line is longer than what an event keeps of it. */
export const HEADERS_FIELD = 'http.request.headers';

/**
 * The headers that a server wrote of a request, as the client sent them: `Name: value`, one in
 * each line. Caddy writes every one, and Traefik the ones that it is told to keep, and only the
 * user agent and the referer are fields. An event keeps the first `MAX_MESSAGE_LENGTH` characters
 * of its line, and what a rule looks for anywhere in the line is looked for there and in the
 * fields (S70-02): a header after them was looked at by no rule, and since no field was cut
 * nothing said so. Behind an address of 8,200 letters, Log4Shell in a header of its own raised
 * nothing (unseen review, R07).
 *
 * Undefined for a line that the event keeps whole, which says them already. A text longer than
 * a field keeps is cut there, and the event says that something of it was left out.
 */
export function headersOf(
  line: string,
  headers: Iterable<readonly [name: string, value: unknown]>,
): string | undefined {
  if (line.length <= MAX_MESSAGE_LENGTH) return undefined;
  const said: string[] = [];
  let length = 0;
  for (const [name, value] of headers) {
    for (const one of Array.isArray(value) ? value : [value]) {
      // Nothing after what a field keeps is kept: the rest is not gone through.
      if (length > MAX_FIELD_LENGTH) return said.join('\n');
      const text = `${name}: ${typeof one === 'string' ? one : (JSON.stringify(one) ?? '')}`;
      said.push(text);
      length += text.length + 1;
    }
  }
  return said.length === 0 ? undefined : said.join('\n');
}

/** The log that a server has as it comes. It is of the only site, or of any that has no other. */
const ONLY_LOG = /^\/var\/log\/(?:nginx|apache2|httpd)\/access[._]log$/;
/** Which file the line comes from, when that says something: each site usually has its own log. */
const siteFile = (file: string | undefined): string | undefined =>
  file === undefined || ONLY_LOG.test(file) ? undefined : file;

/** The logsources of each server's log. Sigma's web rules ask for the category. */
export const WEB_SERVICES: Readonly<Record<WebLogSource, string>> = {
  nginx_access: 'nginx',
  apache_access: 'apache',
  caddy_access: 'caddy',
  traefik_access: 'traefik',
};

export const webLogsources = (source: WebLogSource): LogSource[] => [
  { category: 'webserver' },
  { service: WEB_SERVICES[source] },
];

export function webEvent(
  source: WebLogSource,
  ctx: IngestContext,
  message: string,
  line: WebLine,
): ParseResult {
  const { request, client, status, bytes, referer, userAgent, user, site } = line;
  const fields: Record<string, FieldValue | undefined> = {
    'process.name': WEB_SERVICES[source],
    // Sigma webserver fields (raw text).
    'c-ip': client,
    'cs-username': user,
    'cs-host': site,
    'cs-method': request?.method,
    'cs-uri-stem': request?.stem,
    'cs-uri-query': request?.query,
    'cs-version': request?.version,
    'sc-status': status,
    'sc-bytes': bytes,
    'cs-referer': referer,
    'cs-user-agent': userAgent,
    // ECS-style web fields.
    'http.request.method': request?.method,
    'url.domain': site === undefined ? undefined : domainOf(site),
    'url.path': request?.stem,
    'url.query': request?.query,
    'url.original': request?.target,
    'url.query_decoded': request?.query === undefined ? undefined : decodeQuery(request.query),
    'url.decoded': request && addressRead(request.stem, request.query),
    'http.response.status_code': status,
    'http.response.body.bytes': bytes,
    'http.request.referrer': referer,
    'user_agent.original': userAgent,
    'http.version': request?.version?.slice('HTTP/'.length),
    'http.request.time': line.seconds,
    'source.address': client,
    'log.file.path': site === undefined ? siteFile(ctx.file) : undefined,
    ...line.more,
    [LOG_FLAGS_FIELD]: line.cut === true ? TRUNCATED_FLAG : undefined,
  };
  return buildEvent({
    ts: line.ts,
    source,
    host: ctx.host,
    logsources: webLogsources(source),
    category: 'web',
    action: request ? 'http_request' : 'http_malformed',
    outcome: status === undefined ? 'unknown' : status < 400 ? 'success' : 'failure',
    user,
    srcIp: line.srcIp ?? (client === undefined ? undefined : normalizeIp(client)),
    srcPort: line.srcPort,
    message,
    fields,
  });
}
