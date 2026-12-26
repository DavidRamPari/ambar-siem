/**
 * `nginx_access` and `apache_access` parsers (ARCHITECTURE §4.2): the combined log format
 *
 *   $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent
 *   "$http_referer" "$http_user_agent"
 *
 * optionally followed by a request time. Sigma webserver fields keep the raw, URL-encoded
 * text; `-` means absent. A request line that is not `METHOD SP target SP HTTP/x` (TLS
 * handshakes, scanner garbage) becomes `action: "http_malformed"`; a line that is not an
 * access-log line at all is rejected.
 *
 * A line longer than `MAX_LINE_LENGTH` is read up to the cut and marked `log.flags: truncated`,
 * as an event of Sysmon for Linux is (S15-R01). Whoever sends a request chooses how long its
 * line is: nginx with its default buffers writes one of 94,885 characters for an address, a
 * referer and a user agent of bytes that it escapes with four characters each. Rejected, such a
 * line was never evaluated, and the request was not there.
 */
import type { FieldValue, LogSource, SourceType } from '@centinela/shared';
import type { IngestContext, Parser, ParseResult } from '../pipeline/types.js';
import {
  buildEvent,
  LOG_FLAGS_FIELD,
  MAX_LINE_LENGTH,
  normalizeIp,
  parseCount,
  reject,
  sanitizeLine,
  TRUNCATED_FLAG,
  withoutNul,
} from './common.js';
import { parseAccessLogTime } from './time.js';

/**
 * Where the time of a line is: the first text between brackets, with no bracket in it, that has
 * the quote of the request right after it. Before it come the address, the identity and the user
 * of the request.
 *
 * The user is whatever the client wrote in its `Authorization: Basic` header. nginx logs it for
 * every request, also where nothing asks for a password, and escapes neither a space nor a
 * bracket in it: `curl -u 'a b:x'` gives `198.51.100.7 - a b [25/Oct/2026:14:03:12 -0500] ...`.
 * Read as three words before the time, such a line was not an access log line and was rejected,
 * and a rejected line is never evaluated. So the user is all that there is between the identity
 * and the time. It cannot have a time of its own with a quote after it: both servers escape the
 * quote (`\x22`, `\"`).
 */
const TIME_FIELD = / \[([^[\]]*)\] "/;
const CLIENT = /^(\S+) (\S+) (.*)$/;
/**
 * From the quote of the request on. Quoted fields allow escaped characters (`\"` from Apache,
 * `\x22` from nginx). The alternatives inside the quotes are disjoint, so matching is linear.
 */
const REQUEST_ON =
  /^"((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-) "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)"(?: (.*))?$/;
/**
 * The same of a line that was cut: the fields that arrived whole, in their order, and what there
 * is of the text that the cut fell in. A status and a size count only with the space after them:
 * half a number is another number. Nothing follows an optional part, so a part that is not there
 * is not looked for twice.
 */
const CUT_REQUEST_ON =
  /^"((?:[^"\\]|\\.)*)(?:" (\d{3}) (?:(\d+|-) (?:"((?:[^"\\]|\\.)*)(?:" "((?:[^"\\]|\\.)*))?)?)?)?/;
const REQUEST_LINE = /^([A-Za-z][A-Za-z0-9_-]{0,31}) (\S+) (HTTP\/\d(?:\.\d)?)$/;
/** A request that the cut fell in: its method and what arrived of its target. */
const CUT_REQUEST_LINE = /^([A-Za-z][A-Za-z0-9_-]{0,31}) (\S+)(?: \S*)?$/;
const REQUEST_TIME = /^(\d{1,9}(?:\.\d{1,9})?)(?: |$)/;

function absent(value: string | undefined): string | undefined {
  return value === undefined || value === '-' || value === '' ? undefined : value;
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

interface RequestParts {
  method: string;
  target: string;
  stem: string;
  query: string | undefined;
  /** Not there in a request that the cut fell in. */
  version: string | undefined;
}

function parseRequestLine(request: string, cut: boolean): RequestParts | undefined {
  const m = (cut ? CUT_REQUEST_LINE : REQUEST_LINE).exec(request);
  if (!m) return undefined;
  const [, method = '', target = '', version] = m;
  const q = target.indexOf('?');
  return {
    method,
    target,
    stem: q === -1 ? target : target.slice(0, q),
    query: q === -1 ? undefined : absent(target.slice(q + 1)),
    version,
  };
}

export function createAccessLogParser(
  source: Extract<SourceType, 'nginx_access' | 'apache_access'>,
  service: 'nginx' | 'apache',
): Parser {
  const logsources: LogSource[] = [{ category: 'webserver' }, { service }];

  function parse(raw: string, ctx: IngestContext): ParseResult {
    const line = sanitizeLine(raw);
    // Each pattern is tried once, where the one before ended: the time it takes is of its length.
    const at = TIME_FIELD.exec(line);
    const client = at === null ? null : CLIENT.exec(line.slice(0, at.index));
    const rest = at === null ? '' : line.slice(at.index + at[0].length - 1);
    const whole = at === null ? null : REQUEST_ON.exec(rest);
    // A line as long as a line may be that does not end as one was cut: `readLines` and
    // `sanitizeLine` keep that much of a longer one.
    const cut = whole === null && raw.length >= MAX_LINE_LENGTH;
    const m = cut ? CUT_REQUEST_ON.exec(rest) : whole;
    if (!at || !client || !m) return reject('not an access log line');
    const [, remoteAddr = '', identity = '', remoteUser] = client;
    // An address where the identity is: a format with something before the address, such as
    // Apache's `vhost_combined`. Its address would be lost, and its user would be two words.
    if (normalizeIp(identity) !== undefined) return reject('not an access log line');
    const [, time = ''] = at;
    const [, request = '', status, bytes, referer, userAgent, trailer] = m;

    const ts = parseAccessLogTime(time);
    if (ts === undefined) return reject('invalid timestamp');

    const statusCode = status === undefined ? undefined : Number(status);
    const bodyBytes = parseCount(absent(bytes));
    const user = absent(remoteUser);
    const srcIp = normalizeIp(remoteAddr);
    // The cut fell in the request when the quote that ends it is not there.
    const req = parseRequestLine(request, cut && rest[request.length + 1] !== '"');
    const requestTime = trailer === undefined ? undefined : REQUEST_TIME.exec(trailer)?.[1];

    const fields: Record<string, FieldValue | undefined> = {
      'process.name': service,
      // Sigma webserver fields (raw text).
      'c-ip': remoteAddr,
      'cs-username': user,
      'cs-method': req?.method,
      'cs-uri-stem': req?.stem,
      'cs-uri-query': req?.query,
      'cs-version': req?.version,
      'sc-status': statusCode,
      'sc-bytes': bodyBytes,
      'cs-referer': absent(referer),
      'cs-user-agent': absent(userAgent),
      // ECS-style web fields.
      'http.request.method': req?.method,
      'url.path': req?.stem,
      'url.query': req?.query,
      'url.original': req?.target,
      'url.query_decoded': req?.query === undefined ? undefined : decodeQuery(req.query),
      'http.response.status_code': statusCode,
      'http.response.body.bytes': bodyBytes,
      'http.request.referrer': absent(referer),
      'user_agent.original': absent(userAgent),
      'http.version': req?.version?.slice('HTTP/'.length),
      'http.request.time': requestTime === undefined ? undefined : Number(requestTime),
      'source.address': remoteAddr,
      [LOG_FLAGS_FIELD]: cut ? TRUNCATED_FLAG : undefined,
    };

    return buildEvent({
      ts,
      source,
      host: ctx.host,
      logsources,
      category: 'web',
      action: req ? 'http_request' : 'http_malformed',
      outcome: statusCode === undefined ? 'unknown' : statusCode < 400 ? 'success' : 'failure',
      user,
      srcIp,
      message: line,
      fields,
    });
  }

  return { source, input: 'line', parse };
}

export const nginxAccessParser = createAccessLogParser('nginx_access', 'nginx');
export const apacheAccessParser = createAccessLogParser('apache_access', 'apache');
