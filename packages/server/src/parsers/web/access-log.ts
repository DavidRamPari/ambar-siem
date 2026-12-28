/**
 * The logs that nginx and Apache write (ARCHITECTURE §4.2), one request in each line:
 *
 *   $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent
 *   "$http_referer" "$http_user_agent"
 *
 * which both call `combined`, optionally followed by a request time. Apache has two more, and
 * each is what somebody has without having chosen it (S68):
 *
 * - `common` has no referer and no user agent. Apache's own configuration for HTTPS writes it, so
 *   it is what Red Hat and its family have in `ssl_access_log`.
 * - `vhost_combined` begins with the site and its port. Debian and Ubuntu write it, in
 *   `other_vhosts_access.log`, for each site that has no log of its own.
 *
 * nginx has the two of Nginx Proxy Manager (`proxy-manager.ts`), which begin with the time.
 *
 * `-` means absent. A request line that is not `METHOD SP target SP HTTP/x`, nor one of HTTP/0.9
 * without its version (TLS handshakes, scanner garbage), becomes `action: "http_malformed"`; a
 * line that is not of an access log at all is rejected.
 *
 * A line longer than `MAX_LINE_LENGTH` is read up to the cut and marked `log.flags: truncated`,
 * as an event of Sysmon for Linux is (S15-R01). Whoever sends a request chooses how long its
 * line is: nginx with its default buffers writes one of 94,885 characters for an address, a
 * referer and a user agent of bytes that it escapes with four characters each. Rejected, such a
 * line was never evaluated, and the request was not there.
 */
import type { IngestContext, Parser, ParseResult } from '../../pipeline/types.js';
import { MAX_LINE_LENGTH, normalizeIp, parseCount, reject, sanitizeLine } from '../common.js';
import { parseAccessLogTime } from '../time.js';
import { readProxyManager } from './proxy-manager.js';
import { INVALID_TIME_REASON, NOT_ACCESS_LOG_REASON } from './reasons.js';
import { absent, webEvent, webRequest, type WebLine, type WebRequest } from './request.js';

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
export const TIME_FIELD = / \[([^[\]]*)\] "/;
// A word goes up to the next plain space, and `.` is any character (`s`): U+2028, a hard space
// and the like are of a text and end nothing. nginx and Apache escape them, but a format of nginx
// with `escape=json` or `escape=none` has them as the client wrote them, and with `\S` a request
// with one in its address was garbage (unseen review, R12).
const CLIENT = /^([^ ]+) ([^ ]+) (.*)$/s;
/** `shop.example:443`, which `vhost_combined` writes before the address. */
const VHOST = /^([^ ]+):\d{1,5}$/;
/**
 * From the quote of the request on. Quoted fields allow escaped characters (`\"` from Apache,
 * `\x22` from nginx). The alternatives inside the quotes are disjoint, so matching is linear.
 */
const REQUEST_ON =
  /^"((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)"(?: (.*))?)?$/s;
/**
 * The same of a line that was cut: the fields that arrived whole, in their order, and what there
 * is of the text that the cut fell in. A status and a size count only with the space after them:
 * half a number is another number. Nothing follows an optional part, so a part that is not there
 * is not looked for twice.
 */
const CUT_REQUEST_ON =
  /^"((?:[^"\\]|\\.)*)(?:" (\d{3}) (?:(\d+|-) (?:"((?:[^"\\]|\\.)*)(?:" "((?:[^"\\]|\\.)*))?)?)?)?/s;
/**
 * `METHOD SP target SP HTTP/x`, as the servers themselves read it and not only as it should be
 * written. nginx takes more than one space between the parts and answers. Both answer a request
 * without a version, which is one of HTTP/0.9: its target is a path, so two words of a scanner
 * are still no request. Read as garbage, a request that got its answer had no method and no
 * address, and the rules that ask for a `GET` found nothing in it (unseen review, R04).
 *
 * A method is any token (RFC 9110, 5.6.2), of any length. nginx takes capitals, `_` and `-`, and
 * Apache every token, and each passes it on to the application: PHP runs the page whatever the
 * method says. As a word of at most 32 letters, digits, `_` and `-` that begins with a letter,
 * `GE.T /wp-login.php HTTP/1.1` and a method of 40 letters were garbage with an answer of 200,
 * and no rule that reads the path or the query found them (unseen review, R06). What a client of
 * TLS says first has a backslash where nginx and Apache escape it, which no token has.
 */
const METHOD = "[!#$%&'*+.^_`|~0-9A-Za-z-]+";
const REQUEST_LINE = new RegExp(`^(${METHOD}) +(?:([^ ]+) +(HTTP\\/\\d(?:\\.\\d)?)|(\\/[^ ]*)) *$`);
/** A request that the cut fell in: its method and what arrived of its target. */
const CUT_REQUEST_LINE = new RegExp(`^(${METHOD}) +([^ ]+)(?: [^ ]*)?$`);
const REQUEST_TIME = /^(\d{1,9}(?:\.\d{1,9})?)(?: |$)/;

function parseRequestLine(request: string, cut: boolean): WebRequest | undefined {
  if (cut) {
    const [, method, target] = CUT_REQUEST_LINE.exec(request) ?? [];
    return method === undefined || target === undefined
      ? undefined
      : webRequest(method, target, undefined);
  }
  const [, method, target, version, path] = REQUEST_LINE.exec(request) ?? [];
  const asked = target ?? path;
  return method === undefined || asked === undefined
    ? undefined
    : webRequest(method, asked, version);
}

/** Who asked, and what for: all that there is before the time. */
interface Client {
  site: string | undefined;
  address: string;
  user: string;
}

function readClient(before: string): Client | undefined {
  const first = CLIENT.exec(before);
  if (!first) return undefined;
  const [, address = '', identity = '', user = ''] = first;
  if (normalizeIp(identity) === undefined) return { site: undefined, address, user };
  // An address where the identity would be: something else goes first. When it is a site and its
  // port, the rest is as in any other line. An address of IPv6 may end like a port, and is one.
  const site = normalizeIp(address) === undefined ? VHOST.exec(address)?.[1] : undefined;
  const rest = site === undefined ? null : CLIENT.exec(before.slice(address.length + 1));
  return rest === null ? undefined : { site, address: identity, user: rest[3] ?? '' };
}

/** A line of `combined`, `common` or `vhost_combined`. Why not, when it is not one. */
function readAccessLog(line: string, long: boolean): WebLine | string {
  // Each pattern is tried once, where the one before ended: the time it takes is of its length.
  const at = TIME_FIELD.exec(line);
  const client = at === null ? undefined : readClient(line.slice(0, at.index));
  const rest = at === null ? '' : line.slice(at.index + at[0].length - 1);
  const whole = at === null ? null : REQUEST_ON.exec(rest);
  // A line as long as a line may be that does not end as one was cut: `readLines` and
  // `sanitizeLine` keep that much of a longer one. One that ends after its size may be of
  // `common`, or of `combined` with the cut there, or in the middle of that number.
  const cut = long && whole?.[4] === undefined;
  const m = cut ? CUT_REQUEST_ON.exec(rest) : whole;
  if (!at || !client || !m) return NOT_ACCESS_LOG_REASON;
  const ts = parseAccessLogTime(at[1] ?? '');
  if (ts === undefined) return INVALID_TIME_REASON;

  const [, request = '', status, bytes, referer, userAgent, trailer] = m;
  const took = trailer === undefined ? undefined : REQUEST_TIME.exec(trailer)?.[1];
  return {
    ts,
    client: client.address,
    // Apache writes a user that is empty as two quotes.
    user: client.user === '""' ? undefined : absent(client.user),
    // The cut fell in the request when the quote that ends it is not there.
    request: parseRequestLine(request, cut && rest[request.length + 1] !== '"'),
    status: status === undefined ? undefined : Number(status),
    bytes: parseCount(absent(bytes)),
    referer: absent(referer),
    userAgent: absent(userAgent),
    site: client.site,
    seconds: took === undefined ? undefined : Number(took),
    cut,
  };
}

function accessLogParser(source: 'nginx_access' | 'apache_access'): Parser {
  function parse(raw: string, ctx: IngestContext): ParseResult {
    const line = sanitizeLine(raw);
    const long = raw.length >= MAX_LINE_LENGTH;
    // An address never begins with a bracket in these logs: `[::1]` is how a URL writes it.
    const read = line.startsWith('[') ? readProxyManager(line, long) : readAccessLog(line, long);
    return typeof read === 'string' ? reject(read) : webEvent(source, ctx, line, read);
  }
  return { source, input: 'line', parse };
}

export const nginxAccessParser = accessLogParser('nginx_access');
export const apacheAccessParser = accessLogParser('apache_access');
