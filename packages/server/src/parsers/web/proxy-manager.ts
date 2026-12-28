/**
 * The two formats of Nginx Proxy Manager (ARCHITECTURE §4.2, S68), which is nginx with a page to
 * set it up. They are `proxy` and `standard` in its `log-proxy.conf`, for what it passes on and
 * for what it answers by itself:
 *
 *   [$time_local] $upstream_cache_status $upstream_status $status - $request_method $scheme $host
 *   "$request_uri" [Client $remote_addr] [Length $body_bytes_sent] [Gzip $gzip_ratio]
 *   [Sent-to $server] "$http_user_agent" "$http_referer"
 *
 *   [$time_local] $status - $request_method $scheme $host "$request_uri" [Client $remote_addr] ...
 *
 * They say which site was asked for, and neither the user nor the version of HTTP. nginx escapes
 * the quotes, the backslashes and the bytes of what a client wrote, so where each part ends is
 * never the choice of whoever sent the request.
 */
import { parseCount } from '../common.js';
import { parseAccessLogTime } from '../time.js';
import { INVALID_TIME_REASON, NOT_ACCESS_LOG_REASON } from './reasons.js';
import { absent, webRequest, type WebLine } from './request.js';

/**
 * Up to the quote of the address. What is between the time and the status is what the server
 * behind answered, and there may be more than one: `502, 200`. It is of nginx, and short.
 */
const HEAD = /^\[([^[\]]*)\] (?:[A-Z0-9:,. -]{1,200}? )?(\d{3}) - ([^ ]+) ([^ ]+) ([^ ]+) "/;
/** What comes after, each where the one before ended. */
const QUOTED = /((?:[^"\\]|\\.)*)"/sy;
const CLIENT = / \[Client ([^\]]*)\]/y;
const LENGTH = / \[Length (\d+|-)\]/y;
const THE_REST = / \[Gzip [^\]]*\](?: \[Sent-to [^\]]*\])? "/y;
const BETWEEN = / "/y;

/** A line of either. Why not, when it is not one. */
export function readProxyManager(line: string, long: boolean): WebLine | string {
  const head = HEAD.exec(line);
  if (!head) return NOT_ACCESS_LOG_REASON;
  const [all, time = '', status, method = '', , host] = head;
  const ts = parseAccessLogTime(time);
  if (ts === undefined) return INVALID_TIME_REASON;

  let at = all.length;
  let cut = false;
  /** The next part, or undefined and nothing more of the line once one is not there. */
  const next = (part: RegExp): string | undefined => {
    if (cut) return undefined;
    part.lastIndex = at;
    const m = part.exec(line);
    if (!m) {
      cut = true;
      return undefined;
    }
    at = part.lastIndex;
    return m[1] ?? '';
  };
  /** A text between quotes; when the cut fell in it, what arrived. */
  const quoted = (): string | undefined => {
    if (cut) return undefined;
    const from = at;
    return next(QUOTED) ?? line.slice(from);
  };

  const target = quoted();
  const client = next(CLIENT);
  const bytes = next(LENGTH);
  next(THE_REST);
  const userAgent = quoted();
  next(BETWEEN);
  const referer = quoted();
  // A line that is not as long as a line may be was not cut: it is something else.
  if (cut && !long) return NOT_ACCESS_LOG_REASON;
  const asked = absent(target);
  return {
    ts,
    client: absent(client),
    // nginx writes a dash for the address of what it refused before it read one.
    request:
      asked === undefined || absent(method) === undefined
        ? undefined
        : webRequest(method, asked, undefined),
    status: Number(status),
    bytes: parseCount(absent(bytes)),
    referer: absent(referer),
    userAgent: absent(userAgent),
    site: absent(host),
    cut,
  };
}
