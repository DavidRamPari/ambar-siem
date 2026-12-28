/**
 * `caddy_access` parser (ARCHITECTURE §4.2, S68): one JSON object for each request, as the `log`
 * directive of a site writes it to a file unless it is told of another format.
 *
 *   {"level":"info","ts":1798364667.13,"logger":"http.log.access.log0","msg":"handled request",
 *    "request":{"remote_ip":"198.51.100.7","remote_port":"47434","client_ip":"198.51.100.7",
 *    "proto":"HTTP/2.0","method":"GET","host":"shop.example","uri":"/?q=1","headers":{...}},
 *    "bytes_read":0,"user_id":"","duration":0.0529,"size":5,"status":200,"resp_headers":{...}}
 *
 * `client_ip` is who asked, once Caddy looked at whether it trusts who brought the request
 * (`trusted_proxies`); versions before 2.7 have only `remote_ip`, and before 2.5 `remote_addr`.
 * `user_id` is somebody who gave a good password to Caddy itself, and nobody else is there: what
 * a client only says of itself is in its headers, which Caddy writes as `REDACTED`.
 *
 * Caddy writes other things as JSON too, and one of them (`http.log.error`) has the request that
 * is also in its access log. Only what its access logger wrote is a request.
 */
import { z } from 'zod';
import type { IngestContext, Parser, ParseResult } from '../../pipeline/types.js';
import { normalizeIp, parsePort, reject, sanitizeLine } from '../common.js';
import { parseAccessLogTime, parseRfc3339Time } from '../time.js';
import { readJsonLine } from '../json-line.js';
import { INVALID_TIME_REASON } from './reasons.js';
import { absent, HEADERS_FIELD, headersOf, webEvent, webRequest } from './request.js';

export const NOT_CADDY_REASON = 'not a line of the access log of Caddy';
const ACCESS_LOGGER = 'http.log.access';
/** What its access logger says of a request, for one whose configuration leaves the logger out. */
const HANDLED = 'handled request';

const text = z.string().optional().catch(undefined);
const count = z.number().finite().nonnegative().optional().catch(undefined);
const lineSchema = z.object({
  ts: z.union([z.number(), z.string()]),
  logger: text,
  msg: text,
  request: z.object({
    remote_ip: text,
    remote_port: text,
    remote_addr: text,
    client_ip: text,
    proto: text,
    method: text,
    host: text,
    uri: text,
    headers: z.record(z.string(), z.unknown()).optional().catch(undefined),
  }),
  user_id: text,
  duration: count,
  size: count,
  status: count,
});
type Line = z.infer<typeof lineSchema>;

/** No date is later than this one. */
const LAST_DATE_MS = 8.64e15;

/** `ts` in each of the ways that `time_format` knows and that say of which moment they are. */
function readTime(ts: Line['ts'], zone: string): number | undefined {
  if (typeof ts === 'string') {
    // `iso8601` has no colon in its offset.
    return (
      parseRfc3339Time(ts.replace(/([+-]\d{2})(\d{2})$/, '$1:$2'), zone) ?? parseAccessLogTime(ts)
    );
  }
  if (!Number.isFinite(ts) || ts <= 0) return undefined;
  // Seconds, unless there are as many as only milliseconds or nanoseconds can be.
  const ms = Math.round(ts < 1e11 ? ts * 1_000 : ts < 1e14 ? ts : ts / 1e6);
  return ms <= LAST_DATE_MS ? ms : undefined;
}

/** The first value of a header, whatever the case of its name. */
function header(headers: Line['request']['headers'], name: string): string | undefined {
  const found = Object.entries(headers ?? {}).find(([key]) => key.toLowerCase() === name)?.[1];
  const value: unknown = Array.isArray(found) ? found[0] : found;
  return typeof value === 'string' ? absent(value) : undefined;
}

function parse(raw: string, ctx: IngestContext): ParseResult {
  const json = readJsonLine(raw);
  const read = lineSchema.safeParse(json?.value);
  if (json === undefined || !read.success) return reject(NOT_CADDY_REASON);
  const { request, logger, msg, ...line } = read.data;
  const { method, uri } = request;
  const access = logger === undefined ? msg === HANDLED : logger.startsWith(ACCESS_LOGGER);
  // The cut may fall before the address, in a site as long as whoever asks wants.
  if (!access || (!json.cut && (method === undefined || uri === undefined))) {
    return reject(NOT_CADDY_REASON);
  }
  const ts = readTime(line.ts, ctx.timezone);
  if (ts === undefined) return reject(INVALID_TIME_REASON);
  const [, address, port] = /^(.*):(\d{1,5})$/.exec(request.remote_addr ?? '') ?? [];
  const connected = request.remote_ip ?? address;
  const client = absent(request.client_ip) ?? absent(connected);
  // The port is of who connected, which behind a proxy is not who asked.
  const direct = client !== undefined && client === connected;
  return webEvent('caddy_access', ctx, sanitizeLine(raw), {
    ts,
    client: client === undefined ? undefined : (normalizeIp(client) ?? client),
    srcPort: direct ? parsePort(request.remote_port ?? port) : undefined,
    user: absent(line.user_id),
    request:
      method === undefined || uri === undefined
        ? undefined
        : webRequest(method, uri, request.proto),
    // Zero is of a request that no site answered.
    status: line.status === 0 ? undefined : line.status,
    bytes: line.size,
    referer: header(request.headers, 'referer'),
    userAgent: header(request.headers, 'user-agent'),
    site: absent(request.host),
    seconds: line.duration,
    more: {
      // Who connected, when it is not who asked.
      'caddy.peer': direct ? undefined : absent(connected),
      [HEADERS_FIELD]: headersOf(raw, Object.entries(request.headers ?? {})),
    },
    cut: json.cut,
  });
}

export const caddyAccessParser: Parser = { source: 'caddy_access', input: 'line', parse };
