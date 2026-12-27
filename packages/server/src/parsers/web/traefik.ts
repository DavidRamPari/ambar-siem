/**
 * `traefik_access` parser (ARCHITECTURE §4.2, S68): what Traefik writes with `accessLog`, in
 * either of its formats.
 *
 * As JSON, one object for each request with the names of its `logdata.go`:
 *
 *   {"ClientAddr":"198.51.100.7:41342","ClientHost":"198.51.100.7","ClientUsername":"-",
 *    "DownstreamContentSize":19,"DownstreamStatus":404,"Duration":36124,"RequestHost":
 *    "shop.example","RequestMethod":"GET","RequestPath":"/?q=1","RequestProtocol":"HTTP/2.0",
 *    "StartUTC":"2026-12-27T09:44:27.1332154Z","request_User-Agent":"curl/8.5.0",...}
 *
 * and as text, which is what it writes when nobody chose (`CommonLogFormatter`):
 *
 *   198.51.100.7 - - [27/Dec/2026:09:44:27 +0000] "GET /?q=1 HTTP/2.0" 404 19 "-" "curl/8.5.0" 1
 *   "shop@docker" "http://172.18.0.3:80" 0ms
 *
 * The text does not say which site was asked for, and it has a trap: Traefik escapes in it the
 * quotes of the user agent and of the referer, and neither their backslashes nor anything of the
 * address. A user agent that ends in `\`, or a quote in a query, makes a line that a reader of
 * nginx's format does not understand, and whoever attacks writes both. So each part is looked for
 * where only Traefik can have put it: the address has no spaces, what follows it is a number, and
 * what goes last is read from the end.
 *
 * The user is what the client wrote in its `Authorization: Basic` header, with a good password or
 * not. `ClientHost` is the whole `X-Forwarded-For` of whoever Traefik was told to trust. Each one
 * that passes a request on adds at the end who gave it to them, so the last one is who the one
 * that Traefik trusts saw, and the ones before it are what somebody said.
 */
import { z } from 'zod';
import type { IngestContext, Parser, ParseResult } from '../../pipeline/types.js';
import {
  MAX_LINE_LENGTH,
  normalizeIp,
  parseCount,
  parsePort,
  reject,
  sanitizeLine,
} from '../common.js';
import { parseAccessLogTime, parseRfc3339Time } from '../time.js';
import { readJsonLine } from '../json-line.js';
import { INVALID_TIME_REASON } from './reasons.js';
import { absent, webEvent, webRequest, type WebLine } from './request.js';

export const NOT_TRAEFIK_REASON = 'not a line of the access log of Traefik';

/** The last address of a list of them, or of one alone. */
export function lastAddress(list: string | undefined): string | undefined {
  const last = list?.slice(list.lastIndexOf(',') + 1).trim();
  return last === undefined ? undefined : normalizeIp(last);
}

const text = z.string().optional().catch(undefined);
const count = z.number().finite().nonnegative().optional().catch(undefined);
const lineSchema = z.object({
  ClientAddr: text,
  ClientHost: text,
  ClientUsername: text,
  DownstreamContentSize: count,
  DownstreamStatus: count,
  /** Nanoseconds. */
  Duration: count,
  RequestAddr: text,
  RequestHost: text,
  RequestMethod: text,
  RequestPath: text,
  RequestProtocol: text,
  RouterName: text,
  StartUTC: text,
  StartLocal: text,
  time: text,
  // Only when it is told to keep them (`fields.headers`).
  'request_User-Agent': text,
  request_Referer: text,
});

function readJson(raw: string, ctx: IngestContext): WebLine | string {
  const json = readJsonLine(raw);
  const read = lineSchema.safeParse(json?.value);
  if (json === undefined || !read.success) return NOT_TRAEFIK_REASON;
  const line = read.data;
  const { RequestMethod: method, RequestPath: path } = line;
  // Its own log is JSON too when it is told so, and is of no request.
  if (method === undefined && path === undefined && line.DownstreamStatus === undefined) {
    return NOT_TRAEFIK_REASON;
  }
  const time = line.StartUTC ?? line.StartLocal ?? line.time;
  const ts = time === undefined ? undefined : parseRfc3339Time(time, ctx.timezone);
  if (ts === undefined) return INVALID_TIME_REASON;
  const [, connected, port] = /^(.*):(\d{1,5})$/.exec(line.ClientAddr ?? '') ?? [];
  const peer = connected === undefined ? undefined : normalizeIp(connected);
  const srcIp = lastAddress(line.ClientHost) ?? peer;
  return {
    ts,
    client: absent(line.ClientHost) ?? peer,
    srcIp,
    // The port is of who connected, which behind another proxy is not who asked.
    srcPort: srcIp !== undefined && srcIp === peer ? parsePort(port) : undefined,
    user: absent(line.ClientUsername),
    request:
      method === undefined || path === undefined
        ? undefined
        : webRequest(method, path, line.RequestProtocol),
    status: line.DownstreamStatus,
    bytes: line.DownstreamContentSize,
    referer: absent(line.request_Referer),
    userAgent: absent(line['request_User-Agent']),
    site: absent(line.RequestAddr) ?? absent(line.RequestHost),
    seconds: line.Duration === undefined ? undefined : line.Duration / 1e9,
    more: {
      'traefik.router': absent(line.RouterName),
      // Who connected, when it is not who asked.
      'traefik.peer': peer !== srcIp ? peer : undefined,
    },
    cut: json.cut,
  };
}

/** The first text between brackets that is a time and has the quote of the request after it. */
const TIME = / \[(\d{2}\/[A-Z][a-z]{2}\/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\] "/;
const BEFORE = /^(.*?) - (.*)$/;
/** An address has no spaces, whatever else it has: Traefik would not have understood it. */
const REQUEST = /^(\S+) (\S+) ([^\s"]+)" (\d{3}|-) (\d+|-)(?: |$)/;
const CUT_REQUEST = /^(\S+) (\S+)/;
/** What goes last: how many it had, the router, the server behind and the time that it took. */
const COUNT = / (?:\d+|-)$/;
const TOOK = / (\d{1,12})ms$/;

/** A text between quotes at the end of a line, and what there is before it. */
function lastQuoted(line: string): { before: string; value: string } | undefined {
  if (!line.endsWith('"')) return undefined;
  const from = line.lastIndexOf('"', line.length - 2);
  return from === -1 ? undefined : { before: line.slice(0, from), value: line.slice(from + 1, -1) };
}

/** What follows the user agent, when it is all there. */
function readTail(rest: string): { before: string; router: string; seconds: number } | undefined {
  const took = TOOK.exec(rest);
  const server = took === null ? undefined : lastQuoted(rest.slice(0, took.index));
  const router = server === undefined ? undefined : lastQuoted(server.before.trimEnd());
  const counted = router === undefined ? null : COUNT.exec(router.before.trimEnd());
  if (took === null || router === undefined || counted === null) return undefined;
  return {
    before: router.before.slice(0, counted.index),
    router: router.value,
    seconds: Number(took[1]) / 1_000,
  };
}

/**
 * The referer and the user agent, of `"<referer>" "<user agent>"`. Where one ends and the other
 * begins is the first `" "`: Traefik puts a backslash before each quote of either, so neither has
 * those three characters, not even a referer that ends in a backslash.
 */
function readHeaders(text: string): { referer: string | undefined; userAgent: string | undefined } {
  const inner = text.replace(/^"/, '').replace(/"$/, '');
  const at = inner.indexOf('" "');
  return at === -1
    ? { referer: undefined, userAgent: absent(inner) }
    : { referer: absent(inner.slice(0, at)), userAgent: absent(inner.slice(at + 3)) };
}

function readText(line: string, long: boolean): WebLine | string {
  const at = TIME.exec(line);
  const before = at === null ? null : BEFORE.exec(line.slice(0, at.index));
  const ts = at === null ? undefined : parseAccessLogTime(at[1] ?? '');
  if (at === null || before === null) return NOT_TRAEFIK_REASON;
  if (ts === undefined) return INVALID_TIME_REASON;
  const [, client = '', user] = before;
  const rest = line.slice(at.index + at[0].length);
  const whole = REQUEST.exec(rest);
  const who = { ts, client: absent(client), srcIp: lastAddress(client), user: absent(user) };
  if (whole === null) {
    const [, method, path] = (long && CUT_REQUEST.exec(rest)) || [];
    if (method === undefined || path === undefined) return NOT_TRAEFIK_REASON;
    return { ...who, request: webRequest(method, path, undefined), cut: true };
  }
  const [all, method = '', path = '', version, status, bytes] = whole;
  const after = rest.slice(all.length);
  const tail = readTail(after);
  return {
    ...who,
    request: method === '-' ? undefined : webRequest(method, path, absent(version)),
    status: parseCount(absent(status)),
    bytes: parseCount(absent(bytes)),
    ...readHeaders(tail?.before ?? after),
    seconds: tail?.seconds,
    more: { 'traefik.router': absent(tail?.router) },
    // What goes last did not come. `genericCLF` does not have it, and is not that long.
    cut: long && tail === undefined,
  };
}

function parse(raw: string, ctx: IngestContext): ParseResult {
  const line = sanitizeLine(raw);
  const read = line.trimStart().startsWith('{')
    ? readJson(raw, ctx)
    : readText(line, raw.length >= MAX_LINE_LENGTH);
  return typeof read === 'string' ? reject(read) : webEvent('traefik_access', ctx, line, read);
}

export const traefikAccessParser: Parser = { source: 'traefik_access', input: 'line', parse };
