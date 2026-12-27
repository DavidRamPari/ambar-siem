/**
 * `mikrotik` parser (ARCHITECTURE §4.10): the log of a MikroTik with RouterOS.
 *
 * As it comes, RouterOS sends its topics and its message and nothing else, not even the priority
 * of syslog: `system,error,critical login failure for user admin from 198.51.100.7 via ssh`. The
 * time is then when it arrived, which is right more often than the clock of a router without a
 * battery, and the host is the one that the collector has for its address. With
 * `remote-log-format=syslog` (`bsd-syslog=yes` before 7.18) there is a header of RFC 3164 before
 * the message, and the topics only when `add-topics-string` says so.
 *
 * Its CEF is rejected with a reason that says to use the default format: what RouterOS does there
 * with an equals sign that somebody else wrote is not known here.
 */
import type { LogSource } from '@centinela/shared';
import type { IngestContext, Parser, ParseResult } from '../../pipeline/types.js';
import { buildEvent, normalizeIp, parsePort, reject } from '../common.js';
import {
  HOST_NOT_ALLOWED_FOR_SENDER_REASON,
  hostOf,
  readSyslogHeader,
  readSyslogInput,
  syslogFields,
} from '../syslog/index.js';
import { levelOf, readMessage, splitTopics } from './messages.js';

const PRODUCT = 'mikrotik';

/** Logsources of an event of RouterOS, whose first topic is its service. For `db/logsources.ts`. */
export function mikrotikLogsources(topics: string | undefined): LogSource[] {
  const service = topics?.split(',')[0];
  return [
    service === undefined || service === '' ? { product: PRODUCT } : { product: PRODUCT, service },
  ];
}

const addressOf = (text: string | undefined) =>
  text === undefined ? undefined : normalizeIp(text);

export function parseMikrotik(raw: string, ctx: IngestContext): ParseResult {
  const input = readSyslogInput(raw);
  if (typeof input === 'string') return reject(input);
  const { text, meta } = input;
  const reference = meta.received ?? ctx.receivedAt;
  const header = readSyslogHeader(text, {
    zone: ctx.timezone,
    reference,
    defaultYear: ctx.defaultYear,
    withoutTag: true,
  });
  if (typeof header === 'string') return reject(header);
  if (header.msg.trimStart().startsWith('CEF:')) {
    return reject('MikroTik CEF format is not supported; use the default format');
  }
  const { topics, message } = splitTopics(header.msg.trimStart());
  if (message === '') return reject('empty line');
  const host = hostOf(meta, header.hostname, ctx.host);
  if (host === undefined) return reject(HOST_NOT_ALLOWED_FOR_SENDER_REASON);

  const said = readMessage(topics, message);
  const { 'destination.address': reached, 'destination.port': port, ...fields } = said.fields;
  const srcIp = addressOf(said.source);
  const listed = topics.length === 0 ? undefined : topics.join(',');
  return buildEvent({
    ts: (header.invalidTime === true ? undefined : header.ts) ?? reference.getTime(),
    source: 'mikrotik',
    host,
    logsources: mikrotikLogsources(listed),
    category: said.category,
    action: said.action,
    outcome: said.outcome,
    user: said.user,
    srcIp,
    srcPort: parsePort(said.sourcePort),
    message: text,
    fields: {
      'mikrotik.topics': listed,
      'log.level': levelOf(topics),
      // From the same network somebody can come in by the MAC, without an address.
      'source.address': srcIp === undefined ? said.source : undefined,
      ...fields,
      'destination.ip': typeof reached === 'string' ? addressOf(reached) : undefined,
      'destination.port': typeof port === 'string' ? parsePort(port) : undefined,
      'observer.vendor': 'MikroTik',
      'observer.product': 'RouterOS',
      'observer.name': header.hostname,
      ...syslogFields(header, meta),
      'syslog.product': undefined,
    },
  });
}

/** `object`: the envelope of the collector reaches it whole (ARCHITECTURE §4.5). */
export const mikrotikParser: Parser = {
  source: 'mikrotik',
  input: 'object',
  parse: parseMikrotik,
};
