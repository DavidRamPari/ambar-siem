/**
 * The search language over an event in memory: what a search means, written with the event
 * as its parser made it and without SQL. The tests ask PostgreSQL and this, and both have to
 * find the same events.
 */
import type { FieldTest, NormalizedEvent, Pattern, Search } from '@centinela/shared';
import ipaddr from 'ipaddr.js';
import { INSIDE_WORD_JS } from '../../src/db/word-marks.js';

const escaped = (text: string) => text.replaceAll(/[\\^$.*+?()[\]{}|/]/g, '\\$&');

const source = (pattern: Pattern) =>
  pattern
    .map((piece) =>
      typeof piece === 'string' ? escaped(piece) : piece.any === 'many' ? '.*' : '.',
    )
    .join('');

const CLASSIFICATION = ['event.action', 'event.category', 'event.outcome'];

/** Everything an event says, each thing by itself. */
function saidBy(event: NormalizedEvent): string[] {
  const values = Object.entries(event.fields)
    .filter(([name, value]) => value !== null && !CLASSIFICATION.includes(name))
    .map(([, value]) => String(value));
  const who = [event.host, event.user, event.srcIp, event.srcPort].filter(
    (value) => value !== undefined,
  );
  return [event.message, ...who.map(String), ...values];
}

/** The values a name has in an event: the column the dashboard calls so, and the field. */
function valuesOf(event: NormalizedEvent, name: string): string[] {
  const columns: Readonly<Record<string, string | number | undefined>> = {
    source: event.source,
    host: event.host,
    category: event.category,
    action: event.action,
    outcome: event.outcome,
    user: event.user,
    ip: event.srcIp,
    port: event.srcPort,
    message: event.message,
  };
  const column = Object.hasOwn(columns, name) ? columns[name] : undefined;
  const field = Object.hasOwn(event.fields, name) ? event.fields[name] : undefined;
  return [column, field].filter((value) => value !== undefined && value !== null).map(String);
}

function passes(value: string, test: FieldTest): boolean {
  switch (test.kind) {
    case 'present':
      return true;
    case 'like':
      return new RegExp(`^${source(test.pattern)}$`, 'isu').test(value);
    case 'compare': {
      if (!/^-?\d{1,15}(\.\d{1,6})?$/.test(value)) return false;
      const number = Number(value);
      if (test.op === '<') return number < test.number;
      if (test.op === '<=') return number <= test.number;
      return test.op === '>' ? number > test.number : number >= test.number;
    }
    case 'network': {
      const network = ipaddr.parse(test.address);
      const canonical = /^(?:(?:0|[1-9]\d{0,2})\.){3}(?:0|[1-9]\d{0,2})$|:/.test(value);
      if (!canonical || !ipaddr.isValid(value) || value.includes('%')) return false;
      const address = ipaddr.parse(value);
      return address.kind() === network.kind() && address.match([network, test.bits] as never);
    }
  }
}

export function matches(search: Search, event: NormalizedEvent): boolean {
  switch (search.kind) {
    case 'everything':
      return true;
    case 'and':
      return search.parts.every((part) => matches(part, event));
    case 'or':
      return search.parts.some((part) => matches(part, event));
    case 'not':
      return !matches(search.part, event);
    case 'field':
      return valuesOf(event, search.field).some((value) => passes(value, search.test));
    case 'text': {
      // Text may go on before and after, so a wildcard at an end says nothing more.
      const open = (piece: Pattern[number] | undefined) =>
        typeof piece === 'object' && piece.any === 'many';
      const from = search.pattern.findIndex((piece) => !open(piece));
      const to = search.pattern.findLastIndex((piece) => !open(piece)) + 1;
      const [first] = search.pattern;
      const startsWord = typeof first === 'string' && /^[\p{L}\p{N}]/u.test(first);
      // What takes no room, or is an accent apart from its letter, begins no word.
      const wordStart = `(?:^|[^\\p{L}\\p{N}${INSIDE_WORD_JS}])`;
      const text = `${startsWord ? wordStart : ''}${source(search.pattern.slice(from, to))}`;
      const expression = new RegExp(text, 'isu');
      return saidBy(event).some((said) => expression.test(said));
    }
  }
}
