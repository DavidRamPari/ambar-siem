/**
 * The search language over the events of the mock (S20): enough of it for the demo data and
 * the tests of the dashboard. What the language means is checked in the server, against
 * PostgreSQL (`packages/server/test/search`).
 */
import type { FieldTest, NormalizedEvent, Pattern, Search } from '@centinela/shared';

const escaped = (text: string) => text.replaceAll(/[\\^$.*+?()[\]{}|/]/g, '\\$&');
const expression = (pattern: Pattern) =>
  pattern
    .map((piece) =>
      typeof piece === 'string' ? escaped(piece) : piece.any === 'many' ? '.*' : '.',
    )
    .join('');

/** The value a name has in an event, as text: what the dashboard shows, or a field. */
export function valueOf(event: NormalizedEvent, field: string): string | undefined {
  const shown: Readonly<Record<string, string | number | undefined>> = {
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
  const value = (Object.hasOwn(shown, field) ? shown[field] : undefined) ?? event.fields[field];
  return value === undefined || value === null ? undefined : String(value);
}

/** An IPv4 address as a number; the mock has no search of IPv6 networks. */
function numberOf(address: string): number | undefined {
  const octets = address.split('.').map(Number);
  return octets.length === 4 && octets.every((octet) => octet >= 0 && octet <= 255)
    ? octets.reduce((sum, octet) => sum * 256 + octet, 0)
    : undefined;
}

function passes(value: string, test: FieldTest): boolean {
  switch (test.kind) {
    case 'present':
      return true;
    case 'like':
      return new RegExp(`^${expression(test.pattern)}$`, 'isu').test(value);
    case 'compare': {
      const number = Number(value);
      if (Number.isNaN(number)) return false;
      const { op, number: than } = test;
      if (op === '<') return number < than;
      if (op === '<=') return number <= than;
      return op === '>' ? number > than : number >= than;
    }
    case 'network': {
      const [address, network] = [numberOf(value), numberOf(test.address)];
      if (address === undefined || network === undefined) return value === test.address;
      const size = 2 ** (32 - test.bits);
      return Math.floor(address / size) === Math.floor(network / size);
    }
  }
}

export function matchesSearch(search: Search, event: NormalizedEvent): boolean {
  switch (search.kind) {
    case 'everything':
      return true;
    case 'and':
      return search.parts.every((part) => matchesSearch(part, event));
    case 'or':
      return search.parts.some((part) => matchesSearch(part, event));
    case 'not':
      return !matchesSearch(search.part, event);
    case 'field': {
      const value = valueOf(event, search.field);
      return value !== undefined && passes(value, search.test);
    }
    case 'text': {
      const word = new RegExp(`(?:^|[^\\p{L}\\p{N}])${expression(search.pattern)}`, 'isu');
      const said = [event.message, event.host, event.user, event.srcIp];
      return [...said, ...Object.values(event.fields)].some(
        (value) => value !== undefined && value !== null && word.test(String(value)),
      );
    }
  }
}
