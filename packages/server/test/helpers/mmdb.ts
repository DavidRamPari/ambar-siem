/**
 * Writes a small database of countries in the MMDB format (the MaxMind DB File Format 2.0), so
 * that the tests need no file of anybody.
 */
import ipaddr from 'ipaddr.js';

type Value =
  | string
  | { uint16: number }
  | { uint32: number }
  | { uint64: number }
  | Value[]
  | Map<string, Value>;

/** The type of a value and its size, before its bytes. */
function control(type: number, size: number): Buffer {
  if (size >= 285) throw new Error('longer than this writer needs');
  const short = Math.min(size, 29);
  return Buffer.from([
    ...(type > 7 ? [short, type - 7] : [(type << 5) | short]),
    ...(size >= 29 ? [size - 29] : []),
  ]);
}

/** A whole number without the zeros in front. */
function whole(type: number, value: number): Buffer {
  const hex = value === 0 ? '' : value.toString(16);
  const bytes = Buffer.from(hex.length % 2 === 1 ? `0${hex}` : hex, 'hex');
  return Buffer.concat([control(type, bytes.length), bytes]);
}

function encode(value: Value): Buffer {
  if (typeof value === 'string') {
    const text = Buffer.from(value, 'utf8');
    return Buffer.concat([control(2, text.length), text]);
  }
  if (value instanceof Map) {
    const entries = [...value].flatMap(([key, held]) => [encode(key), encode(held)]);
    return Buffer.concat([control(7, value.size), ...entries]);
  }
  if (Array.isArray(value)) return Buffer.concat([control(11, value.length), ...value.map(encode)]);
  if ('uint16' in value) return whole(5, value.uint16);
  return 'uint32' in value ? whole(6, value.uint32) : whole(9, value.uint64);
}

const map = (entries: Record<string, Value>): Map<string, Value> =>
  new Map(Object.entries(entries));

/** A record as DB-IP and MaxMind write it, and as other databases do. */
export const nested = (code: string): Value => map({ country: map({ iso_code: code }) });
export const flat = (code: string): Value => map({ country_code: code });

/** The bits of a network, with an IPv4 one where a tree of IPv6 has them. */
function bitsOf(cidr: string): number[] {
  const [address, prefix] = ipaddr.parseCIDR(cidr);
  const bytes = address.toByteArray();
  const bits = bytes.flatMap((byte) => [7, 6, 5, 4, 3, 2, 1, 0].map((at) => (byte >> at) & 1));
  const own = bits.slice(0, prefix);
  return bytes.length === 4 ? [...Array<number>(96).fill(0), ...own] : own;
}

type Child = number | { data: number } | undefined;

export function mmdb(
  networks: Readonly<Record<string, Value>>,
  databaseType = 'DBIP-Country-Lite',
  builtAt = new Date('2026-12-01T00:00:00Z'),
): Buffer {
  const nodes: Array<[Child, Child]> = [[undefined, undefined]];
  const data: Buffer[] = [];
  let length = 0;
  for (const [cidr, record] of Object.entries(networks)) {
    const bits = bitsOf(cidr);
    let at = 0;
    for (const [i, bit] of bits.entries()) {
      const node = nodes[at];
      if (node === undefined) throw new Error('a network inside of another one');
      if (i === bits.length - 1) node[bit as 0 | 1] = { data: length };
      else {
        const next = node[bit as 0 | 1] ?? nodes.push([undefined, undefined]) - 1;
        if (typeof next !== 'number') throw new Error('a network inside of another one');
        node[bit as 0 | 1] = next;
        at = next;
      }
    }
    const bytes = encode(record);
    data.push(bytes);
    length += bytes.length;
  }
  const count = nodes.length;
  const pointer = (child: Child): number =>
    child === undefined ? count : typeof child === 'number' ? child : count + 16 + child.data;
  const tree = Buffer.alloc(count * 6);
  for (const [i, [left, right]] of nodes.entries()) {
    tree.writeUIntBE(pointer(left), i * 6, 3);
    tree.writeUIntBE(pointer(right), i * 6 + 3, 3);
  }
  const metadata = map({
    binary_format_major_version: { uint16: 2 },
    binary_format_minor_version: { uint16: 0 },
    build_epoch: { uint64: builtAt.getTime() / 1000 },
    database_type: databaseType,
    description: map({ en: 'made for a test' }),
    ip_version: { uint16: 6 },
    languages: ['en'],
    node_count: { uint32: count },
    record_size: { uint16: 24 },
  });
  return Buffer.concat([
    tree,
    Buffer.alloc(16),
    ...data,
    Buffer.from('\xab\xcd\xefMaxMind.com', 'latin1'),
    encode(metadata),
  ]);
}
