/**
 * What an address says of itself (S28, ARCHITECTURE §7.2): the network it belongs to, and for a
 * public one the country, from a file of this machine. Nobody outside is asked.
 */
import type { AddressFacts, AddressNetwork } from '@centinela/shared';
import ipaddr from 'ipaddr.js';
import type { Countries } from './countries.js';

/** Addresses that exist to be written in examples (RFC 5737, RFC 3849 and RFC 9637). */
const DOCUMENTATION = [
  '192.0.2.0/24',
  '198.51.100.0/24',
  '203.0.113.0/24',
  '2001:db8::/32',
  '3fff::/20',
].map((network) => ipaddr.parseCIDR(network));

const NETWORKS: ReadonlyMap<string, AddressNetwork> = new Map([
  ['unicast', 'public'],
  ['private', 'private'],
  ['uniqueLocal', 'private'],
  ['carrierGradeNat', 'carrier'],
  ['loopback', 'loopback'],
  ['linkLocal', 'link-local'],
  ['multicast', 'multicast'],
  ['broadcast', 'multicast'],
]);

export function networkOf(address: string): AddressNetwork {
  if (!ipaddr.isValid(address)) return 'reserved';
  const parsed = ipaddr.process(address);
  for (const network of DOCUMENTATION) {
    if (network[0].kind() === parsed.kind() && parsed.match(network)) return 'documentation';
  }
  return NETWORKS.get(parsed.range()) ?? 'reserved';
}

export function addressFacts(address: string, countries: Countries): AddressFacts {
  const network = networkOf(address);
  return { network, country: network === 'public' ? countries.of(address) : null };
}
