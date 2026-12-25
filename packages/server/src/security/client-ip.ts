import type { Request } from 'express';
import { ipKeyGenerator } from 'express-rate-limit';
import { normalizeIp } from '../parsers/common.js';

/**
 * Client address for lockout and the audit log, normalized like event IPs (IPv4-mapped
 * IPv6 becomes IPv4). Behind a reverse proxy it is only right when `TRUST_PROXY` is set.
 */
export function clientIp(req: Request): string | null {
  return normalizeIp(req.ip ?? '') ?? null;
}

/**
 * Whoever has IPv6 has millions of addresses, and could try each password from another one. Those
 * of a home or an office are of one /56 or larger, so they are counted together (S41).
 */
export const IPV6_PREFIX = 56;

/** What the requests of a client are counted by: its address, or the network of an IPv6 one. */
export function clientKey(req: Request): string {
  const ip = clientIp(req);
  return ip === null ? 'unknown' : ipKeyGenerator(ip, IPV6_PREFIX);
}
