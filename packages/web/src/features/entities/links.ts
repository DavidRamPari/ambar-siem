import type { EntityKind } from '@centinela/shared';

/**
 * The page of a host, a user or an address. The name is whatever a log said, and it is encoded
 * twice: the router reads `%2F` as a slash in what it has decoded once, so with one encoding the
 * link of the user `a%2Fb` opened the page of `a/b`. `nameOfPath` takes the second one off.
 */
export const entityPath = (kind: EntityKind, name: string): string =>
  `/risk/${kind}/${encodeURIComponent(encodeURIComponent(name))}`;

/** The name that `entityPath` wrote, from what the router gives of it. */
export function nameOfPath(written: string): string {
  try {
    return decodeURIComponent(written);
  } catch {
    // Somebody wrote the address by hand, with a `%` that encodes nothing.
    return written;
  }
}

/** Its events of the last week. */
export function eventsPath(kind: EntityKind, name: string): string {
  const field = kind === 'address' ? 'ip' : kind;
  return `/events?${new URLSearchParams({ [field]: name, range: '7d' }).toString()}`;
}

/** Every event of the last week that has the text, in whatever field. */
export const eventsNaming = (text: string): string =>
  `/events?${new URLSearchParams({ q: text, range: '7d' }).toString()}`;
