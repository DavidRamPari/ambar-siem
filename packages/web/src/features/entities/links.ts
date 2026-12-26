import type { EntityKind } from '@centinela/shared';

/** The page of a host, a user or an address. */
export const entityPath = (kind: EntityKind, name: string): string =>
  `/risk/${kind}/${encodeURIComponent(name)}`;

/** Its events of the last week. */
export function eventsPath(kind: EntityKind, name: string): string {
  const field = kind === 'address' ? 'ip' : kind;
  return `/events?${new URLSearchParams({ [field]: name, range: '7d' }).toString()}`;
}

/** Every event of the last week that has the text, in whatever field. */
export const eventsNaming = (text: string): string =>
  `/events?${new URLSearchParams({ q: text, range: '7d' }).toString()}`;
