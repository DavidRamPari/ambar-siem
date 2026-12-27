/**
 * The hosts and the users that one delivery brings (S28, ARCHITECTURE §8.11), for the inventory
 * to note them (`db/entity-directory.ts`).
 *
 * Whoever tries passwords chooses the user names, as many as they like, so a name in a log is
 * nobody until something says that the account is there: it got in, ran something, or the system
 * did something with it. What a client says of itself in a web request is never enough.
 */
import { isSharedAccount, type NormalizedEvent, type SourceType } from '@centinela/shared';
import type { SeenName } from '../pipeline/types.js';

/**
 * These write the user of a request also when nothing asks for a password, or when it was not a
 * good one. Caddy only writes the one that it let in.
 */
const CLAIMED: ReadonlySet<SourceType> = new Set([
  'nginx_access',
  'apache_access',
  'traefik_access',
]);

/** Names of one kind that one delivery can bring. The inventory takes fewer from a host. */
export const MAX_SEEN_NAMES = 20_000;

/** Whose account the event proves to exist, if it does. */
export function provenUser(
  event: Pick<NormalizedEvent, 'source' | 'outcome' | 'user'>,
): string | undefined {
  const { user } = event;
  if (user === undefined || event.outcome !== 'success' || CLAIMED.has(event.source)) return;
  return user.trim() === '' || isSharedAccount(user) ? undefined : user;
}

export class SeenNames {
  readonly #names = { host: new Map<string, SeenName>(), user: new Map<string, SeenName>() };
  readonly #sender: string;

  constructor(sender: string) {
    this.#sender = sender;
  }

  add(event: Pick<NormalizedEvent, 'source' | 'outcome' | 'user' | 'host'>): void {
    this.#note('host', event.host, this.#sender);
    const user = provenUser(event);
    if (user !== undefined) this.#note('user', user, event.host);
  }

  #note(kind: SeenName['kind'], name: string, by: string): void {
    const names = this.#names[kind];
    if (names.has(name) || names.size >= MAX_SEEN_NAMES) return;
    names.set(name, { kind, name, by });
  }

  *[Symbol.iterator](): IterableIterator<SeenName> {
    yield* this.#names.host.values();
    yield* this.#names.user.values();
  }
}
