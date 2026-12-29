/**
 * The hosts and the users that one delivery brings (S28, ARCHITECTURE §8.11), for the inventory
 * to note them (`db/entity-directory.ts`).
 *
 * Whoever tries passwords chooses the user names, as many as they like, so a name in a log is
 * nobody until something says that the account is there: it got in, ran something, or the system
 * did something with it. What a client says of itself in a web request is never enough.
 *
 * An account that Windows makes for one session is nobody new either (S82). OpenSSH has one for each
 * connection, also when nobody gets in, so whoever knocks often enough would fill what a host can
 * bring, and the account that they make afterwards would not be noted.
 */
import {
  isSharedAccount,
  sessionAccount,
  type NormalizedEvent,
  type SourceType,
} from '@centinela/shared';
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

type Said = Pick<NormalizedEvent, 'source' | 'outcome' | 'user' | 'host' | 'fields'>;

/** What Windows keeps of the name of a computer, where the name of a domain goes. */
const COMPUTER_NAME_LENGTH = 15;

/**
 * Whether somebody made the account, although it is called like those of Windows (S82). Anybody
 * can call theirs `sshd_4148` or `support$`, which `net user` does not list, and the domain tells
 * them apart:
 *
 * - Windows puts those of a session in names with a space (`VIRTUAL USERS`, `Window Manager`,
 *   `Font Driver Host`), and those of computers and domains do not have one;
 * - the account of a computer is of its domain, and never of the computer itself.
 */
function isDisguised({ user, host, fields }: Said & { user: string }): boolean {
  const said = fields['user.domain'];
  const domain = typeof said === 'string' ? said.trim().toLowerCase() : '';
  if (domain === '') return false;
  if (sessionAccount(user) !== undefined) return !domain.includes(' ');
  const [computer = ''] = host.toLowerCase().split('.');
  return user.trim().endsWith('$') && domain === computer.slice(0, COMPUTER_NAME_LENGTH);
}

/** Whose account the event proves to exist, if it does. */
export function provenUser(event: Said): string | undefined {
  const { source, outcome, user } = event;
  if (user === undefined || user.trim() === '') return undefined;
  if (outcome !== 'success' || CLAIMED.has(source)) return undefined;
  const isNobody = isSharedAccount(user) || sessionAccount(user) !== undefined;
  return isNobody && !isDisguised({ ...event, user }) ? undefined : user;
}

export class SeenNames {
  readonly #names = { host: new Map<string, SeenName>(), user: new Map<string, SeenName>() };
  readonly #sender: string;

  constructor(sender: string) {
    this.#sender = sender;
  }

  add(event: Said): void {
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
