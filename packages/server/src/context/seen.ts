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
  type SessionAccount,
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

/** The logs that a Windows writes. */
const OF_WINDOWS: ReadonlySet<SourceType> = new Set(['windows_event', 'sysmon']);
/** The ones that a Linux writes of its own accounts. */
const OF_LINUX: ReadonlySet<SourceType> = new Set(['linux_auth', 'journald', 'sysmon_linux']);

/** The domain that an event says its account is of, in lower case; empty when it says none. */
function domainOf(fields: Said['fields']): string {
  const said = fields['user.domain'];
  return typeof said === 'string' ? said.trim().toLowerCase() : '';
}

/**
 * The account that Windows made for one session, when it is what the event says (S82), and
 * undefined for any other. The name is not enough: anybody can call an account of theirs
 * `sshd_4148`, and what tells is who wrote the event and the domain of the account.
 *
 * - Only a Windows makes them. In the log of a Linux, of a firewall or of anything else,
 *   `sshd_1` is an account that somebody made (after-0.4.4 review, R03).
 * - Windows puts its own in domains whose name has a space (`VIRTUAL USERS`, `Window Manager`,
 *   `Font Driver Host`), and those of computers and domains do not have one.
 */
export function sessionOf(
  { source, fields }: Pick<Said, 'source' | 'fields'>,
  user: string,
): SessionAccount | undefined {
  if (!OF_WINDOWS.has(source)) return undefined;
  const domain = domainOf(fields);
  return domain === '' || domain.includes(' ') ? sessionAccount(user) : undefined;
}

/**
 * Whether somebody made the account, although it is called like those of Windows (S82). Anybody
 * can call theirs `sshd_4148` or `support$`, which `net user` does not list:
 *
 * - one that is called like those of a session is somebody's unless Windows made it (`sessionOf`);
 * - the account of a computer is of its domain, and never of the computer itself. A Linux has none
 *   of them: one that ends in `$` there is an account that somebody made (S91).
 */
function isDisguised(event: Said & { user: string }): boolean {
  const { source, user, host, fields } = event;
  if (sessionAccount(user) !== undefined) return sessionOf(event, user) === undefined;
  if (!user.trim().endsWith('$')) return false;
  if (OF_LINUX.has(source)) return true;
  const [computer = ''] = host.toLowerCase().split('.');
  const domain = domainOf(fields);
  return domain !== '' && domain === computer.slice(0, COMPUTER_NAME_LENGTH);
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
