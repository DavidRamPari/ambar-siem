/**
 * Temporary lockout after repeated failed sign-ins, in memory.
 *
 * `maxFailures` failures of one key within `lockoutMs` lock it for `lockoutMs` from the last
 * failure; a success clears its record. Whoever is locked is refused before the password is
 * checked, so they cost no argon2 work. At most `maxEntries` keys are tracked (oldest dropped
 * first), so many source addresses cannot exhaust memory. State is per process and resets on
 * restart; the argon2 cost and the `/api/auth` rate limit still bound guessing
 * (docs/THREAT_MODEL.md).
 */

export interface LockoutOptions {
  maxFailures: number;
  lockoutMs: number;
  maxEntries?: number;
  now?: () => number;
}

export type LockoutState = { locked: false } | { locked: true; retryAfterMs: number };

export interface LoginLockout {
  check(key: string): LockoutState;
  /** Count a failure; returns the state after it (locked when this failure hit the limit). */
  recordFailure(key: string): LockoutState;
  recordSuccess(key: string): void;
  /** Number of tracked clients (for tests). */
  readonly size: number;
}

interface Entry {
  failures: number;
  /** Time of the first failure of the current series. */
  firstAt: number;
  lockedUntil: number;
}

export const DEFAULT_MAX_LOCKOUT_ENTRIES = 10_000;

export function createLoginLockout({
  maxFailures,
  lockoutMs,
  maxEntries = DEFAULT_MAX_LOCKOUT_ENTRIES,
  now = Date.now,
}: LockoutOptions): LoginLockout {
  const entries = new Map<string, Entry>();

  function current(key: string, at: number): Entry | undefined {
    const entry = entries.get(key);
    if (!entry) return undefined;
    // A series older than the window and no running lockout: forget it.
    if (entry.lockedUntil <= at && at - entry.firstAt > lockoutMs) {
      entries.delete(key);
      return undefined;
    }
    return entry;
  }

  function stateOf(entry: Entry | undefined, at: number): LockoutState {
    return entry && entry.lockedUntil > at
      ? { locked: true, retryAfterMs: entry.lockedUntil - at }
      : { locked: false };
  }

  return {
    check(key) {
      const at = now();
      return stateOf(current(key, at), at);
    },

    recordFailure(key) {
      const at = now();
      let entry = current(key, at);
      // Already locked: a failure cannot shorten or restart the lockout.
      if (entry && entry.lockedUntil > at) return stateOf(entry, at);
      if (!entry || entry.lockedUntil > 0) {
        // First failure, or the first one after a lockout ended: start a new series.
        entry = { failures: 0, firstAt: at, lockedUntil: 0 };
      }
      entry.failures += 1;
      if (entry.failures >= maxFailures) entry.lockedUntil = at + lockoutMs;
      // Re-insert so the Map's order is "least recently failed first".
      entries.delete(key);
      entries.set(key, entry);
      while (entries.size > maxEntries) {
        const oldest = entries.keys().next().value;
        if (oldest === undefined) break;
        entries.delete(oldest);
      }
      return stateOf(entry, at);
    },

    recordSuccess(key) {
      entries.delete(key);
    },

    get size() {
      return entries.size;
    },
  };
}

/** Failed sign-ins of one client as any account, for each one that locks it as a single one. */
const CLIENT_FACTOR = 4;

/**
 * The two counts of a sign-in (S32): of one client as one account, and of one client as any. A
 * success clears only the first. With one count for the client, whoever has an account could
 * clear it by signing in with their own, and go on guessing the password of another.
 */
export interface SignInLockout {
  /** The state of the client, and with a user name also as that account. */
  check(client: string, username?: string): LockoutState;
  recordFailure(client: string, username: string): LockoutState;
  recordSuccess(client: string, username: string): void;
}

export function createSignInLockout(options: LockoutOptions): SignInLockout {
  const clients = createLoginLockout({
    ...options,
    maxFailures: options.maxFailures * CLIENT_FACTOR,
  });
  const accounts = createLoginLockout(options);
  const keyOf = (client: string, username: string) => `${client} ${username.toLowerCase()}`;
  const either = (first: LockoutState, second: LockoutState) => (first.locked ? first : second);
  return {
    check: (client, username) =>
      either(
        clients.check(client),
        username === undefined ? { locked: false } : accounts.check(keyOf(client, username)),
      ),
    recordFailure: (client, username) =>
      either(clients.recordFailure(client), accounts.recordFailure(keyOf(client, username))),
    recordSuccess: (client, username) => accounts.recordSuccess(keyOf(client, username)),
  };
}
