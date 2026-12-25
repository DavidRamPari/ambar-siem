/**
 * Whether an error says that the database cannot be used now, and nothing of what was asked: the
 * same request can work later (S46). Whoever sends events is answered `503` then and keeps them.
 */

/** Connections, resources such as the disk, being stopped or started, and the machine under it. */
const AWAY_CLASSES: ReadonlySet<string> = new Set(['08', '53', '57', '58']);
/** One statement was ended, by somebody or by a limit of time: the database is there. */
const QUERY_CANCELED = '57014';
/** What Node says when it cannot reach another machine, or a port where nobody listens. */
const NETWORK = /^E(CONNREFUSED|CONNRESET|PIPE|TIMEDOUT|HOSTUNREACH|NETUNREACH|AI_AGAIN|NOTFOUND)$/;
/** What `pg` and its pool say without a code. */
const LOST = /^(Connection terminated|timeout exceeded when trying to connect)/;

export function isDatabaseAway(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const { code, severity } = err as { code?: unknown; severity?: unknown };
  // PostgreSQL ends the connection with these, whatever the reason.
  if (severity === 'FATAL' || severity === 'PANIC') return true;
  if (typeof severity === 'string' && typeof code === 'string') {
    return AWAY_CLASSES.has(code.slice(0, 2)) && code !== QUERY_CANCELED;
  }
  return typeof code === 'string' ? NETWORK.test(code) : LOST.test(err.message);
}
