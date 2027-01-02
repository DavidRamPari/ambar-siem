/** Whether a host that somebody has just added sends already. */
import { useTokens } from '../auth/hooks';
import { useHosts } from './hooks';

/** How often it is asked whether the host has arrived, while somebody waits for it. */
export const ARRIVAL_MS = 5_000;

/**
 * Whether a host sends, and with which of its keys. One that is added again goes on sending with
 * the key of before until somebody puts the new file in its place: whoever read then that its
 * events were arriving, and revoked the key of before, lost what came after (S92).
 */
export function useArrival(host: string, token?: string) {
  const named = (name: string | undefined) => name?.toLowerCase() === host.toLowerCase();
  const seen = useHosts(ARRIVAL_MS).data?.items.find(({ name }) => named(name));
  const keys = useTokens({ enabled: token !== undefined, every: ARRIVAL_MS });
  const all = keys.data?.items ?? [];
  const used =
    token === undefined ||
    keys.isError ||
    (all.find(({ id }) => id === token)?.lastUsedAt ?? null) !== null;
  // One that was retired and is added again has events of before, which say nothing (S67).
  const sends = seen !== undefined && seen.status !== 'waiting';
  const comes = sends && seen.eventsLast24h > 0;
  const arrived = comes && used;
  return {
    arrived,
    /** Something comes, and not with the key that was made now. */
    withOlder: comes && !used && keys.data !== undefined,
    allRefused: sends && !comes && seen.linesRejected > 0,
    // What does come hides that another of the logs that were chosen does not (S68).
    missing: arrived ? seen.awaited : [],
    /** The keys of this host alone that are not the new one and still work. */
    older: all.filter(
      ({ id, revokedAt, hosts }) =>
        token !== undefined &&
        id !== token &&
        revokedAt === null &&
        hosts.length === 1 &&
        named(hosts[0]),
    ),
  };
}
