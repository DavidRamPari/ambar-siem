/**
 * The syslog collector of the installation, as the server hears it (S65, ARCHITECTURE §2.4). It
 * asks every few seconds which devices there are, so one that does not ask is not there, or cannot
 * get to the server. What it said last is in the memory of the server: after a start it has some
 * minutes to say it again.
 */
import type { DeviceList, RefusedAddress } from '@centinela/shared';

/** It asks four times in it. The page of the hosts says at once that it does not. */
const WORKING_MS = 60_000;
/** Whoever starts it again takes less, and nobody has to be told of that. */
const AWAY_AFTER_MS = 3 * 60_000;

export interface CollectorHeard {
  /** It asked, and said who sends without being a device. */
  heard(refused: readonly RefusedAddress[]): void;
  /** What the page of the hosts has of it. */
  state(): Pick<DeviceList['collector'], 'on' | 'working' | 'lastSeenAt' | 'refused'>;
  /** Since when it does not ask; null when it does, when that passes by itself and without one. */
  awaySince(): Date | null;
}

export function createCollectorHeard({
  on,
  now = () => new Date(),
}: {
  /** Whether the installation has one. */
  on: boolean;
  now?: () => Date;
}): CollectorHeard {
  const startedAt = now();
  let last: { at: Date; refused: readonly RefusedAddress[] } | undefined;
  const sinceMs = (at: Date) => now().getTime() - at.getTime();
  return {
    heard(refused) {
      last = { at: now(), refused };
    },
    state: () => ({
      on,
      working: last !== undefined && sinceMs(last.at) < WORKING_MS,
      lastSeenAt: last?.at.toISOString() ?? null,
      refused: [...(last?.refused ?? [])],
    }),
    awaySince() {
      const since = last?.at ?? startedAt;
      return on && sinceMs(since) >= AWAY_AFTER_MS ? since : null;
    },
  };
}
