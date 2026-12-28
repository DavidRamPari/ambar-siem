/**
 * The syslog collector of the installation, as the server hears it (S65, ARCHITECTURE §2.4). It
 * asks every few seconds which devices there are, so one that does not ask is not there, or cannot
 * get to the server. What it said last is in the memory of the server: after a start it has some
 * minutes to say it again.
 */
import type { CollectorReportBody, DeviceList } from '@centinela/shared';

/** It asks four times in it. The page of the hosts says at once that it does not. */
const WORKING_MS = 60_000;
/** Whoever starts it again takes less, and nobody has to be told of that. */
const AWAY_AFTER_MS = 3 * 60_000;

export interface CollectorHeard {
  /** It asked, and said who sends without being a device and which devices it cannot listen to. */
  heard(report: CollectorReportBody): void;
  /** What the page of the hosts has of it. */
  state(): Omit<DeviceList['collector'], 'port'>;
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
  let last: { at: Date; report: CollectorReportBody } | undefined;
  const sinceMs = (at: Date) => now().getTime() - at.getTime();
  return {
    heard(report) {
      last = { at: now(), report };
    },
    state: () => ({
      on,
      working: last !== undefined && sinceMs(last.at) < WORKING_MS,
      lastSeenAt: last?.at.toISOString() ?? null,
      refused: [...(last?.report.refused ?? [])],
      unheard: [...(last?.report.unheard ?? [])],
    }),
    awaySince() {
      const since = last?.at ?? startedAt;
      return on && sinceMs(since) >= AWAY_AFTER_MS ? since : null;
    },
  };
}
