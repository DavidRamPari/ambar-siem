/**
 * Event ids (ARCHITECTURE §8.5). An id is a UUIDv7: it begins with the millisecond it was
 * made, so ids sort by arrival and a range of time is a range of ids. Three things rest on
 * that: the days `events` is divided into, the detector's position after a restart (§6.3)
 * and the searches that skip the days before their range.
 */
import { randomBytes } from 'node:crypto';
import { v7 as uuidv7 } from 'uuid';

/** The smallest id of a millisecond: every id made from then on is equal or greater. */
export function firstIdOf(ms: number): string {
  const hex = Math.max(0, Math.floor(ms)).toString(16).padStart(12, '0').slice(-12);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-0000-0000-000000000000`;
}

/** The millisecond an id was made. */
export function idTime(id: string): number {
  return Number.parseInt(id.slice(0, 8) + id.slice(9, 13), 16);
}

/**
 * How far ahead of the clock ids may run. A clock set back by less than this keeps ids
 * growing; one that had been further ahead than this was simply wrong, and following it
 * would date everything stored from now on in the future.
 */
export const MAX_IDS_AHEAD_MS = 24 * 60 * 60 * 1000;

export interface EventIds {
  /** An id greater than every id before it. */
  next(): string;
  /**
   * Only give ids greater than this one, which another run of the server made. Returns how
   * far it is ahead of the clock in milliseconds, 0 when it is not; past
   * `MAX_IDS_AHEAD_MS` it is not followed.
   */
  startAfter(id: string): number;
}

const MAX_SEQUENCE = 0xffffffff;

/**
 * Where a millisecond starts counting: anywhere in the lower half, so two processes that
 * write in the same one do not count from the same place.
 */
const randomStart = (): number => randomBytes(4).readUInt32BE() >>> 1;

/**
 * UUIDv7 ids that only grow: within a millisecond a 32-bit sequence counts them, and when
 * the clock steps back the last millisecond goes on. The `uuid` package does the same with
 * the ids of one process; this also continues after the ids of the previous one, which is
 * what the detector's position needs (S12-R09).
 */
export function createEventIds(
  now: () => number = Date.now,
  firstSequence: () => number = randomStart,
): EventIds {
  let msecs = -Infinity;
  let sequence = 0;
  return {
    next() {
      const clock = now();
      if (clock > msecs || msecs - clock > MAX_IDS_AHEAD_MS) {
        msecs = clock;
        sequence = firstSequence();
      } else if (sequence < MAX_SEQUENCE) {
        sequence += 1;
      } else {
        msecs += 1;
        sequence = 0;
      }
      return uuidv7({ msecs, seq: sequence });
    },
    startAfter(id) {
      const made = idTime(id);
      const ahead = Math.max(0, made - now());
      if (ahead <= MAX_IDS_AHEAD_MS && made >= msecs) {
        msecs = made + 1;
        sequence = 0;
      }
      return ahead;
    },
  };
}
