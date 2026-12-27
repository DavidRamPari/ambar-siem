/**
 * What keeps the disk from filling with events (S41, ARCHITECTURE §7.7). PostgreSQL stops when its
 * disk is full, and with it everything. So some room is never used for events: when only that is
 * left, whoever sends is told to wait, and keeps what it has. And what one token brings in a day
 * has a limit, so that a machine that somebody took does not use the room of all the others.
 *
 * It reads the wall clock and is outside the detection engine.
 */
import { diskRoom, type DiskRoom } from './disk.js';

/** The token of the configuration, which has no row of its own. */
export const ENV_TOKEN = 'INGEST_TOKEN';
/** Before the name of a device: the collector brings what all of them send, and each has its limit. */
export const DEVICE_KEY = 'device:';

/** How long what was read of the disk is good for: no more than some megabytes arrive meanwhile. */
const READ_EVERY_MS = 5_000;
const HOUR_MS = 60 * 60_000;
const DAY_MS = 24 * HOUR_MS;

export interface Room {
  /** Whether only the room that is never used for events is left. */
  isFull(): Promise<boolean>;
  /** Seconds that a token has to wait because of what it brought today; zero while it can go on. */
  wait(token: string): number;
  /** Count what a token brought. */
  add(token: string, bytes: number): void;
  /** The tokens that brought all they can today. */
  spent(): string[];
}

export interface RoomOptions {
  /** A folder of the disk of the database. */
  path: string;
  /** Never used for events; zero for none. */
  reserveBytes: number;
  /** What each token can bring in a day; null for no limit. */
  tokenBytesPerDay: number | null;
  now?: () => Date;
  readDisk?: (path: string) => Promise<DiskRoom | null>;
}

export const isDiskFull = (disk: Pick<DiskRoom, 'free'>, reserveBytes: number): boolean =>
  disk.free < reserveBytes;

export function createRoom({
  path,
  reserveBytes,
  tokenBytesPerDay,
  now = () => new Date(),
  readDisk = diskRoom,
}: RoomOptions): Room {
  let read: { at: number; full: Promise<boolean> } | undefined;
  let today = 0;
  let brought = new Map<string, number>();

  /** The days are those of UTC, as the ones in which events are kept. */
  function ofToday(): Map<string, number> {
    const day = Math.floor(now().getTime() / DAY_MS);
    if (day !== today) {
      today = day;
      brought = new Map();
    }
    return brought;
  }
  const isSpent = (bytes: number) => tokenBytesPerDay !== null && bytes >= tokenBytesPerDay;

  return {
    isFull() {
      if (reserveBytes === 0) return Promise.resolve(false);
      const at = now().getTime();
      if (read === undefined || at - read.at >= READ_EVERY_MS || at < read.at) {
        // Where nobody can say how much is left, it goes on.
        const full = readDisk(path).then((disk) => disk !== null && isDiskFull(disk, reserveBytes));
        read = { at, full };
      }
      return read.full;
    },

    wait(token) {
      if (!isSpent(ofToday().get(token) ?? 0)) return 0;
      const left = DAY_MS - (now().getTime() % DAY_MS);
      // It asks again each hour: somebody can give it more, or start the server again.
      return Math.ceil(Math.min(left, HOUR_MS) / 1000);
    },

    add(token, bytes) {
      const day = ofToday();
      day.set(token, (day.get(token) ?? 0) + bytes);
    },

    spent: () => [...ofToday()].flatMap(([token, bytes]) => (isSpent(bytes) ? [token] : [])),
  };
}
