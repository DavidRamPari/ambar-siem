/**
 * The archive of events (S22, ARCHITECTURE §8.8): what leaves the database is first written
 * to a file, and a day of it comes back when somebody asks for it. Without a folder to write
 * in (`EVENT_ARCHIVE_DIR`) there is no archive, and what leaves is gone.
 */
import { setTimeout as sleep } from 'node:timers/promises';
import type { ArchiveProblem, ArchiveQuery, ArchiveResponse } from '@centinela/shared';
import type { Pool } from 'pg';
import { recordAudit } from '../auth/audit.js';
import {
  countEvents,
  deleteStrays,
  dropLoading,
  loadDay,
  placeDay,
  readStoredEvents,
  readStrayDays,
  readStrays,
} from '../db/archived-events.js';
import {
  askForDays,
  noteFailed,
  noteFiles,
  readArchivedDays,
  readAskedDays,
  readDayFiles,
  readNewestFile,
  releaseDays,
  takeNextDay,
  waitAgain,
  type AskedDay,
  type DayRange,
} from '../db/event-archives.js';
import {
  changeDays,
  DAY_MS,
  DayChanged,
  dayName,
  dayTable,
  isLockFailure,
  removeEventDay,
  startOfDay,
  startOfDayNamed,
  type KeptDay,
  type Removal,
  type RemovedDay,
} from '../db/event-days.js';
import { withTransaction } from '../db/sql.js';
import type { Logger } from '../logger.js';
import {
  ArchiveError,
  checkArchiveDir,
  checkArchiveFile,
  eventsName,
  hasArchiveFile,
  problemOf,
  readArchiveFile,
  readManifests,
  removeArchiveFile,
  writeArchiveFile,
  type ArchiveFile,
} from './files.js';

/** How long to wait before trying again when a long search has the events. */
const BUSY_RETRY_MS = 15_000;
/** Times that a day already written tries to leave before its file is given up. */
const LEAVE_TRIES = 5;
/** Times that it is tried to write down that a day could not come: ten minutes. */
const NOTE_TRIES = 40;

/** Who asks for something, and from which address. */
export interface Asker {
  actor: string;
  ip: string | null;
}

export interface EventArchive {
  /** Null when there is no archive. */
  readonly dir: string | null;
  /** Since when nothing can leave the database; null when it can. */
  failingSince(): Date | null;
  /** What there is of a range of days, and how it is. */
  read(range?: ArchiveQuery): Promise<ArchiveResponse>;
  /** Bring back the archived days of a range; returns how many it has. */
  restore(range: DayRange, keepDays: number, asker: Asker): Promise<number>;
  /** Let the days of a range go before their time; returns how many had been asked for. */
  release(range: DayRange, asker: Asker): Promise<number>;

  /** The days that are back, or on their way: the policy of retention is not about them. */
  askedDays(): Promise<AskedDay[]>;
  /**
   * Remove a day once its events are in a file; null when it stays, because it got more of them
   * meanwhile or one of them cannot be read. Rejects when no day could leave.
   */
  removeDay(removal: Removal, now: Date, signal: AbortSignal): Promise<RemovedDay | null>;
  /**
   * The same for the events without a day of their own that arrived `days` ago; returns how
   * many left.
   */
  removeStrays(days: number, now: Date, signal: AbortSignal): Promise<number>;

  /** Go on with what a server left halfway, and find out what the folder has. */
  start(): Promise<void>;
  /** Bring back the days that wait, if nobody is doing it, and do what the start could not. */
  resume(): void;
  stop(): Promise<void>;
}

export interface EventArchiveOptions {
  pool: Pool;
  dir: string | null;
  log: Pick<Logger, 'info' | 'warn' | 'error'>;
  now?: () => Date;
  busyRetryMs?: number;
}

/** Runs `work` until it goes well one time. Whoever asks for it meanwhile waits for the same. */
function untilDone(work: () => Promise<void>): () => Promise<void> {
  let done: Promise<void> | undefined;
  return () =>
    (done ??= work().catch((err: unknown) => {
      done = undefined;
      throw err;
    }));
}

export function createEventArchive(options: EventArchiveOptions): EventArchive {
  const { pool, dir, log, now = () => new Date(), busyRetryMs = BUSY_RETRY_MS } = options;
  const stopping = new AbortController();
  /** What is wrong with the days that should have left the database and are still in it. */
  const problems = new Map<string, { problem: ArchiveProblem; since: Date }>();
  /** In the place of a day, for what is wrong with the folder. */
  const FOLDER = '';
  const noteProblem = (day: string, err: unknown): void => {
    const since = problems.get(day)?.since ?? now();
    problems.set(day, { problem: problemOf(err), since });
  };

  /** Runs `work`, and again after a while when it fails for something that `passes`. */
  async function retry<T>(
    work: () => Promise<T>,
    passes: (err: unknown) => boolean,
    signal: AbortSignal,
    tries = Infinity,
  ): Promise<T> {
    for (let left = tries; ; left -= 1) {
      try {
        return await work();
      } catch (err) {
        if (!passes(err) || left <= 1) throw err;
        await sleep(busyRetryMs, undefined, { signal });
      }
    }
  }

  // ---- out of the database ---------------------------------------------------------------

  /**
   * Rejects when the folder is not the archive: a disk that is not mounted leaves an empty one
   * in its place, and what is written there disappears when the disk is back.
   */
  async function checkFolder(folder: string): Promise<void> {
    const newest = await readNewestFile(pool);
    if (newest === null || (await hasArchiveFile(folder, newest))) return;
    throw new ArchiveError('missing', `${folder} does not have ${eventsName(newest)}`);
  }

  /**
   * Whether the files of a day are where they were and as they were written: somebody can have
   * removed them by hand, and a disk, or whoever writes in the folder, can have changed them.
   * The day in the database is about to leave on their word, and it may be the only copy.
   */
  async function hasFiles(
    folder: string,
    files: readonly ArchiveFile[],
    signal: AbortSignal,
  ): Promise<boolean> {
    for (const file of files) {
      try {
        await checkArchiveFile(folder, file, signal);
      } catch (err) {
        const problem = err instanceof ArchiveError ? err.problem : null;
        if (problem !== 'missing' && problem !== 'changed') throw err;
        log.warn(
          { err, day: file.day, part: file.part },
          'a file of a day that is back is gone or was changed; the day is written again',
        );
        return false;
      }
    }
    return files.length > 0;
  }

  /** A part that neither the database nor the folder has. */
  async function nextPart(folder: string, day: string, files: ArchiveFile[]): Promise<number> {
    let part = (files.at(-1)?.part ?? 0) + 1;
    while (await hasArchiveFile(folder, { day, part })) part += 1;
    return part;
  }

  async function keepDay(
    folder: string,
    { day: { startMs, bytes } }: Removal,
    at: Date,
    signal: AbortSignal,
  ): Promise<KeptDay> {
    const day = dayName(startMs);
    const table = dayTable(startMs);
    const files = await readDayFiles(pool, day);
    const back = (await readAskedDays(pool)).find((asked) => asked.day === day && asked.until);
    const events = await countEvents(pool, table);
    const inFiles = events === back?.events && (await hasFiles(folder, files, signal));
    if (events === 0 || inFiles) return { events, file: null, replaces: [] };
    const part = await nextPart(folder, day, files);
    const pages = readStoredEvents(pool, table, signal);
    const about = { day, part, storedBytes: bytes };
    const file = await writeArchiveFile(folder, about, pages, at, signal);
    // A day that was back has the events of its files and more. Otherwise it has other ones.
    const replaces = back === undefined ? [] : files.map((before) => before.part);
    return { events: file.events, file, replaces };
  }

  /**
   * Let events leave the database in the transaction of `leave`, which notes the file that has
   * them. When they do not leave the file is not needed.
   */
  async function handOver<T>(
    folder: string,
    file: ArchiveFile | null,
    leave: () => Promise<T | null>,
  ): Promise<T | null> {
    let left: T | null = null;
    try {
      left = await leave();
      return left;
    } finally {
      if (left === null && file !== null) await discard(folder, file);
    }
  }

  /**
   * Remove a file that the database does not count on. A connection that is lost at the end of
   * a transaction does not say whether it was done, so the database is asked, once that
   * transaction is over. Without an answer the file stays: a day can have an event twice.
   */
  async function discard(folder: string, { day, part }: ArchiveFile): Promise<void> {
    const files = await changeDays(pool, (client) => readDayFiles(client, day)).catch(() => null);
    if (files === null || files.some((file) => file.part === part)) return;
    await removeArchiveFile(folder, { day, part });
  }

  /**
   * Runs what takes the events of a day out of the database, and remembers what was wrong if
   * it could not. Rejects when it is something that the other days will find as well.
   */
  async function leaving<T>(
    day: string,
    signal: AbortSignal,
    work: (folder: string) => Promise<T | null>,
  ): Promise<T | null> {
    // Read whole to find it, it would be read again every time. The next start tries again.
    if (dir === null || problems.get(day)?.problem === 'unreadable') return null;
    try {
      await checkFolder(dir);
      const result = await work(dir);
      problems.delete(day);
      return result;
    } catch (err) {
      if (signal.aborted) return null;
      if (err instanceof DayChanged) {
        log.info({ day }, 'a day got events while it was archived; the next run tries again');
        return null;
      }
      if (isLockFailure(err)) throw err;
      noteProblem(day, err);
      if (problemOf(err) !== 'unreadable') throw err;
      log.error({ err, day }, 'a day cannot be archived, and stays in the database');
      return null;
    }
  }

  const removeDay: EventArchive['removeDay'] = (removal, at, signal) => {
    const day = dayName(removal.day.startMs);
    return leaving(day, signal, async (folder) => {
      const kept = await keepDay(folder, removal, at, signal);
      const removed = await handOver(folder, kept.file, () =>
        // Whoever is reading the events lets go of them sooner or later.
        retry(() => removeEventDay(pool, removal, at, kept), isLockFailure, signal, LEAVE_TRIES),
      );
      if (removed === null) return null;
      for (const part of kept.replaces) await removeArchiveFile(folder, { day, part });
      return removed;
    });
  };

  const removeStrays: EventArchive['removeStrays'] = async (days, at, signal) => {
    // By days of arrival, so that a host with a wrong clock does not make a file every time.
    const before = new Date(startOfDay(at.getTime()) - days * DAY_MS);
    let events = 0;
    for (const { startMs, bytes } of await readStrayDays(pool, before)) {
      const day = dayName(startMs);
      const left = await leaving(day, signal, async (folder) => {
        const part = await nextPart(folder, day, await readDayFiles(pool, day));
        const about = { day, part, storedBytes: bytes };
        const pages = readStrays(pool, startMs, before, signal);
        const file = await writeArchiveFile(folder, about, pages, at, signal);
        return handOver(folder, file, () =>
          changeDays(pool, async (client) => {
            await noteFiles(client, [file]);
            return deleteStrays(client, startMs, before);
          }),
        );
      });
      events += left ?? 0;
      if (signal.aborted) break;
    }
    return events;
  };

  // ---- back to the database --------------------------------------------------------------

  /** The day being brought back. */
  let current: { day: string; leaving: AbortController } | undefined;
  let working: Promise<void> | undefined;
  /** Somebody asked for a day since the last time that the days that wait were looked for. */
  let asked = false;

  /** What was left halfway is gone, and its day waits again. */
  const recovery = () =>
    untilDone(async () => {
      await dropLoading(pool);
      await waitAgain(pool);
    });
  let recover = recovery();

  /** Note the files that the folder has and the database does not know. */
  const look = untilDone(async () => {
    if (dir === null) return;
    await checkArchiveDir(dir);
    const files = await readManifests(dir, (name, err) =>
      log.warn({ err, name }, 'a manifest of the archive cannot be read; its file is not used'),
    );
    const unknown = await noteFiles(pool, files);
    if (unknown > 0) log.info({ files: unknown }, 'files of the archive that were not known');
    await checkFolder(dir);
    if (problems.delete(FOLDER)) log.info({ dir }, 'the archive can be used now');
  });

  /** What has to be done before anything else, now or later if the folder is not there yet. */
  async function prepare(): Promise<void> {
    await recover();
    await look().catch((err: unknown) => {
      if (!problems.has(FOLDER)) {
        log.error(
          { err, dir },
          'the archive cannot be used; days of events stay in the database until it can',
        );
      }
      noteProblem(FOLDER, err);
    });
  }

  async function bringBack(folder: string, day: string, signal: AbortSignal): Promise<void> {
    const startMs = startOfDayNamed(day);
    const started = performance.now();
    let result: Awaited<ReturnType<typeof placeDay>>;
    let events: number;
    do {
      const files = await readDayFiles(pool, day);
      for (const file of files) await checkArchiveFile(folder, file, signal);
      async function* pages() {
        for (const file of files) yield* readArchiveFile(folder, file);
      }
      events = await loadDay(pool, startMs, pages(), signal);
      const loaded = { events, parts: files.map((file) => file.part) };
      result = await retry(() => placeDay(pool, startMs, loaded, now()), isLockFailure, signal);
      // One more file was written meanwhile.
    } while (result === 'incomplete');
    if (result === 'unwanted') return;
    const ms = Math.round(performance.now() - started);
    log.info({ day, events, ms }, 'a day of events came back from the archive');
  }

  /** Brings back the days that wait, one at a time, until none does. */
  async function work(folder: string): Promise<void> {
    await prepare();
    for (;;) {
      if (stopping.signal.aborted) return;
      const day = await takeNextDay(pool);
      if (day === null) return;
      const leave = new AbortController();
      current = { day, leaving: leave };
      try {
        await bringBack(folder, day, AbortSignal.any([leave.signal, stopping.signal]));
      } catch (err) {
        if (stopping.signal.aborted) return;
        // Whoever asked for it does not want it any more.
        if (leave.signal.aborted) continue;
        log.error({ err, day }, 'a day of events could not be brought back from the archive');
        // The database can be what failed. It has to know before another day is tried.
        const note = () => noteFailed(pool, problemOf(err));
        await retry(note, () => true, stopping.signal, NOTE_TRIES);
      } finally {
        current = undefined;
        await dropLoading(pool).catch(() => undefined);
      }
    }
  }

  const resume = (): void => {
    if (dir === null) return;
    asked = true;
    working ??= (async () => {
      try {
        while (asked && !stopping.signal.aborted) {
          asked = false;
          await work(dir);
        }
      } catch (err) {
        recover = recovery();
        if (stopping.signal.aborted) return;
        log.error({ err }, 'bringing back days from the archive failed; it goes on later');
      } finally {
        // At once, so nobody who asks from now on finds it working.
        working = undefined;
      }
    })();
  };

  return {
    dir,

    failingSince() {
      // A day that cannot be read does not hold the others.
      const since = [...problems.values()].flatMap((one) =>
        one.problem === 'unreadable' ? [] : [one.since.getTime()],
      );
      return since.length === 0 ? null : new Date(Math.min(...since));
    },

    async read(range) {
      const days = await readArchivedDays(pool, range);
      const problem = [...problems.values()].at(-1)?.problem ?? null;
      return { enabled: dir !== null, problem, days };
    },

    async restore(range, keepDays, { actor, ip }) {
      const days = await withTransaction(pool, async (client) => {
        const found = await askForDays(client, range, keepDays, now());
        if (found === 0) return 0;
        const details = { ...range, days: found, keepDays };
        await recordAudit(client, { actor, ip, action: 'events.restore', target: null, details });
        return found;
      });
      resume();
      return days;
    },

    async release(range, { actor, ip }) {
      const days = await withTransaction(pool, async (client) => {
        const found = await releaseDays(client, range, now());
        if (found === 0) return 0;
        const details = { ...range, days: found };
        await recordAudit(client, { actor, ip, action: 'events.release', target: null, details });
        return found;
      });
      if (current && current.day >= range.from && current.day <= range.to) current.leaving.abort();
      return days;
    },

    askedDays: () => (dir === null ? Promise.resolve([]) : readAskedDays(pool)),
    removeDay,
    removeStrays,

    async start() {
      if (dir === null) return;
      await prepare();
      resume();
    },

    resume,

    async stop() {
      stopping.abort();
      await working;
    },
  };
}
