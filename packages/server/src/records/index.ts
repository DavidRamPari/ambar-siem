/**
 * Keeps watch over what was done (S41, ARCHITECTURE §8.19): looks at the whole chain when the
 * server starts and once a day, or when somebody asks, and each minute that its end is still
 * there. The page of the audit log, Health and an alert say what was found.
 *
 * It reads the wall clock and is outside the detection engine.
 */
import { MAX_RECORD_FINDINGS, type RecordCheck, type RecordFinding } from '@centinela/shared';
import type { Pool } from 'pg';
import { recordAudit, type Asker } from '../auth/audit.js';
import { withTransaction } from '../db/sql.js';
import { createFailureLog } from '../failure-log.js';
import type { Logger } from '../logger.js';
import { lookAtRecords, noteOf, type Found, type Looked } from './check.js';
import { hasLink, lastLink, linkOldRows, type Link } from './links.js';

export const RECORDS_INTERVAL_MS = 60_000;
const LOOK_EVERY_MS = 24 * 60 * 60_000;
/** Findings that somebody can take note of at once. With more, there is no log to speak of. */
export const MAX_NOTED = 5_000;
/** Fewer than these can be the ones that somebody changed. */
const OTHER_SECRET_FROM = 10;

export interface Records {
  /** What was found the last time that it looked. */
  last(): RecordCheck;
  /** Look at all of it now. */
  look(): Promise<RecordCheck>;
  /** Whoever takes note of what was found, and why it is so. False when there is nothing. */
  accept(by: Asker, reason: string): Promise<boolean>;
  /** One round of the watch. It rejects when the database cannot be read. */
  watchOnce(): Promise<void>;
  start(): void;
  stop(): Promise<void>;
}

export interface RecordsOptions {
  pool: Pool;
  log: Pick<Logger, 'error' | 'info' | 'warn'>;
  now?: () => Date;
  intervalMs?: number;
}

/** There is too much that is wrong to take note of it one by one. */
export class TooMuchToNote extends Error {}

export function createRecords({
  pool,
  log,
  now = () => new Date(),
  intervalMs = RECORDS_INTERVAL_MS,
}: RecordsOptions): Records {
  let check: RecordCheck = {
    at: null,
    entries: 0,
    since: null,
    found: [],
    total: 0,
    otherSecret: false,
  };
  /** The last link that was there a minute ago, and when that was. */
  let end: { link: Link; at: Date } | undefined;
  /** When the links that are gone from the end were last there. */
  let cutAt: Date | null = null;
  let started = false;
  let running: Promise<unknown> | undefined;
  let timer: NodeJS.Timeout | undefined;
  const watched = createFailureLog(log, 'could not look at the records');

  async function watchEnd(): Promise<void> {
    const at = now();
    const link = await lastLink(pool);
    if (end !== undefined && !(await hasLink(pool, end.link))) cutAt ??= end.at;
    end = { link, at };
  }

  function say(looked: Looked): RecordCheck {
    const { entries, since, wrongFromTheFirst, changed, found } = looked;
    const all: RecordFinding[] = found.map(sayOne);
    if (cutAt !== null) all.push({ what: 'cut', at: cutAt.toISOString() });
    return {
      at: now().toISOString(),
      entries,
      since: since?.toISOString() ?? null,
      found: all.slice(0, MAX_RECORD_FINDINGS),
      total: all.length,
      otherSecret:
        wrongFromTheFirst >= OTHER_SECRET_FROM && wrongFromTheFirst === changed && all.length > 0,
    };
  }

  let looking: Promise<Looked> | undefined;
  /** Two who ask at once get the same answer. */
  const lookNow = (): Promise<Looked> =>
    (looking ??= lookAtAll().finally(() => {
      looking = undefined;
    }));

  async function lookAtAll(): Promise<Looked> {
    await watchEnd();
    const looked = await lookAtRecords(pool);
    const before = check.total;
    check = say(looked);
    // Outside of the database: whoever cuts the chain, or makes another one while the server is
    // off, does not change what was said here.
    const { link, seal } = looked.last;
    log.info({ link, seal: seal.toString('hex') }, 'the last link of what was done');
    if (check.total > 0 && check.total !== before) {
      log.error(
        { entries: check.entries, wrong: check.total, first: check.found[0] },
        'the audit log or the history of the cases is not as it was written',
      );
    }
    return looked;
  }

  async function watchOnce(): Promise<void> {
    if (!started) {
      // What a version without links wrote gets them before anything else is written.
      await withTransaction(pool, (client) => linkOldRows(client, pool));
      started = true;
    }
    const due = check.at === null || now().getTime() - Date.parse(check.at) >= LOOK_EVERY_MS;
    const wasCut = cutAt !== null;
    if (!due) await watchEnd();
    if (due || (!wasCut && cutAt !== null)) await lookNow();
  }

  return {
    last: () => check,
    async look() {
      await lookNow();
      return check;
    },

    async accept(by, reason) {
      const looked = await lookNow();
      if (looked.found.length === 0 && cutAt === null) return false;
      const note = noteOf(looked.found);
      if (note.changed.length + note.missing.length + note.added.length > MAX_NOTED) {
        throw new TooMuchToNote();
      }
      const cut = cutAt?.toISOString() ?? null;
      await withTransaction(pool, (client) =>
        recordAudit(client, {
          ...by,
          action: 'audit.accept',
          details: { reason, ...note, cut },
        }),
      );
      cutAt = null;
      await lookNow();
      return true;
    },

    watchOnce,

    start() {
      const round = () => {
        running ??= watched(watchOnce()).finally(() => {
          running = undefined;
        });
      };
      round();
      timer = setInterval(round, intervalMs);
      timer.unref();
    },

    async stop() {
      clearInterval(timer);
      await running;
    },
  };
}

function sayOne(one: Found): RecordFinding {
  if (one.what !== 'missing') return { what: one.what, entry: one.entry };
  const [from, to] = one.links;
  return { what: 'missing', entries: to - from + 1, at: one.at?.toISOString() ?? null };
}
