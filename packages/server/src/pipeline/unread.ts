/**
 * The lines that came and that are no event (S59, ARCHITECTURE §8.24). No rule sees them, so a way
 * to have a line refused is a place to hide, and a count alone does not say what it was. So some
 * of them are kept as they came, by who sent them and why they were refused.
 *
 * Whoever sends chooses how many there are. What is kept does not grow with them: of each reason
 * the first ones and the last ones, cut, in memory for some seconds and then in one row.
 */
import { UNREAD_KEPT_AT_EACH_END as KEPT_AT_EACH_END, type UnreadSample } from '@centinela/shared';
import { createFailureLog } from '../failure-log.js';
import type { Logger } from '../logger.js';

/** Enough to see what a line is. What is hidden behind a long beginning is told as cut. */
export const MAX_SAMPLE_LENGTH = 1_000;
/** Reasons of streams that wait to be written; past them the lines are only counted. */
export const MAX_WAITING = 2_000;
const FLUSH_EVERY_MS = 15_000;

interface Kept {
  lines: number;
  first: string[];
  last: string[];
}

/** The lines that one call lost, by the reason. */
export class UnreadOfCall {
  readonly reasons = new Map<string, Kept>();

  /** `lines`: how many it stands for, when nobody has the text of the others (S69). */
  add(reason: string, text: string, lines = 1): void {
    let kept = this.reasons.get(reason);
    if (kept === undefined) this.reasons.set(reason, (kept = { lines: 0, first: [], last: [] }));
    kept.lines += lines;
    if (kept.first.length < KEPT_AT_EACH_END) kept.first.push(text);
    else {
      kept.last.push(text);
      if (kept.last.length > KEPT_AT_EACH_END) kept.last.shift();
    }
  }
}

/** What there is to write down of one reason of a stream. */
export interface UnreadNote {
  streamId: string;
  reason: string;
  lines: number;
  firstAt: Date;
  lastAt: Date;
  /** The first ones and the last ones, in the order in which they came. */
  samples: UnreadSample[];
}

/** Two notes of the same, the older one first. */
export const joined = (a: UnreadNote, b: UnreadNote): UnreadNote => {
  const all = [...a.samples, ...b.samples];
  return {
    ...a,
    lines: a.lines + b.lines,
    lastAt: b.lastAt,
    samples: all.filter((_, i) => i < KEPT_AT_EACH_END || i >= all.length - KEPT_AT_EACH_END),
  };
};

/**
 * A line as it can be stored: PostgreSQL takes no NUL, and no half of a character, which is `\ufffd`
 * once it goes through UTF-8. That also makes a copy of it: a piece of a text keeps in memory all of
 * the body that it is of.
 */
function sampleOf(text: string, at: string): UnreadSample {
  const piece = text.slice(0, MAX_SAMPLE_LENGTH).replaceAll('\0', '\u2400');
  return { at, text: Buffer.from(piece).toString(), cut: text.length > MAX_SAMPLE_LENGTH };
}

export interface UnreadLines {
  /** Note what a call of a stream lost. Never fails, and does not wait for the database. */
  note(streamId: string, at: Date, lost: UnreadOfCall): void;
  /** Write down what was noted. What the database does not take waits for the next time. */
  flush(): Promise<void>;
  start(): void;
  /** Writes down what is left. */
  stop(): Promise<void>;
}

export interface UnreadLinesOptions {
  write: (notes: readonly UnreadNote[]) => Promise<void>;
  log: Pick<Logger, 'error' | 'info'>;
  intervalMs?: number;
}

export function createUnreadLines({
  write,
  log,
  intervalMs = FLUSH_EVERY_MS,
}: UnreadLinesOptions): UnreadLines {
  let waiting = new Map<string, UnreadNote>();
  let lastWrite: Promise<void> = Promise.resolve();
  let timer: NodeJS.Timeout | undefined;
  const watched = createFailureLog(log, 'could not write down the lines that nobody could read');

  function put(note: UnreadNote): void {
    const key = `${note.streamId} ${note.reason}`;
    const before = waiting.get(key);
    if (before === undefined && waiting.size >= MAX_WAITING) return;
    waiting.set(key, before === undefined ? note : joined(before, note));
  }

  async function writeAll(): Promise<void> {
    if (waiting.size === 0) return;
    const notes = waiting;
    waiting = new Map();
    try {
      await write([...notes.values()]);
    } catch (err) {
      // What came meanwhile is newer.
      const newer = waiting;
      waiting = notes;
      for (const note of newer.values()) put(note);
      throw err;
    }
  }

  /** One after the other, so that the lines stay in the order in which they came. */
  const flush = (): Promise<void> => {
    const mine = lastWrite.then(writeAll);
    lastWrite = mine.catch(() => undefined);
    return mine;
  };

  return {
    note(streamId, at, lost) {
      const when = at.toISOString();
      for (const [reason, { lines, first, last }] of lost.reasons) {
        const samples = [...first, ...last].map((text) => sampleOf(text, when));
        put({ streamId, reason, lines, firstAt: at, lastAt: at, samples });
      }
    },
    flush,
    start() {
      timer ??= setInterval(() => void watched(flush()), intervalMs);
      timer.unref();
    },
    async stop() {
      clearInterval(timer);
      timer = undefined;
      await watched(flush());
    },
  };
}
