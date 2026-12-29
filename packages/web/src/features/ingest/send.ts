/** Sends a file piece by piece, and adds up what the server says of each one (S72). */
import type { UploadQuery, UploadSummary } from '@centinela/shared';
import { ApiError, api } from '../../api/client';
import { logIsClosed } from '../../lib/error-text';
import { piecesOf, type Piece } from './pieces';

/** As many as the server tells of one request. */
const MAX_REJECTIONS = 20;
/** The server counts the requests of a minute, so more than a few waits is something else. */
const MAX_WAITS = 5;

export const NOTHING_SENT: UploadSummary = {
  accepted: 0,
  rejected: 0,
  rejections: [],
  alertsCreated: 0,
  alertsUpdated: 0,
  durationMs: 0,
  pending: 0,
  late: 0,
  period: null,
  repeated: 0,
  began: null,
};

type Period = UploadSummary['period'];

function widest(one: Period, other: Period): Period {
  if (one === null || other === null) return one ?? other;
  return {
    from: Date.parse(other.from) < Date.parse(one.from) ? other.from : one.from,
    to: Date.parse(other.to) > Date.parse(one.to) ? other.to : one.to,
  };
}

/** `linesBefore`: how many lines of the file are before the ones that `next` counts. */
export function addUp(total: UploadSummary, next: UploadSummary, linesBefore = 0): UploadSummary {
  const rejections = next.rejections.map(({ line, reason }) => ({
    line: line + linesBefore,
    reason,
  }));
  return {
    accepted: total.accepted + next.accepted,
    rejected: total.rejected + next.rejected,
    rejections: [...total.rejections, ...rejections].slice(0, MAX_REJECTIONS),
    alertsCreated: total.alertsCreated + next.alertsCreated,
    alertsUpdated: total.alertsUpdated + next.alertsUpdated,
    durationMs: total.durationMs + next.durationMs,
    pending: next.pending,
    late: total.late + next.late,
    period: widest(total.period, next.period),
    repeated: total.repeated + next.repeated,
    began: total.began ?? next.began,
  };
}

/** The file could not be read: the browser lost it, or it is not the compressed one it says. */
export class UnreadableFile extends Error {
  constructor(cause: unknown) {
    super('The file could not be read', { cause });
    this.name = 'UnreadableFile';
  }
}

/** Rejects as soon as it is stopped. */
function pause(seconds: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    signal.throwIfAborted();
    const stop = () => {
      clearTimeout(timer);
      reject(signal.reason as Error);
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', stop);
      resolve();
    }, seconds * 1000);
    signal.addEventListener('abort', stop, { once: true });
  });
}

/** Asks again when the server says that there were too many requests, as late as it says. */
export async function patiently<T>(
  ask: () => Promise<T>,
  signal: AbortSignal,
  onWait: (waiting: boolean) => void = () => undefined,
): Promise<T> {
  for (let waits = 0; ; waits += 1) {
    try {
      return await ask();
    } catch (error) {
      const wait = error instanceof ApiError && error.status === 429;
      if (!wait || waits >= MAX_WAITS) throw error;
      onWait(true);
      await pause(error.retryAfterSeconds ?? 5, signal);
      onWait(false);
    }
  }
}

/** What the server has of a file. */
export interface Sent {
  /** How many of its pieces, to go on from there. */
  pieces: number;
  /** How much of the file they are, from 0 to 1. */
  read: number;
  summary: UploadSummary;
  /** The next piece was sent, and nobody knows what the server has of it. */
  unsure: boolean;
}

export const NOT_SENT: Sent = { pieces: 0, read: 0, summary: NOTHING_SENT, unsure: false };

interface Sending {
  /** Of what was sent before, when it goes on. */
  sent: Sent;
  /** No piece begins after it is stopped. The one that is being sent ends: the server has it. */
  signal: AbortSignal;
  onSent: (sent: Sent) => void;
  onWait: (waiting: boolean) => void;
}

/** Whether no line of what was sent is of the log that somebody said. */
export const isOtherLog = ({ accepted, repeated, rejected }: UploadSummary) =>
  accepted + repeated === 0 && rejected > 0;

/** The server took nothing: it says why, and it is not that something failed in it. */
const wasRefused = (error: unknown) =>
  error instanceof ApiError && (error.status < 500 || logIsClosed(error));

/**
 * Ends before the end of the file when its first piece has no line of that log.
 *
 * The server does not store again what is there already (S80). A log can have the same line several
 * times in a second, also in two pieces, so each one says where the file began, and only what is
 * of before counts. One that was sent and may be there says nothing: whatever of it is there stays
 * once.
 */
export async function sendFile(
  file: Blob,
  query: UploadQuery,
  { sent: before, signal, onSent, onWait }: Sending,
): Promise<Sent> {
  let sent = before;
  const pieces = piecesOf(file);
  const next = async (): Promise<Piece | undefined> => {
    try {
      const { value } = await pieces.next();
      return value ?? undefined;
    } catch (cause) {
      throw new UnreadableFile(cause);
    }
  };
  try {
    for (let n = 0, piece = await next(); piece !== undefined; n += 1, piece = await next()) {
      if (n < before.pieces) continue;
      signal.throwIfAborted();
      const { bytes, read, linesBefore } = piece;
      const since = sent.unsure ? null : sent.summary.began;
      const asked: UploadQuery = since === null ? query : { ...query, since };
      let summary: UploadSummary;
      try {
        summary = await patiently(() => api.uploadLog(asked, bytes), signal, onWait);
      } catch (error) {
        if (!wasRefused(error)) onSent({ ...sent, unsure: true });
        throw error;
      }
      sent = {
        pieces: n + 1,
        read,
        summary: addUp(sent.summary, summary, linesBefore),
        unsure: false,
      };
      onSent(sent);
      if (isOtherLog(sent.summary)) break;
    }
  } finally {
    // One that is left halfway lets go of the file.
    void pieces.return();
  }
  return sent;
}
