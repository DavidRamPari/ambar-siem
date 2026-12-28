/**
 * The files that somebody uploads (S72). They are kept above the pages, because the log of a
 * month takes minutes: whoever uploads it can look at its alerts meanwhile, and come back.
 */
import type { SourceType, UploadQuery } from '@centinela/shared';
import { api } from '../../api/client';
import { ownTimeZone } from '../../lib/time-zone';
import { firstLines } from './pieces';
import { NOT_SENT, UnreadableFile, isOtherLog, patiently, sendFile, type Sent } from './send';

/** What makes that a file cannot be sent. */
export type Useless = 'unreadable' | 'empty' | 'notText' | 'evtx';

export type UploadState =
  /** Its first lines are being looked at. */
  | { kind: 'reading' }
  | { kind: 'useless'; why: Useless }
  | { kind: 'ready' }
  /** Others go before. */
  | { kind: 'waiting' }
  /** `paused`: the server said that there were too many requests. */
  | { kind: 'sending'; paused: boolean }
  /** Somebody stopped it, or something failed. It can go on from there. */
  | { kind: 'halfway' }
  /** No line of its beginning is of the log that somebody said. */
  | { kind: 'otherLog' }
  | { kind: 'done' };

export interface Upload {
  id: number;
  file: File;
  /** Nobody recognized it when it is null. */
  source: SourceType | null;
  /** When its first event was, or else when the file was written. */
  since: number;
  /** Says of another file whether it begins as this one. */
  mark: string;
  state: UploadState;
  sent: Sent;
  /** Since its first piece was sent. What goes on later is of the same machine. */
  begun: { at: string; query: UploadQuery } | null;
}

/** What somebody says of all of them. */
export type Said = Pick<UploadQuery, 'host' | 'tz'>;

export interface Uploads {
  /** The oldest first, which is how they are sent: the rules look at what happened in order. */
  files: readonly Upload[];
  /** What is going on with all of them. */
  phase: 'idle' | 'sending' | 'stopping';
  /** Why the last ones were not sent. */
  error: unknown;
  /** What is written in the form, which is still there when somebody comes back to the page. */
  host: string;
  tz: string;
}

/** The ones that would be sent now. */
export const isReady = ({ source, state }: Upload): boolean =>
  source !== null && (state.kind === 'ready' || state.kind === 'halfway');

/** The first bytes of an event log of Windows. */
const EVTX = [0x45, 0x6c, 0x66, 0x46, 0x69, 0x6c, 0x65, 0x00];

function whyUseless(first: Uint8Array): Useless | undefined {
  if (first.byteLength === 0) return 'empty';
  if (EVTX.every((byte, index) => first[index] === byte)) return 'evtx';
  // No text has it, and almost everything that is not text does.
  return first.includes(0) ? 'notText' : undefined;
}

/** Of the first line. It only tells files apart: nothing is trusted because of it. */
export function markOf(first: Uint8Array): string {
  const end = first.indexOf(0x0a);
  let hash = 0x811c9dc5;
  for (const byte of first.subarray(0, end === -1 ? first.byteLength : end)) {
    hash = Math.imul(hash ^ byte, 0x01000193);
  }
  return (hash >>> 0).toString(16);
}

/** Closing the tab leaves the rest without sending, so the browser asks first. */
const askFirst = (event: BeforeUnloadEvent) => event.preventDefault();

export interface UploadStore {
  get: () => Uploads;
  subscribe: (listener: () => void) => () => void;
  add: (files: readonly File[]) => void;
  write: (form: Partial<Pick<Uploads, 'host' | 'tz'>>) => void;
  /** Somebody says which log it is. */
  choose: (id: number, source: SourceType) => void;
  remove: (id: number) => void;
  /** `onEnd` is told of each file that ends, and of one that ends halfway. */
  send: (said: Said, onEnd: (upload: Upload) => void) => void;
  /** No other piece is sent. */
  stop: () => void;
}

export function createUploads(): UploadStore {
  let uploads: Uploads = {
    files: [],
    phase: 'idle',
    error: undefined,
    host: '',
    tz: ownTimeZone(),
  };
  let nextId = 1;
  let looked: Promise<void> = Promise.resolve();
  let stopper = new AbortController();
  const listeners = new Set<() => void>();

  function set(next: Partial<Uploads>) {
    uploads = { ...uploads, ...next };
    for (const listener of listeners) listener();
  }
  function change(id: number, next: Partial<Upload>) {
    const files = uploads.files.map((file) => (file.id === id ? { ...file, ...next } : file));
    // Of two that say the same, the one that was given first goes first.
    set({ files: files.sort((a, b) => a.since - b.since || a.id - b.id) });
  }
  const find = (id: number) => uploads.files.find((file) => file.id === id);

  /** Which log it is. When the server does not answer, whoever uploads it can say it. */
  async function look({ id, file }: Upload): Promise<void> {
    if (find(id) === undefined) return;
    let first: Uint8Array<ArrayBuffer>;
    try {
      first = await firstLines(file);
    } catch {
      change(id, { state: { kind: 'useless', why: 'unreadable' } });
      return;
    }
    const why = whyUseless(first);
    if (why !== undefined) {
      change(id, { state: { kind: 'useless', why } });
      return;
    }
    const found = await patiently(
      () => api.recognizeLog(file.name.slice(0, 255), first),
      new AbortController().signal,
    ).catch(() => undefined);
    change(id, {
      state: { kind: 'ready' },
      source: found?.source ?? null,
      mark: markOf(first),
      ...(found?.from ? { since: Date.parse(found.from) } : {}),
    });
  }

  /** Whether the next one can be sent too. */
  async function sendOne(id: number, said: Said): Promise<boolean> {
    const upload = find(id);
    if (upload === undefined || upload.source === null) return true;
    const { signal } = stopper;
    const begun = upload.begun ?? {
      at: new Date().toISOString(),
      query: { source: upload.source, ...said },
    };
    change(id, { begun, state: { kind: 'sending', paused: false } });
    try {
      const sent = await sendFile(upload.file, begun.query, {
        sent: upload.sent,
        signal,
        onSent: (soFar) => change(id, { sent: soFar }),
        onWait: (paused) => change(id, { state: { kind: 'sending', paused } }),
      });
      change(id, { state: { kind: isOtherLog(sent.summary) ? 'otherLog' : 'done' } });
      return true;
    } catch (error) {
      if (error instanceof UnreadableFile) {
        change(id, { state: { kind: 'useless', why: 'unreadable' } });
        return true;
      }
      change(id, { state: { kind: 'halfway' } });
      if (!signal.aborted) set({ error });
      return false;
    }
  }

  return {
    get: () => uploads,
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    add(files) {
      if (uploads.phase !== 'idle' || files.length === 0) return;
      const added = files.map((file): Upload => ({
        id: nextId++,
        file,
        source: null,
        since: file.lastModified,
        mark: '',
        state: { kind: 'reading' },
        sent: NOT_SENT,
        begun: null,
      }));
      // The ones that are there already make room for these.
      const left = uploads.files.filter(({ state }) => state.kind !== 'done');
      set({ files: [...left, ...added], error: undefined });
      // One at a time: whoever takes a whole folder has a hundred.
      for (const upload of added) looked = looked.then(() => look(upload));
    },
    write: set,
    choose(id, source) {
      if (uploads.phase !== 'idle') return;
      change(id, { source, state: { kind: 'ready' }, sent: NOT_SENT, begun: null });
    },
    remove(id) {
      if (uploads.phase !== 'idle') return;
      set({ files: uploads.files.filter((file) => file.id !== id) });
    },
    send(said, onEnd) {
      const turns = uploads.files.filter(isReady).map(({ id }) => id);
      if (uploads.phase !== 'idle' || turns.length === 0) return;
      stopper = new AbortController();
      window.addEventListener('beforeunload', askFirst);
      set({ phase: 'sending', error: undefined });
      for (const id of turns) change(id, { state: { kind: 'waiting' } });
      void (async () => {
        let more = true;
        for (const id of turns) {
          more = more && !stopper.signal.aborted && (await sendOne(id, said));
          const upload = find(id);
          if (upload?.state.kind === 'waiting') {
            change(id, { state: { kind: upload.sent.pieces > 0 ? 'halfway' : 'ready' } });
          } else if (upload !== undefined && upload.sent.pieces > 0) {
            onEnd(upload);
          }
        }
        window.removeEventListener('beforeunload', askFirst);
        set({ phase: 'idle' });
      })();
    },
    stop() {
      if (uploads.phase !== 'sending') return;
      set({ phase: 'stopping' });
      stopper.abort();
    },
  };
}
