/**
 * The files of the archive (S22, ARCHITECTURE §8.8). The events of a day are one JSON object
 * per line, compressed with gzip, and beside them a small JSON file, the manifest, says what
 * they are. Nothing of Ámbar is needed to read them:
 * `zcat events-2026-09-23.1.ndjson.gz | jq .message`.
 *
 * A file is written under another name and gets its own once it is whole and on the disk, so
 * one that has its name is never half written, whatever happens to the server meanwhile.
 */
import { createHash } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import {
  access,
  constants,
  open,
  readdir,
  rename,
  rm,
  writeFile,
  type FileHandle,
} from 'node:fs/promises';
import { join } from 'node:path';
import { pipeline as pipe, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createGunzip, createGzip } from 'node:zlib';
import {
  archivedEventSchema,
  eventDaySchema,
  type ArchivedEvent,
  type ArchiveProblem,
} from '@centinela/shared';
import { z } from 'zod';

/** Only the user of the server reads what the machines of an organization said. */
const OWNER_ONLY = 0o600;
/** Events handed over at a time. Between two of these the server attends to everything else. */
const PAGE = 1000;
/**
 * And the most text, in characters, before fewer are handed over. A thousand lines as long as
 * a line can be are 16 GiB, which a file of a few megabytes holds once it is compressed: the
 * server would end before it found that they are not events.
 */
const PAGE_LENGTH = 4 * 1024 * 1024;
/**
 * A line longer than this is not an event: its message and each of its values were cut far
 * below it when it arrived. It bounds what a file that is not one of ours can take.
 */
const MAX_LINE = 16 * 1024 * 1024;
/** A manifest is a few hundred bytes. */
const MAX_MANIFEST = 64 * 1024;

/** A file with events of a day. A day has more than one when events of it arrived later. */
export interface ArchiveFile {
  /** `2026-09-23`. */
  readonly day: string;
  /** From 1. */
  readonly part: number;
  readonly events: number;
  /** The size and the SHA-256 of the file, compressed as it is. */
  readonly bytes: number;
  readonly sha256: string;
  /** The disk that its events and their indexes took in the database. */
  readonly storedBytes: number;
  readonly archivedAt: string;
}
type FileId = Pick<ArchiveFile, 'day' | 'part'>;

export const eventsName = ({ day, part }: FileId): string => `events-${day}.${part}.ndjson.gz`;
const manifestName = ({ day, part }: FileId): string => `events-${day}.${part}.json`;
const MANIFEST = /^events-\d{4}-\d{2}-\d{2}\.\d{1,6}\.json$/;
/** What a file is called until it is whole. */
const partial = (name: string): string => `${name}.partial`;

/** What a manifest says. `format` is for whoever changes what the lines are. */
const manifestSchema = z.object({
  format: z.literal(1),
  day: eventDaySchema,
  part: z.number().int().min(1).max(999_999),
  events: z.number().int().min(0),
  bytes: z.number().int().min(0),
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  storedBytes: z.number().int().min(0),
  // Not of the year 0000: PostgreSQL has none, and refuses every file noted with that one.
  archivedAt: z.iso.datetime().refine((at) => !at.startsWith('0000')),
});

/** The archive cannot be written or read, and what is wrong with it. */
export class ArchiveError extends Error {
  constructor(
    readonly problem: ArchiveProblem,
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = 'ArchiveError';
  }
}

const codeOf = (err: unknown): unknown =>
  err instanceof Error && 'code' in err ? err.code : undefined;

/** What the errors of the system, and PostgreSQL's when its disk is full (53100), are called. */
const PROBLEMS = new Map<unknown, ArchiveProblem>([
  ['ENOENT', 'missing'],
  ['ENOSPC', 'no_space'],
  ['EDQUOT', 'no_space'],
  ['53100', 'no_space'],
  ['EACCES', 'denied'],
  ['EPERM', 'denied'],
  ['EROFS', 'denied'],
]);

/** What to tell of any error. */
export const problemOf = (err: unknown): ArchiveProblem =>
  err instanceof ArchiveError ? err.problem : (PROBLEMS.get(codeOf(err)) ?? 'error');

/** Whether the folder has a file, under its own name. */
export async function hasArchiveFile(dir: string, file: FileId): Promise<boolean> {
  try {
    await access(join(dir, eventsName(file)));
    return true;
  } catch (err) {
    if (codeOf(err) === 'ENOENT') return false;
    throw err;
  }
}

/** Never through a link, and without waiting for somebody to write in a pipe. */
const READ_ONLY = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;

/**
 * Open what has the name of a file of the archive, which has to be a file. Whoever writes in
 * the folder can put something else there: a link is read wherever it leads, a pipe that
 * nobody writes in is waited for without end, and a device has none.
 */
async function openFile(dir: string, name: string): Promise<FileHandle> {
  const notOne = (cause?: unknown) =>
    new ArchiveError('changed', `${name} is not a file`, { cause });
  let handle: FileHandle;
  try {
    handle = await open(join(dir, name), READ_ONLY);
  } catch (err) {
    if (codeOf(err) === 'ENOENT') {
      throw new ArchiveError('missing', `${name} is not in the archive`, { cause: err });
    }
    // What `O_NOFOLLOW` answers for a link, and `open` for a socket.
    if (codeOf(err) === 'ELOOP' || codeOf(err) === 'ENXIO') throw notOne(err);
    throw err;
  }
  try {
    if ((await handle.stat()).isFile()) return handle;
  } catch (err) {
    await handle.close();
    throw err;
  }
  await handle.close();
  throw notOne();
}

/** Rejects when the server cannot write in the folder. */
export async function checkArchiveDir(dir: string): Promise<void> {
  await access(dir, constants.R_OK | constants.W_OK | constants.X_OK);
}

/** The disk has the names of the folder too: a crash right after this does not undo them. */
async function syncFolder(dir: string): Promise<void> {
  // Windows, where only tests run, cannot open a folder.
  if (process.platform === 'win32') return;
  const folder = await open(dir, constants.O_RDONLY);
  try {
    await folder.sync();
  } finally {
    await folder.close();
  }
}

/**
 * Write the events of a day, some at a time, and what they are. Leaves nothing behind when it
 * fails or `signal` is aborted.
 */
export async function writeArchiveFile(
  dir: string,
  { day, part, storedBytes }: Pick<ArchiveFile, 'day' | 'part' | 'storedBytes'>,
  pages: AsyncIterable<readonly ArchivedEvent[]>,
  archivedAt: Date,
  signal?: AbortSignal,
): Promise<ArchiveFile> {
  const eventsPath = join(dir, eventsName({ day, part }));
  const manifestPath = join(dir, manifestName({ day, part }));
  const hash = createHash('sha256');
  let bytes = 0;
  let events = 0;
  async function* lines() {
    for await (const page of pages) {
      events += page.length;
      if (page.length > 0) yield page.map((event) => `${JSON.stringify(event)}\n`).join('');
    }
  }
  const measure = new Transform({
    transform(chunk: Buffer, _encoding, done) {
      hash.update(chunk);
      bytes += chunk.length;
      done(null, chunk);
    },
  });
  // `flush`: on the disk before it is closed. `wx`: made here, by the server and for its user
  // alone. A name that is taken was left by a server that stopped halfway, or put there by
  // somebody who knows which one comes next: a link to a file somewhere else, which would be
  // written over, or a file of another user, who would read the events in it.
  const options = { mode: OWNER_ONLY, flush: true };
  try {
    await rm(partial(eventsPath), { force: true });
    await rm(partial(manifestPath), { force: true });
    const file = createWriteStream(partial(eventsPath), { ...options, flags: 'wx' });
    await pipeline(lines(), createGzip(), measure, file, { signal });
    const sha256 = hash.digest('hex');
    const at = archivedAt.toISOString();
    const written = { day, part, events, bytes, sha256, storedBytes, archivedAt: at };
    const manifest = `${JSON.stringify({ format: 1, ...written }, null, 2)}\n`;
    await writeFile(partial(manifestPath), manifest, { ...options, flag: 'wx' });
    // The events first: a manifest promises that they are there.
    await rename(partial(eventsPath), eventsPath);
    await rename(partial(manifestPath), manifestPath);
    await syncFolder(dir);
    return written;
  } catch (err) {
    await rm(partial(eventsPath), { force: true });
    await rm(partial(manifestPath), { force: true });
    throw err;
  }
}

/** Remove a file and, before it, what promises that it is there. */
export async function removeArchiveFile(dir: string, file: FileId): Promise<void> {
  await rm(join(dir, manifestName(file)), { force: true });
  await rm(join(dir, eventsName(file)), { force: true });
}

/**
 * Rejects with an `ArchiveError` when a file is not there or is not the one that was written.
 * It is read whole before any of it is used.
 */
export async function checkArchiveFile(
  dir: string,
  file: ArchiveFile,
  signal?: AbortSignal,
): Promise<void> {
  const name = eventsName(file);
  const hash = createHash('sha256');
  const handle = await openFile(dir, name);
  // The stream closes the file, also when it is stopped.
  await pipeline(handle.createReadStream(), hash, { signal });
  if (hash.digest('hex') !== file.sha256) {
    throw new ArchiveError('changed', `${name} is not the file that was written`);
  }
}

/** The lines of a text that arrives in pieces, `PAGE` at a time or `PAGE_LENGTH` of text. */
async function* linesOf(pieces: AsyncIterable<string>): AsyncGenerator<string[]> {
  let lines: string[] = [];
  let length = 0;
  let rest = '';
  for await (const piece of pieces) {
    const [end = '', ...parts] = piece.split('\n');
    rest += end;
    if (rest.length > MAX_LINE) throw new ArchiveError('unreadable', 'a line has no end');
    const next = parts.pop();
    if (next === undefined) continue;
    lines.push(rest, ...parts);
    // A piece is a few kilobytes, so its whole length is near enough.
    length += rest.length + piece.length;
    rest = next;
    if (lines.length < PAGE && length < PAGE_LENGTH) continue;
    yield lines;
    lines = [];
    length = 0;
  }
  if (rest !== '') lines.push(rest);
  if (lines.length > 0) yield lines;
}

/** The event of a line, which has to be of the day of its file. */
function eventOf(line: string, { day, part }: FileId, at: number): ArchivedEvent {
  const wrong = (what: string, cause?: unknown) =>
    new ArchiveError('unreadable', `line ${at} of ${eventsName({ day, part })} ${what}`, { cause });
  let json: unknown;
  try {
    json = JSON.parse(line) as unknown;
  } catch (err) {
    throw wrong('is not JSON', err);
  }
  const event = archivedEventSchema.safeParse(json);
  if (!event.success) throw wrong('is not an event', event.error);
  if (!event.data.ts.startsWith(day)) throw wrong('is of another day');
  return event.data;
}

/**
 * The events of a file in order, some at a time. Rejects when one of them cannot be read.
 *
 * With the SHA-256 that was noted for it, rejects at the end with an `ArchiveError` when what
 * was read is not what was written: `checkArchiveFile` reads the file another time, and
 * whoever writes in the folder can change it in between. So nothing that this gives is to be
 * used before it ends.
 */
export async function* readArchiveFile(
  dir: string,
  file: FileId & { readonly sha256?: string },
): AsyncGenerator<ArchivedEvent[]> {
  const name = eventsName(file);
  const handle = await openFile(dir, name);
  const hash = createHash('sha256');
  const seen = new Transform({
    transform(chunk: Buffer, _encoding, done) {
      hash.update(chunk);
      done(null, chunk);
    },
  });
  // An error of any of the streams reaches whoever reads the last one.
  const text = pipe(handle.createReadStream(), seen, createGunzip(), () => undefined);
  let read = 0;
  for await (const lines of linesOf(text.setEncoding('utf8'))) {
    yield lines.map((line, index) => eventOf(line, file, read + index + 1));
    read += lines.length;
  }
  if (file.sha256 !== undefined && hash.digest('hex') !== file.sha256) {
    throw new ArchiveError('changed', `${name} is not the file that was written`);
  }
}

/** The text of a manifest, which is a small file. */
async function readManifest(dir: string, name: string): Promise<string> {
  const handle = await openFile(dir, name);
  try {
    if ((await handle.stat()).size > MAX_MANIFEST) throw new Error('it is too long');
    return await handle.readFile('utf8');
  } finally {
    await handle.close();
  }
}

/**
 * What the manifests of the folder say: how an archive that came from another machine, or
 * whose database was lost, is known again. `onProblem` is told of those that cannot be read.
 */
export async function readManifests(
  dir: string,
  onProblem: (name: string, err: unknown) => void,
): Promise<ArchiveFile[]> {
  const files: ArchiveFile[] = [];
  for (const name of (await readdir(dir)).sort()) {
    if (!MANIFEST.test(name)) continue;
    try {
      const json = JSON.parse(await readManifest(dir, name)) as unknown;
      const { format: _format, ...file } = manifestSchema.parse(json);
      if (manifestName(file) !== name) throw new Error('it is about another file');
      files.push(file);
    } catch (err) {
      onProblem(name, err);
    }
  }
  return files;
}
