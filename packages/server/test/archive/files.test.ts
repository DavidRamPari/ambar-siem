/** The files of the archive (S22, `src/archive/files.ts`). */
import { execFileSync } from 'node:child_process';
import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rename,
  rm,
  stat,
  symlink,
  truncate,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import type { ArchivedEvent } from '@centinela/shared';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  checkArchiveFile,
  problemOf,
  readArchiveFile,
  readManifests,
  removeArchiveFile,
  writeArchiveFile,
  type ArchiveFile,
} from '../../src/archive/files.js';
import { testEvent } from '../helpers/seed.js';

const DAY = '2026-09-23';
const AT = new Date('2026-12-22T00:10:00Z');

let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'archive-'));
});
afterEach(() => rm(dir, { recursive: true, force: true }));

/** The event number `n` of the day, with text that has a meaning in a file of lines. */
const event = (n: number): ArchivedEvent => ({
  ...testEvent({
    id: `01a2a16f-7012-7000-8000-${String(n).padStart(12, '0')}`,
    ingestedAt: `${DAY}T00:00:09.000Z`,
    ts: new Date(Date.parse(`${DAY}T00:00:00Z`) + n).toISOString(),
    message: `line ${n}\nwith "quotes", a tab\t, a \\ and ñ 🙂 \u2028`,
  }),
  streamId: null,
});
const events = (from: number, to: number) =>
  Array.from({ length: to - from }, (_, i) => event(from + i));

async function* pages(...all: ArchivedEvent[][]) {
  for (const page of all) yield await Promise.resolve(page);
}
const about = (part = 1) => ({ day: DAY, part, storedBytes: 5000 });

async function readAll(file: Pick<ArchiveFile, 'day' | 'part'>): Promise<ArchivedEvent[]> {
  const read: ArchivedEvent[] = [];
  for await (const page of readArchiveFile(dir, file)) read.push(...page);
  return read;
}
const failure = async (work: Promise<unknown>): Promise<string | undefined> =>
  work.then(
    () => undefined,
    (err: unknown) => `${problemOf(err)}: ${err instanceof Error ? err.message : String(err)}`,
  );

describe('a file of the archive', () => {
  it('gives back the events that it was given, in order', async () => {
    const first = events(0, 1500);
    const second = events(1500, 2600);
    const file = await writeArchiveFile(dir, about(), pages(first, [], second), AT);
    expect(file).toMatchObject({ day: DAY, part: 1, events: 2600, storedBytes: 5000 });
    expect(await readAll(file)).toEqual([...first, ...second]);
    await checkArchiveFile(dir, file);
  });

  it('is text that any program can read, and only its owner', async () => {
    const file = await writeArchiveFile(dir, about(), pages([event(0), event(1)]), AT);
    expect((await readdir(dir)).sort()).toEqual([
      'events-2026-09-23.1.json',
      'events-2026-09-23.1.ndjson.gz',
    ]);
    const path = join(dir, 'events-2026-09-23.1.ndjson.gz');
    const lines = execFileSync('gzip', ['-dc', path], { encoding: 'utf8' }).split('\n');
    expect(lines).toHaveLength(3);
    expect(JSON.parse(lines[1] ?? '')).toEqual(event(1));
    const said: unknown = JSON.parse(await readFile(join(dir, 'events-2026-09-23.1.json'), 'utf8'));
    expect(said).toEqual({ format: 1, ...file });
    expect((await stat(path)).size).toBe(file.bytes);
    expect((await stat(path)).mode & 0o777).toBe(0o600);
  });

  it('is not there until it is whole, and leaves nothing when it cannot be', async () => {
    async function* halfway() {
      yield await Promise.resolve(events(0, 1000));
      expect(await readdir(dir)).not.toContain('events-2026-09-23.1.ndjson.gz');
      throw new Error('the database went away');
    }
    expect(await failure(writeArchiveFile(dir, about(), halfway(), AT))).toBe(
      'error: the database went away',
    );
    expect(await readdir(dir)).toEqual([]);

    const stopping = new AbortController();
    async function* stopped() {
      yield await Promise.resolve(events(0, 1000));
      stopping.abort();
      yield events(1000, 2000);
    }
    await expect(writeArchiveFile(dir, about(), stopped(), AT, stopping.signal)).rejects.toThrow(
      'aborted',
    );
    expect(await readdir(dir)).toEqual([]);
  });

  it('is not written through a link, nor into a file that somebody else made (S18-S31 review)', async () => {
    // Whoever writes in the folder knows the name that a file has while it is written.
    const outside = await mkdtemp(join(tmpdir(), 'outside-'));
    const theirs = join(outside, 'not of the archive');
    await writeFile(theirs, 'as it was');
    await symlink(theirs, join(dir, 'events-2026-09-23.1.ndjson.gz.partial'));
    await symlink(theirs, join(dir, 'events-2026-09-23.1.json.partial'));
    const file = await writeArchiveFile(dir, about(), pages([event(0)]), AT);
    expect(await readFile(theirs, 'utf8')).toBe('as it was');
    expect((await lstat(join(dir, 'events-2026-09-23.1.ndjson.gz'))).isFile()).toBe(true);
    expect((await lstat(join(dir, 'events-2026-09-23.1.json'))).isFile()).toBe(true);
    expect(await readAll(file)).toEqual([event(0)]);
    await rm(outside, { recursive: true, force: true });

    // A file that another user made there, for everyone to read, where the second part goes.
    const open = join(dir, 'events-2026-09-23.2.ndjson.gz.partial');
    await writeFile(open, '');
    await chmod(open, 0o666);
    await writeArchiveFile(dir, about(2), pages([event(1)]), AT);
    expect((await stat(join(dir, 'events-2026-09-23.2.ndjson.gz'))).mode & 0o777).toBe(0o600);
  });

  it('says that the folder is not there', async () => {
    const nowhere = join(dir, 'nowhere');
    const written = writeArchiveFile(nowhere, about(), pages([event(0)]), AT);
    expect(await failure(written)).toMatch(/^missing: ENOENT/);
  });

  it('is read a few megabytes at a time, however long its lines are (S18-S31 review)', async () => {
    // A thousand lines at a time are 16 GiB when each is as long as a line can be, and a
    // file that somebody put in the folder has them in a few megabytes.
    const megabyte = 'x'.repeat(1024 * 1024);
    const long = events(0, 48).map((one) => ({ ...one, fields: { 'a.field': megabyte } }));
    const file = await writeArchiveFile(dir, about(), pages(long.slice(0, 24), long.slice(24)), AT);
    const sizes: number[] = [];
    for await (const page of readArchiveFile(dir, file)) sizes.push(page.length);
    expect(sizes.reduce((sum, size) => sum + size, 0)).toBe(48);
    expect(Math.max(...sizes)).toBeLessThanOrEqual(4);
  }, 30_000);

  it('can have no events', async () => {
    const file = await writeArchiveFile(dir, about(), pages(), AT);
    expect(file.events).toBe(0);
    expect(await readAll(file)).toEqual([]);
  });
});

describe('a file that is not as it was written', () => {
  let file: ArchiveFile;
  let path: string;
  beforeEach(async () => {
    file = await writeArchiveFile(dir, about(), pages(events(0, 200)), AT);
    path = join(dir, 'events-2026-09-23.1.ndjson.gz');
  });

  it('is found before any of it is used', async () => {
    const bytes = await readFile(path);
    bytes[bytes.length >> 1] = (bytes[bytes.length >> 1] ?? 0) ^ 1;
    await writeFile(path, bytes);
    expect(await failure(checkArchiveFile(dir, file))).toBe(
      'changed: events-2026-09-23.1.ndjson.gz is not the file that was written',
    );
    await truncate(path, 100);
    expect(await failure(checkArchiveFile(dir, file))).toMatch(/^changed: /);
    await removeArchiveFile(dir, file);
    expect(await readdir(dir)).toEqual([]);
    expect(await failure(checkArchiveFile(dir, file))).toBe(
      'missing: events-2026-09-23.1.ndjson.gz is not in the archive',
    );
    // Removed twice, it is as gone as it was.
    await removeArchiveFile(dir, file);
  });

  it.each([
    ['is not JSON', '{"id":'],
    ['is not an event', '{"id":"7"}'],
    ['is not an event', JSON.stringify({ ...event(1), source: 'a source of a later version' })],
    ['is of another day', JSON.stringify({ ...event(1), ts: '2026-09-24T00:00:00.000Z' })],
  ])('says which line %s', async (what, line) => {
    await writeFile(path, gzipSync(`${JSON.stringify(event(0))}\n${line}\n`));
    expect(await failure(readAll(file))).toBe(
      `unreadable: line 2 of events-2026-09-23.1.ndjson.gz ${what}`,
    );
  });

  it('is not read to the end when a line has none', async () => {
    await writeFile(path, gzipSync(Buffer.alloc(40 * 1024 * 1024, 'a')));
    expect(await failure(readAll(file))).toBe('unreadable: a line has no end');
  });

  it('reads the last line without its end', async () => {
    await writeFile(path, gzipSync(`${JSON.stringify(event(0))}\n${JSON.stringify(event(1))}`));
    expect(await readAll({ day: file.day, part: file.part })).toEqual([event(0), event(1)]);
  });

  it('is found when it is changed after it was checked (S18-S31 review)', async () => {
    // Another file of events, as good as the first one, put in its place between the moment
    // it is checked and the moment it is read: the events it lacks would be gone unnoticed.
    const other = await mkdtemp(join(tmpdir(), 'other-'));
    await writeArchiveFile(other, about(), pages(events(0, 150)), AT);
    await checkArchiveFile(dir, file);
    await rename(join(other, 'events-2026-09-23.1.ndjson.gz'), path);
    await rm(other, { recursive: true, force: true });
    const read: ArchivedEvent[] = [];
    const reading = (async () => {
      for await (const page of readArchiveFile(dir, file)) read.push(...page);
    })();
    expect(await failure(reading)).toBe(
      'changed: events-2026-09-23.1.ndjson.gz is not the file that was written',
    );
    // Whoever reads it finds out at the end, and uses nothing before that.
    expect(read).toHaveLength(150);
  });

  it('is the file that was written when more comes after its end', async () => {
    // What is compared is what was read, all of it.
    const bytes = await readFile(path);
    await writeFile(path, Buffer.concat([bytes, bytes]));
    expect(await failure(readAll(file))).toMatch(/^changed: /);
  });
});

describe('something else in the place of a file (S18-S31 review)', () => {
  const NAME = 'events-2026-09-23.1.ndjson.gz';
  let file: ArchiveFile;
  beforeEach(async () => {
    file = await writeArchiveFile(dir, about(), pages(events(0, 200)), AT);
  });

  it('is not read when it is a link, also one to the file itself', async () => {
    await rename(join(dir, NAME), join(dir, 'moved'));
    await symlink(join(dir, 'moved'), join(dir, NAME));
    expect(await failure(checkArchiveFile(dir, file))).toBe(`changed: ${NAME} is not a file`);
    expect(await failure(readAll(file))).toBe(`changed: ${NAME} is not a file`);
  });

  it('is refused at once when it is a pipe that nobody writes in, or a folder', async () => {
    await rm(join(dir, NAME));
    execFileSync('mkfifo', [join(dir, NAME)]);
    expect(await failure(checkArchiveFile(dir, file))).toBe(`changed: ${NAME} is not a file`);
    expect(await failure(readAll(file))).toBe(`changed: ${NAME} is not a file`);
    await rm(join(dir, NAME));
    await mkdir(join(dir, NAME));
    expect(await failure(checkArchiveFile(dir, file))).toBe(`changed: ${NAME} is not a file`);
  }, 5000);

  it('is not taken for a manifest', async () => {
    execFileSync('mkfifo', [join(dir, 'events-2026-09-24.1.json')]);
    await symlink('/dev/zero', join(dir, 'events-2026-09-25.1.json'));
    await symlink(join(dir, 'events-2026-09-23.1.json'), join(dir, 'events-2026-09-23.2.json'));
    // The right words, after more blanks than a manifest has.
    const padded = `${' '.repeat(100_000)}${JSON.stringify({ format: 1, ...file, part: 3 })}`;
    await writeFile(join(dir, 'events-2026-09-23.3.json'), padded);
    const wrong: string[] = [];
    expect(await readManifests(dir, (name) => wrong.push(name))).toEqual([file]);
    expect(wrong).toEqual([
      'events-2026-09-23.2.json',
      'events-2026-09-23.3.json',
      'events-2026-09-24.1.json',
      'events-2026-09-25.1.json',
    ]);
  }, 5000);
});

describe('the manifests of the folder', () => {
  it('say what the files are, and one that cannot be read does not hide the others', async () => {
    const first = await writeArchiveFile(dir, about(), pages([event(0)]), AT);
    const second = await writeArchiveFile(dir, about(2), pages([event(1)]), AT);
    await writeFile(join(dir, 'events-2026-09-24.1.json'), '{');
    await writeFile(
      join(dir, 'events-2026-09-25.1.json'),
      JSON.stringify({ format: 2, ...first, day: '2026-09-25' }),
    );
    // Copied by hand under another name.
    await writeFile(join(dir, 'events-2026-09-26.1.json'), JSON.stringify({ format: 1, ...first }));
    await writeFile(join(dir, 'notes.json'), 'not one of ours');
    const wrong: string[] = [];
    expect(await readManifests(dir, (name) => wrong.push(name))).toEqual([first, second]);
    expect(wrong).toEqual([
      'events-2026-09-24.1.json',
      'events-2026-09-25.1.json',
      'events-2026-09-26.1.json',
    ]);
  });
});

describe('a manifest that says what the database cannot take (S18-S31 review)', () => {
  it('is left out, so that it does not hide the others', async () => {
    const good = await writeArchiveFile(dir, about(), pages([event(0)]), AT);
    // PostgreSQL has no year 0000, and one statement notes every file.
    await writeFile(
      join(dir, 'events-0000-01-01.1.json'),
      JSON.stringify({ format: 1, ...good, day: '0000-01-01' }),
    );
    await writeFile(
      join(dir, 'events-2026-09-23.2.json'),
      JSON.stringify({ format: 1, ...good, part: 2, archivedAt: '0000-01-01T00:00:00Z' }),
    );
    const wrong: string[] = [];
    expect(await readManifests(dir, (name) => wrong.push(name))).toEqual([good]);
    expect(wrong).toEqual(['events-0000-01-01.1.json', 'events-2026-09-23.2.json']);
  });
});

describe('what is wrong with the archive', () => {
  it('is told by the code of the error, of the disk or of PostgreSQL', () => {
    const coded = (code: string) => Object.assign(new Error(code), { code });
    expect(problemOf(coded('ENOSPC'))).toBe('no_space');
    expect(problemOf(coded('53100'))).toBe('no_space');
    expect(problemOf(coded('ENOENT'))).toBe('missing');
    expect(problemOf(coded('EACCES'))).toBe('denied');
    expect(problemOf(coded('EROFS'))).toBe('denied');
    expect(problemOf(coded('EIO'))).toBe('error');
    expect(problemOf('anything')).toBe('error');
  });
});
