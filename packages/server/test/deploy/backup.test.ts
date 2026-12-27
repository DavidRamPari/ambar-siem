/**
 * `deploy/backup.sh` (S45) with a real PostgreSQL: what a copy has, that it comes back the same,
 * that a day that did not change is not written again, and what it says when something is wrong.
 * It needs the programs of the server of PostgreSQL, which GitHub's machines have. They are of the
 * version of the database, as they are in the containers.
 */
import { execFile, execFileSync, spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import {
  chmod,
  mkdir,
  mkdtemp,
  open,
  readdir,
  readFile,
  rename,
  rm,
  stat,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createEventDay, isLockFailure, startOfDay } from '../../src/db/event-days.js';
import { createEventStore } from '../../src/db/events-write.js';
import { runMigrations } from '../../src/db/migrate.js';
import { repoRoot } from '../../src/paths.js';
import { POSTGRES_BIN as BIN, startPostgres, type OwnPostgres } from '../helpers/postgres.js';
import { HOUR, testEvent } from '../helpers/seed.js';

const DAY = 24 * HOUR;

/** Every row of every table, but those that say how the copies went. */
const EVERYTHING = `SELECT c.relname AS name FROM pg_class c
  WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r' AND c.relname <> 'backups' ORDER BY 1`;

// Each copy starts a PostgreSQL and stops it, some seconds of work, and a test takes several.
describe.skipIf(BIN === undefined)('deploy/backup.sh', { timeout: 600_000 }, () => {
  const name = `backup_${randomBytes(6).toString('hex')}`;
  const back = `${name}_back`;
  let postgres: OwnPostgres;
  const databaseUrl = (database: string) =>
    Object.assign(new URL(postgres.url), { pathname: database }).href;
  let folder: string;
  let copies: string;
  let events: string;
  let pool: pg.Pool;

  const asAdministrator = async (sql: string) => {
    const client = new pg.Client({ connectionString: postgres.url.href });
    await client.connect();
    await client.query(sql).finally(() => client.end());
  };
  /** What two databases have is the same when this is. */
  async function contents(database: string): Promise<Record<string, string>> {
    const client = new pg.Client({ connectionString: databaseUrl(database) });
    await client.connect();
    try {
      const { rows } = await client.query<{ name: string }>(EVERYTHING);
      const all: Record<string, string> = {};
      for (const { name: table } of rows) {
        const { rows: said } = await client.query<{ said: string }>(
          `SELECT count(*) || ' ' || coalesce(sum(hashtextextended(t::text, 0)::numeric), 0) AS said FROM "${table}" t`,
        );
        all[table] = said[0]?.said ?? '';
      }
      return all;
    } finally {
      await client.end();
    }
  }
  const environment = (extra: Record<string, string> = {}): Record<string, string> => ({
    PATH: `${BIN ?? ''}:/usr/bin:/bin`,
    HOME: folder,
    TMPDIR: folder,
    PGHOST: postgres.url.hostname,
    PGPORT: postgres.url.port,
    PGUSER: postgres.url.username,
    PGDATABASE: name,
    BACKUP_FOLDER: join(folder, 'folder'),
    BACKUP_TRIAL: join(folder, 'trial'),
    BACKUP_SETTINGS: join(folder, 'deploy'),
    BACKUP_PROXY: join(folder, 'proxy'),
    BACKUP_DIR: '/mnt/copies',
    ...extra,
  });
  const script = join(repoRoot, 'deploy', 'backup.sh');
  const run = (args: readonly string[], extra: Record<string, string> = {}, what = script) =>
    new Promise<{ code: number; out: string }>((resolve) => {
      execFile('bash', [what, ...args], { env: environment(extra) }, (error, stdout, stderr) =>
        resolve({ code: Number(error?.code ?? 0), out: `${stdout}${stderr}` }),
      );
    });
  const last = async () => {
    const { rows } = await pool.query<{ name: string; problem: string | null }>(
      'SELECT * FROM backups ORDER BY started_at DESC LIMIT 1',
    );
    return rows[0];
  };
  /** Another copy, which has to be good, and its name. */
  async function good(): Promise<string> {
    const { code, out } = await run(['now']);
    expect(out).toContain('is good');
    expect(code).toBe(0);
    return (await last())?.name ?? '';
  }
  const daysOf = async (copy: string) =>
    (await readFile(join(copies, copy, 'events'), 'utf8')).trim().split('\n');
  /** Events of the noon of a day, which has its table. */
  async function store(daysAgo: number, count = 3): Promise<void> {
    const start = startOfDay(Date.now()) - daysAgo * DAY;
    await createEventDay(pool, start);
    const at = (i: number) => new Date(start + 12 * HOUR + i * 1000).toISOString();
    await createEventStore(pool).insertMany(
      Array.from({ length: count }, (_, i) => testEvent({ ts: at(i) })),
    );
  }

  beforeAll(async () => {
    folder = await mkdtemp(join(tmpdir(), 'ambar-backup-'));
    // PostgreSQL does not run as root, and has to get to its folder.
    await chmod(folder, 0o755);
    copies = join(folder, 'folder', 'copies');
    events = join(folder, 'folder', 'events');
    await mkdir(join(folder, 'deploy', 'authority'), { recursive: true });
    await mkdir(join(folder, 'proxy', 'caddy'), { recursive: true });
    await writeFile(join(folder, 'deploy', '.env'), 'SESSION_SECRET=of-this-installation\n');
    await writeFile(join(folder, 'deploy', 'compose.yml'), 'not a setting');
    await writeFile(join(folder, 'deploy', 'authority', 'ca.crt'), 'its authority');
    await writeFile(join(folder, 'proxy', 'caddy', 'root.key'), 'its key');
    postgres = await startPostgres(folder);
    await asAdministrator(`CREATE DATABASE ${name}`);
    await runMigrations({ databaseUrl: databaseUrl(name) });
    pool = new pg.Pool({ connectionString: databaseUrl(name), max: 2 });
    for (const daysAgo of [3, 2, 1]) await store(daysAgo);
    await pool.query(
      `INSERT INTO accounts (id, username, name, role, origin, password_hash, created_at)
       VALUES (gen_random_uuid(), 'ana', 'Ana', 'admin', 'dashboard', 'x', now())`,
    );
  });
  afterAll(async () => {
    await pool.end();
    await postgres.stop();
    await rm(folder, { recursive: true, force: true });
  });

  it('takes a copy with everything, tries to bring it back and says how it went', async () => {
    const copy = await good();
    expect(await last()).toMatchObject({
      folder: '/mnt/copies',
      problem: null,
      events: '9',
      days: 3,
      tried_days: 3,
    });
    expect((await readdir(join(copies, copy))).sort()).toEqual([
      'certificates.tar',
      'counts.tsv',
      'database.dump',
      'events',
      'files.sha256',
      'migration',
      'settings.tar',
      'sizes.tsv',
    ]);
    // It has the secrets, so nobody else can read it.
    expect((await stat(join(copies, copy, 'settings.tar'))).mode & 0o077).toBe(0);
    const settings = await readFile(join(copies, copy, 'settings.tar'), 'latin1');
    expect(settings).toContain('of-this-installation');
    expect(settings).toContain('its authority');
    expect(settings).not.toContain('not a setting');
    expect(await readFile(join(copies, copy, 'certificates.tar'), 'latin1')).toContain('its key');
    expect((await run(['last'])).out).toBe(`${copy}\t0\t\n`);
    // The database in which it was tried is not there any more.
    expect(await readdir(join(folder, 'trial'))).toEqual([]);
  });

  it('writes again only the days that changed', async () => {
    const before = await daysOf(await good());
    const same = await good();
    expect(await daysOf(same)).toEqual(before);
    // One day got an event, and in another one a list of threats wrote something in an event.
    await store(1, 1);
    await pool.query(
      `UPDATE events SET fields = fields || '{"threat.list":"x"}' WHERE id =
         (SELECT id FROM events ORDER BY ts LIMIT 1)`,
    );
    const after = await daysOf(await good());
    expect(after).toHaveLength(3);
    expect(after.filter((file) => before.includes(file))).toEqual([before[1]]);
    expect(await last()).toMatchObject({ events: '10', days: 3 });
  });

  it('brings one back in the place of what there is, with every row as it was', async () => {
    const copy = await good();
    const had = await contents(name);
    expect(had['accounts']).toMatch(/^1 /);
    await asAdministrator(`CREATE DATABASE ${back}`);
    const { code, out } = await run(['restore', copy], { PGDATABASE: back });
    expect(out).toContain('every table has what it had');
    expect(code).toBe(0);
    expect(await contents(back)).toEqual(had);
    // Another version of the database goes on from where it was.
    expect(await runMigrations({ databaseUrl: databaseUrl(back) })).toEqual([]);
    expect((await run(['restore', '20200101T000000Z'], { PGDATABASE: back })).code).not.toBe(0);
    expect(await contents(back)).toEqual(had);
  });

  it('says that the folder is not the one of before, as when its disk is not mounted', async () => {
    await rename(copies, `${copies}-away`);
    const { code, out } = await run(['now']);
    expect(code).toBe(1);
    expect(out).toContain('is its disk mounted?');
    expect(await last()).toMatchObject({ problem: 'moved', events: '0' });
    expect(existsSync(copies)).toBe(false);
    await rename(`${copies}-away`, copies);
    // Somewhere else on purpose, it begins again.
    const other = { BACKUP_FOLDER: join(folder, 'other'), BACKUP_DIR: '/mnt/other' };
    expect((await run(['now'], other)).code).toBe(0);
    expect(await last()).toMatchObject({ folder: '/mnt/other', tried_days: 3 });
  });

  it('says that the folder cannot be written, or that it has no room', async () => {
    await writeFile(join(folder, 'a-file'), '');
    const { code } = await run(['now'], {
      BACKUP_FOLDER: join(folder, 'a-file'),
      BACKUP_DIR: '/x',
    });
    expect(code).toBe(1);
    expect(await last()).toMatchObject({ problem: 'folder' });
    // Nothing of more than eight kilobytes can be written, as when there is no room for more.
    const small = join(folder, 'small');
    await writeFile(small, `#!/bin/bash\ntrap '' XFSZ\nulimit -f 8\nexec bash ${script} now\n`);
    const full = await run([], {}, small);
    expect(full.out).toContain('there is no room in the folder of the copies');
    expect(await last()).toMatchObject({ problem: 'folder' });
    expect((await readdir(copies)).filter((one) => one.startsWith('.'))).toEqual([]);
  });

  it('says that the folder has no room also when it is a small file that does not fit', async () => {
    // With a disk that has four kilobytes left, what fails is a line of text and not pg_dump, and
    // the page said that the database could not be read.
    const none = join(folder, 'none');
    await writeFile(none, `#!/bin/bash\ntrap '' XFSZ\nulimit -f 0\nexec bash ${script} now\n`);
    const full = await run([], {}, none);
    expect(full.code).toBe(1);
    expect(full.out).toContain('there is no room in the folder of the copies');
    expect(await last()).toMatchObject({ problem: 'folder' });
  });

  it('waits for whoever changes the days, who waits for it', async () => {
    const day = startOfDay(Date.now()) - 20 * DAY;
    const slow = join(folder, 'slow');
    await mkdir(slow);
    await writeFile(
      join(slow, 'pg_dump'),
      `#!/bin/bash\ntouch ${folder}/reading; sleep 4; exec ${BIN ?? ''}/pg_dump "$@"\n`,
      { mode: 0o755 },
    );
    const copying = run(['now'], { PATH: `${slow}:${BIN ?? ''}:/usr/bin:/bin` });
    while (!existsSync(join(folder, 'reading'))) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    // As the server does: it gives up after three seconds, and tries again later.
    const refused: unknown = await createEventDay(pool, day).catch((err: unknown) => err);
    expect(isLockFailure(refused)).toBe(true);
    expect((await copying).out).toContain('is good');
    expect(await createEventDay(pool, day)).toBe(true);
  });

  it('finds a file that is not as it was written, and writes that day again', async () => {
    const older = await good();
    const [file = ''] = await daysOf(older);
    const handle = await open(join(events, file), 'r+');
    await handle.write('broken', 200);
    await handle.close();
    const { code, out } = await run(['now']);
    expect(code).toBe(1);
    expect(out).toContain('Is their disk failing?');
    const bad = await last();
    expect(bad).toMatchObject({ problem: 'damaged' });
    // Nobody brings it back by mistake.
    expect(await readdir(copies)).toContain(`${bad?.name}-damaged`);
    const copy = await good();
    expect(await daysOf(copy)).toContain(file);
    expect((await readdir(copies)).filter((one) => one.includes('damaged'))).toEqual([]);
    // It serves the copies that had it before too.
    for (const one of [older, copy]) {
      expect((await run(['restore', one], { PGDATABASE: back })).code).toBe(0);
      expect(await contents(back)).toEqual(await contents(name));
    }
  });

  it('does not say that a copy is good when it comes back with less', async () => {
    const fake = join(folder, 'fake');
    await mkdir(fake);
    // The rows of the days are lost on the way.
    await writeFile(
      join(fake, 'pg_restore'),
      `#!/bin/bash\n[[ " $* " == *" --data-only "* ]] || exec ${BIN ?? ''}/pg_restore "$@"\n`,
      { mode: 0o755 },
    );
    const { code, out } = await run(['now'], { PATH: `${fake}:${BIN ?? ''}:/usr/bin:/bin` });
    expect(code).toBe(1);
    expect(out).toContain('it does not have the same as the copy');
    expect(await last()).toMatchObject({ problem: 'trial' });
    expect(await readdir(join(folder, 'trial'))).toEqual([]);
  });

  it('brings back the days that there is room for, and the others the nights after', async () => {
    const waiting = async () =>
      (await readFile(join(events, 'untried'), 'utf8')).split('\n').length - 1;
    // Every day is new, as after a version that changes the database.
    await rm(join(folder, 'folder'), { recursive: true });
    await pool.query('DELETE FROM backups');
    const little = { BACKUP_TRIAL_FREE: '270000000', DISK_RESERVE_GB: '0.14' };
    const night = await run(['now'], little);
    expect(night.out).toContain('because there is no room for all: 3');
    expect(night.code).toBe(0);
    expect(await last()).toMatchObject({ problem: null, days: 3, tried_days: 0 });
    expect(await waiting()).toBe(3);

    // The next copy writes none of them, and brings back all.
    await good();
    expect(await last()).toMatchObject({ days: 3, tried_days: 3 });
    expect(await waiting()).toBe(0);
    await good();
    expect(await last()).toMatchObject({ days: 3, tried_days: 1 });

    // A copy that nobody could bring back is not said to be good.
    const before = (await last())?.name;
    const { code, out } = await run(['now'], { BACKUP_TRIAL_FREE: '100000000' });
    expect(code).toBe(1);
    expect(out).toContain('there is no room to bring the copy back');
    expect(await last()).toMatchObject({ problem: 'trial' });
    expect((await run(['last'])).out).toBe(`${before}\t0\ttrial\n`);
  });

  it('leaves the room that the page asks for, or half when there is less', async () => {
    const copy = await mkdtemp(join(folder, 'sizes-'));
    const files = [3, 2, 1].map((day) => `events_2026120${day}.0123456789abcdef.dump`);
    const sizes = {
      accounts: 1e6,
      events_20261201: 1e8,
      events_20261202: 3e8,
      events_20261203: 1e8,
    };
    await writeFile(
      join(copy, 'sizes.tsv'),
      Object.entries(sizes)
        .map(([table, bytes]) => `${table}\t${bytes}\n`)
        .join(''),
    );
    const fit = (free: number, asked = files, reserve = 1) => {
      const env = environment({
        BACKUP_TRIAL_FREE: String(free),
        DISK_RESERVE_GB: String(reserve),
      });
      const input = asked.map((file) => `${file}\n`).join('');
      const { status, stdout } = spawnSync('bash', [script, 'fit', copy], { env, input });
      const chosen = stdout.toString().split('\n').slice(0, -1);
      return status === 0 ? chosen.map((file) => files.indexOf(file)) : 'no room';
    };
    // The newest first, and what does not fit does not stop a smaller one.
    expect(fit(20e9)).toEqual([0, 1, 2]);
    expect(fit(2.2e9)).toEqual([0, 2]);
    expect(fit(1.9e9)).toEqual([0]);
    // The reserve is of the events, and the rest of the copy is tried while it fits in the disk.
    expect(fit(1.6e9)).toEqual([]);
    expect(fit(1.6e9, files, 0)).toEqual([0, 2]);
    expect(fit(3e8)).toEqual([]);
    expect(fit(2e8)).toBe('no room');
    expect(fit(2e8, [])).toBe('no room');
    // A copy of before does not say what its tables take.
    await rm(join(copy, 'sizes.tsv'));
    expect(fit(1)).toEqual([0, 1, 2]);
  });

  it('keeps one of each day, and every file that one of them has', async () => {
    const old = async (copy: string, daysAgo: number, hour: string) => {
      const day = new Date(Date.now() - daysAgo * DAY).toISOString().slice(0, 10);
      const other = `${day.replaceAll('-', '')}T${hour}0000Z`;
      await rename(join(copies, copy), join(copies, other));
      // It is not by the name that the database knows.
      await pool.query('DELETE FROM backups');
      return other;
    };
    await rm(copies, { recursive: true });
    await pool.query('DELETE FROM backups');
    const kept: string[] = [];
    await good().then((copy) => old(copy, 9, '03'));
    await store(2, 1);
    await good().then((copy) => old(copy, 2, '03'));
    await store(3, 1);
    kept.push(await good().then((copy) => old(copy, 2, '15')));
    await store(1, 1);
    kept.push(await good().then((copy) => old(copy, 1, '03')));
    kept.push(await good());
    const { code } = await run(['now'], { BACKUP_KEEP_DAYS: '5' });
    expect(code).toBe(0);
    kept.push((await last())?.name ?? '');

    expect((await readdir(copies)).sort()).toEqual(kept);
    const used = new Set<string>();
    for (const copy of kept) {
      for (const file of await daysOf(copy)) used.add(file);
    }
    expect((await readdir(events)).filter((file) => file.endsWith('.dump')).sort()).toEqual(
      [...used].sort(),
    );
    // And each one is whole.
    for (const copy of kept) {
      const check = await run(['restore', copy], { PGDATABASE: back });
      expect(check.out, copy).toContain('every table has what it had');
    }
  });

  it('brings back each day of before once while it is kept, however many there are', () => {
    // It was the one that the number of the night gave. With an even number of days, half of them
    // never came back a second time: 155 of 310 in 400 nights with a history of 90.
    // The clock says which night it is, for whatever asks.
    const nights = mkdtempSync(join(tmpdir(), 'ambar-nights-'));
    writeFileSync(
      join(nights, 'date'),
      '#!/bin/sh\n[ "$*" = +%s ] && echo "$((NIGHT * 86400))" || PATH=${PATH#*:} exec date "$@"\n',
      { mode: 0o755 },
    );
    for (const kept of [6, 7]) {
      const tried = new Map<number, number>();
      for (let night = 100; night < 100 + 5 * kept; night += 1) {
        // The oldest left and the one of yesterday came in, as each night.
        const days = Array.from({ length: kept }, (_, i) => night - kept + i);
        const list = days.map((day) => `events_${day}.0123456789abcdef.dump\n`).join('');
        const env = environment({ NIGHT: String(night) });
        const chosen = execFileSync('bash', [script, 'other'], {
          input: list,
          env: { ...env, PATH: `${nights}:${env['PATH'] ?? ''}` },
        });
        const day = Number(/^events_(\d+)\./.exec(chosen.toString())?.[1]);
        tried.set(day, (tried.get(day) ?? 0) + 1);
      }
      // Those that were kept from their first night to their last one in that time.
      for (let day = 100; day < 100 + 4 * kept; day += 1) {
        expect(tried.get(day), `day ${day} of ${kept}`).toBe(1);
      }
    }
    rmSync(nights, { recursive: true });
  });

  it('takes the first one when it starts, and none when there is one of today', async () => {
    // It asks for the time of the next one when it has nothing else to do. Being told to stop
    // then, with the copy that it was waiting for already done, is not an error.
    const programs = join(folder, 'programs');
    const waiting = join(folder, 'waiting');
    await mkdir(programs);
    await writeFile(
      join(programs, 'date'),
      `#!/bin/sh
case "$*" in *today*) : >"$WAITING"; sleep 1 ;; esac
PATH=\${PATH#*:} exec date "$@"
`,
      { mode: 0o755 },
    );
    const start = async () => {
      await rm(waiting, { force: true });
      const env = environment({ BACKUP_FIRST_WAIT: '0', BACKUP_TIME: '03:00', WAITING: waiting });
      const child = spawn(script, ['daily'], { env: { ...env, PATH: `${programs}:${env.PATH}` } });
      let said = '';
      child.stderr.on('data', (chunk: Buffer) => (said += chunk.toString()));
      const ended = new Promise<number | null>((resolve) => child.on('exit', resolve));
      while (!existsSync(waiting) && child.exitCode === null) {
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      child.kill('SIGTERM');
      return { code: await ended, said };
    };
    const taken = async () =>
      (await pool.query<{ problem: string | null }>('SELECT problem FROM backups')).rows;
    await pool.query('DELETE FROM backups');
    expect(await start()).toMatchObject({ code: 0 });
    expect(await taken()).toEqual([{ problem: null }]);
    const again = await start();
    expect(again.said).toContain('a copy each day at 03:00');
    expect(again.code).toBe(0);
    expect(await taken()).toEqual([{ problem: null }]);
  });

  it('goes on through the night in which the clocks go forward and its hour is not there', async () => {
    // New York, at noon of 13 March 2027. That night 02:00 is followed by 03:00, and `date` has no
    // 02:30 of the 14th: the script ended there, and its container started again for two days.
    const programs = join(folder, 'forward');
    const slept = join(folder, 'slept');
    await mkdir(programs);
    await writeFile(
      join(programs, 'date'),
      `#!/bin/bash
real() { PATH=\${PATH#*:} date "$@"; }
case "$1" in
  -d) day=\${2/today/2027-03-13}; real -d "\${day/tomorrow/2027-03-14}" "\${@:3}" ;;
  *) real -d '2027-03-13 12:00' "$@" ;;
esac
`,
      { mode: 0o755 },
    );
    await writeFile(
      join(programs, 'sleep'),
      '#!/bin/sh\n# The wait until the next copy is written down, and never begins.\necho "$1" >"$SLEPT"\nkill -TERM "$PPID"\n',
      { mode: 0o755 },
    );
    // There is a copy of today, so it only has to wait for the next one.
    const today = '20200101T000000Z';
    await pool.query(
      `INSERT INTO backups (name, folder, started_at, finished_at, bytes, events, days, tried_days)
       VALUES ($1, '/mnt/elsewhere', now(), now(), 0, 0, 0, 0)`,
      [today],
    );
    try {
      const { code, out } = await run(['daily'], {
        PATH: `${programs}:${BIN ?? ''}:/usr/bin:/bin`,
        TZ: 'America/New_York',
        BACKUP_TIME: '02:30',
        SLEPT: slept,
      });
      expect(out).toContain('a copy each day at 02:30 (EST)');
      expect(code).toBe(0);
      // The `date` of the container has no such hour, so the copy is at 01:30, thirteen hours and
      // a half after that noon. The one of other systems, as where the CI runs, says 03:30.
      expect([13.5 * 3600, 14.5 * 3600]).toContain(Number(await readFile(slept, 'utf8')));
    } finally {
      await pool.query('DELETE FROM backups WHERE name = $1', [today]);
    }
  });

  it('has all of a copy on the disk before its name, and its name before the database knows', async () => {
    // What a power cut leaves is what the disk was asked to keep. `sync` with a folder keeps the
    // names that are in it and nothing of what they have: of a copy that was said to be good, only
    // the files of pg_dump were there afterwards, in `.partial`, and no other one was ever taken.
    const programs = join(folder, 'kept');
    const asked = join(folder, 'asked');
    await mkdir(programs);
    await writeFile(
      join(programs, 'sync'),
      `#!/bin/bash
# What the folder has and what the database knows each time that the disk is asked to keep it.
{
  printf '%s|' "$*"
  ls -A "$BACKUP_FOLDER/copies" | tr '\\n' ' '
  printf '|'
  ls -A "$BACKUP_FOLDER/copies/.partial" 2>/dev/null | tr '\\n' ' '
  printf '|'
  psql --no-psqlrc -Atc 'SELECT count(*) FROM backups'
} >>"$ASKED"
exec /usr/bin/sync "$@"
`,
      { mode: 0o755 },
    );
    const known = (await pool.query('SELECT 1 FROM backups')).rowCount;
    const { code } = await run(['now'], {
      PATH: `${programs}:${BIN ?? ''}:/usr/bin:/bin`,
      ASKED: asked,
    });
    expect(code).toBe(0);
    const copy = (await last())?.name ?? '';
    const times = (await readFile(asked, 'utf8'))
      .trim()
      .split('\n')
      .map((line) => {
        const [args = '', names = '', partial = '', rows = ''] = line.split('|');
        return {
          wholeDisk: /(^| )(-f|--file-system)( |$)/.test(args),
          names: names.trim().split(' '),
          partial: partial.trim().split(' '),
          rows: Number(rows),
        };
      });
    // First everything that the copy has, while it has no name yet.
    const [files, name] = times;
    expect(files).toMatchObject({ wholeDisk: true, rows: known });
    expect(files?.names).toContain('.partial');
    expect(files?.names).not.toContain(copy);
    expect(files?.partial).toEqual(expect.arrayContaining(['files.sha256', 'settings.tar']));
    // Then its name, and only after that the database is told.
    expect(name).toMatchObject({ wholeDisk: true, rows: known });
    expect(name?.names).toContain(copy);
    expect(name?.names).not.toContain('.partial');
  });

  it('goes on taking them after one was brought back, also when the one before it has left', async () => {
    const before = await good();
    const copy = await good();
    // As the days go by: of a day that ended, only its last copy stays. So the copy that is taken
    // before a version changes the database is alone two days later, when somebody goes back.
    await rm(join(copies, before), { recursive: true });
    expect((await run(['restore', copy], { PGDATABASE: back })).code).toBe(0);
    // A database does not have the row of the copy that it comes from: it was written afterwards.
    // The last one that it knew was the one before, which is gone, and that is what a disk that is
    // not mounted looks like. No other copy was taken until somebody changed the table by hand.
    const client = new pg.Client({ connectionString: databaseUrl(back) });
    await client.connect();
    try {
      const { rows } = await client.query<{ name: string; folder: string; days: number }>(
        'SELECT name, folder, days FROM backups WHERE problem IS NULL ORDER BY started_at DESC LIMIT 1',
      );
      expect(rows).toEqual([{ name: copy, folder: '/mnt/copies', days: 3 }]);
    } finally {
      await client.end();
    }
    const next = await run(['now'], { PGDATABASE: back });
    expect(next.out).toContain('is good');
    expect(next.code).toBe(0);
  });

  it('goes on in a folder that has its copies, though not the last one that the database knows', async () => {
    // What a database brought from another machine says of the copies of that one, whose folder
    // can have the same name, as the one that comes by itself. Or somebody deleted the last one.
    const gone = '20991231T235959Z';
    await pool.query(
      `INSERT INTO backups (name, folder, started_at, finished_at, bytes, events, days, tried_days)
       VALUES ($1, '/mnt/copies', now() + interval '1 hour', now() + interval '1 hour', 0, 0, 0, 0)`,
      [gone],
    );
    try {
      const { code, out } = await run(['now']);
      expect(out).toContain(`${gone}, which is not in the folder; others are`);
      expect(out).toContain('is good');
      expect(code).toBe(0);
      // Without any of them it is still the empty folder of a disk that is not mounted.
      await rename(copies, `${copies}-away`);
      const empty = await run(['now']);
      expect(empty.out).toContain('is its disk mounted?');
      expect(empty.code).toBe(1);
      await rename(`${copies}-away`, copies);
    } finally {
      await pool.query('DELETE FROM backups WHERE name = $1', [gone]);
    }
  });
});
