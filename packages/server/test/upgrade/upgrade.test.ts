/**
 * An upgrade to this version from each one that is published (docs/RELEASING.md). The database
 * that the server of that version wrote takes the migrations of this one, and what its API
 * said of it is still what this one says.
 */
import { randomBytes } from 'node:crypto';
import { cp, mkdtemp, readFile, rm } from 'node:fs/promises';
import { readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pg from 'pg';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, onTestFinished, vi } from 'vitest';
import { DEV_ADMIN_PASSWORD_HASH, DEV_ADMIN_USERNAME } from '../../src/config.js';
import { runMigrations } from '../../src/db/migrate.js';
import { repoRoot } from '../../src/paths.js';
import { createTestApp } from '../helpers/app.js';
import { testDatabaseUrl } from '../helpers/db.js';
import {
  ANSWERS_FILE,
  ARCHIVE_FOLDER,
  DATABASE_FILE,
  RETENTION,
  UPGRADE_ENV,
  UPGRADE_FOLDER,
  isAtLeast,
  newDatabase,
  type Answers,
} from './data.js';

const folder = join(repoRoot, UPGRADE_FOLDER);
const versions = readdirSync(folder, { withFileTypes: true })
  .filter((entry) => entry.isDirectory())
  .map((entry) => entry.name)
  .toSorted((a, b) => (isAtLeast(a, b) ? 1 : -1));

/** Since 0.4 each person has an account, so whoever was signed in signs in again. */
const NOT_KEPT = ['admin_sessions'];

type Json = Record<string, unknown>;

/**
 * What was said and is not said any more, with the way to it. What is said now and was not
 * before is new, and no difference.
 */
function differences(said: unknown, now: unknown, path: string): string[] {
  if (said === null || typeof said !== 'object') {
    return said === now ? [] : [`${path} ${JSON.stringify(said)} → ${JSON.stringify(now)}`];
  }
  if (now === null || typeof now !== 'object') return [`${path} → ${JSON.stringify(now)}`];
  if (Array.isArray(said) && said.length !== (now as unknown[]).length) {
    return [`${path} ${said.length} of them → ${(now as unknown[]).length}`];
  }
  return Object.entries(said).flatMap(([key, value]) =>
    differences(value, (now as Json)[key], `${path}/${key}`),
  );
}

describe.each(versions)('from %s', (version) => {
  const admin = new URL(testDatabaseUrl());
  const name = `upgrade_${randomBytes(6).toString('hex')}`;
  const databaseUrl = Object.assign(new URL(admin), { pathname: `/${name}` }).href;
  let pool: pg.Pool;
  let archive: string;
  let answers: Answers;
  let rowsBefore: Record<string, number>;

  const asAdministrator = async (sql: string) => {
    const client = new pg.Client({ connectionString: admin.href });
    await client.connect();
    await client.query(sql).finally(() => client.end());
  };
  const file = (which: string) => readFile(join(folder, version, which), 'utf8');
  /** How many rows each table has; a day of the events is not a table of its own here. */
  async function rows(client: pg.Pool): Promise<Record<string, number>> {
    const { rows: tables } = await client.query<{ name: string }>(
      `SELECT relname AS name FROM pg_class
        WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p') AND NOT relispartition`,
    );
    const counts = tables.map(async ({ name: table }) => {
      const { rows: found } = await client.query<{ n: number }>(
        `SELECT count(*)::int AS n FROM public."${table}"`,
      );
      return [table, found[0]?.n ?? 0] as const;
    });
    return Object.fromEntries(await Promise.all(counts));
  }
  /**
   * Connections for which it is that moment: whoever asks the database for the time gets it. The
   * keys that were recorded end a year after they were made, and the list of them says so by the
   * clock of the database, so without this the test of each version failed a year later (S91).
   */
  async function poolAt(moment: string): Promise<pg.Pool> {
    await pool.query('CREATE SCHEMA clock');
    await pool.query(
      `CREATE FUNCTION clock.now() RETURNS timestamptz LANGUAGE sql STABLE
           RETURN ${pg.escapeLiteral(moment)}::timestamptz`,
    );
    const then = new pg.Pool({
      connectionString: databaseUrl,
      max: 5,
      options: '-c search_path=clock,public,pg_catalog',
    });
    then.on('error', () => undefined);
    return then;
  }
  const serverOn = (checkpoint = false, on = pool) =>
    createTestApp({
      pool: on,
      env: {
        ...UPGRADE_ENV,
        ...RETENTION,
        // The account of the installation, with its password: another one would end its keys.
        ADMIN_USERNAME: DEV_ADMIN_USERNAME,
        ADMIN_PASSWORD_HASH: DEV_ADMIN_PASSWORD_HASH,
        EVENT_ARCHIVE_DIR: archive,
      },
      pipeline: { checkpoint },
    });

  beforeAll(async () => {
    const [installation, ...questions] = (await file(ANSWERS_FILE))
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line) as Json);
    answers = { ...installation, questions } as unknown as Answers;
    archive = await mkdtemp(join(tmpdir(), 'ambar-upgrade-'));
    if (isAtLeast(version, '0.3.0')) {
      await cp(join(folder, version, ARCHIVE_FOLDER), archive, { recursive: true });
    }
    await asAdministrator(newDatabase(name));
    pool = new pg.Pool({ connectionString: databaseUrl, max: 5 });
    // The end of the pool does not wait for PostgreSQL to close each connection, and dropping the
    // database cuts the ones that are left. Nobody waits for that error, and without somebody who
    // hears it the whole run ends in failure with every test passed.
    pool.on('error', () => undefined);
    // The file sets where names are looked for, so its connection is not used again.
    const client = await pool.connect();
    await client.query(await file(DATABASE_FILE)).finally(() => client.release(true));
    rowsBefore = await rows(pool);
    await runMigrations({ databaseUrl });
  });
  afterEach(() => void vi.useRealTimers());
  afterAll(async () => {
    await pool.end();
    await asAdministrator(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
    await rm(archive, { recursive: true, force: true });
  });

  it('keeps every row of every table', async () => {
    const { pgmigrations: applied, ...kept } = rowsBefore;
    for (const table of NOT_KEPT) delete kept[table];
    const now = await rows(pool);
    expect(now).toMatchObject(kept);
    expect(now.pgmigrations).toBeGreaterThanOrEqual(applied ?? 0);
  });

  it('says of it what the version said', async () => {
    // In the moment in which it was asked.
    const then = await poolAt(answers.at);
    onTestFinished(() => then.end());
    vi.useFakeTimers({ toFake: ['Date'], now: Date.parse(answers.at) });
    const { app } = serverOn(false, then);
    const changed: string[] = [];
    for (const { get, said } of answers.questions) {
      const answer = await request(app).get(`/api${get}`);
      if (answer.status === 200) changed.push(...differences(said, answer.body as unknown, get));
      else changed.push(`${get} → ${answer.status}`);
    }
    expect(changed).toEqual([]);
  });

  it.runIf(isAtLeast(version, '0.2.0'))('reads the secrets that it kept', async () => {
    const { app } = serverOn();
    const listed = await request(app).get('/api/connectors').expect(200);
    for (const { id } of (listed.body as { items: { id: string }[] }).items) {
      const tried = await request(app).post(`/api/connectors/${id}/test`).expect(200);
      // It gets as far as the network, which no test has.
      expect(tried.body).toMatchObject({ ok: false, error: { code: 'unavailable' } });
    }
  });

  it('has what was done as it was written', async () => {
    const { records } = serverOn().deps;
    // What a version before 0.4 wrote gets its seals now (S41).
    await records.watchOnce();
    const { audit_log: audit = 0, case_entries: cases = 0 } = rowsBefore;
    const { entries, total } = records.last();
    expect(total).toBe(0);
    expect(entries).toBeGreaterThanOrEqual(audit + cases);
    expect(audit).toBeGreaterThan(5);
  });

  it('goes on with the attack that it was in the middle of', async () => {
    const { app, deps } = serverOn(true);
    await deps.pipeline.restore();
    const { laterRule: ruleId, later, token } = answers;
    const alerts = async () => {
      const answer = await request(app)
        .get('/api/alerts')
        .query({ ruleId, from: '2026-01-01T00:00:00Z' })
        .expect(200);
      return (answer.body as { items: unknown[] }).items;
    };
    expect(await alerts()).toHaveLength(0);
    for (const { host, source, lines } of later) {
      await request(app)
        .post('/api/ingest')
        .query({ host, source })
        .set('Authorization', `Bearer ${token}`)
        .type('text/plain')
        .send(lines.join('\n'))
        .expect(200);
    }
    // 0.1 did not keep what it was in the middle of, and the rest alone is not enough.
    expect(await alerts()).toHaveLength(isAtLeast(version, '0.2.0') ? 1 : 0);
  });

  it.runIf(isAtLeast(version, '0.3.0'))('brings back a day that had left it', async () => {
    const { app, deps } = serverOn();
    const { day, get, said } = answers.left ?? { day: '', get: '', said: null };
    const events = async () => (await request(app).get(`/api${get}`).expect(200)).body as unknown;
    expect(differences(said, await events(), get)).not.toEqual([]);
    await deps.archive.start();
    const days = { from: day, to: day, keepDays: 1 };
    await request(app).post('/api/archive/restore').send(days).expect(202);
    await vi.waitFor(async () => expect(differences(said, await events(), get)).toEqual([]), {
      timeout: 20_000,
      interval: 100,
    });
    await deps.archive.stop();
  });
});
