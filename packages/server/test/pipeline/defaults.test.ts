/**
 * `createPipeline()` defaults once S4 is in: with a pool, alerts go to PostgreSQL and the
 * default detector honours `rule_state` (as `npm run ingest` relies on); the `prepare`
 * hook runs before any batch and is retried after a failure. With a pool, too, a Linux
 * process finds its parent among the stored events (S15b).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { saveRuleState } from '../../src/db/rule-state.js';
import { createPipeline } from '../../src/pipeline/index.js';
import type { IngestContext } from '../../src/pipeline/types.js';
import { createTestDatabase, FIELDS, type TestDatabase } from '../helpers/db.js';
import { RULES } from '../helpers/seed.js';
import { actionDetector, ctx, fakeParser, recordingStore } from './fakes.js';

const SUDO = (second: number) =>
  `2026-10-25T14:03:${String(second).padStart(2, '0')}.000000+00:00 db-01 sudo[1]:   intern : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/intern ; USER=root ; COMMAND=/bin/ls`;

describe('pipeline defaults with a database', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  async function alertCount(): Promise<number> {
    const { rows } = await db.pool.query<{ count: string }>('SELECT count(*) FROM alerts');
    return Number(rows[0]?.count);
  }

  it('stores events and alerts in PostgreSQL', async () => {
    const pipeline = createPipeline({ pool: db.pool });
    const summary = await pipeline.ingest([SUDO(1)], { ...ctx, host: 'db-01' });
    expect(summary).toMatchObject({ accepted: 1, alertsCreated: 1 });
    expect(await alertCount()).toBe(1);
  });

  it('loads rule_state into the default detector before the first batch', async () => {
    await saveRuleState(db.pool, RULES.notInSudoers.id, { enabled: false });
    const pipeline = createPipeline({ pool: db.pool });
    const summary = await pipeline.ingest([SUDO(40)], { ...ctx, host: 'db-01' });
    expect(summary).toMatchObject({ accepted: 1, alertsCreated: 0, alertsUpdated: 0 });
    expect(await alertCount()).toBe(1);
  });
});

describe('the parent of a Linux process, through the whole pipeline (S15b)', () => {
  const lines = readFileSync(
    join(import.meta.dirname, '../parsers/recorded/ubuntu-24.04-sysmon.log'),
    'utf8',
  ).split('\n');
  const starting = (commandLine: string) => {
    const line = lines.find((l) => l.includes(`<Data Name="CommandLine">${commandLine}`));
    if (line === undefined) throw new Error(`no ${commandLine}`);
    return line;
  };
  const git = starting('git -p help');
  const shell = starting('/bin/sh -c sh -c');
  const sysmon: IngestContext = {
    ...ctx,
    source: 'sysmon_linux',
    host: 'host01',
    receivedAt: new Date('2026-12-23T03:00:00Z'),
  };

  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  async function stored() {
    const { rows } = await db.pool.query<{ parent: string; logged: string | null }>(
      `SELECT ${FIELDS}->>'ParentCommandLine' AS parent,
              ${FIELDS}->>'process.parent.command_line_logged' AS logged
         FROM events ORDER BY ts DESC, id DESC LIMIT 1`,
    );
    return rows[0];
  }
  const titles = async () => {
    const { rows } = await db.pool.query<{ rule_title: string }>('SELECT rule_title FROM alerts');
    return rows.map(({ rule_title }) => rule_title);
  };

  it('stores the process as logged when the database does not answer for its parent', async () => {
    const failed: string[] = [];
    const query = Reflect.get(pg.Client.prototype, 'query') as (...args: unknown[]) => unknown;
    const spy = vi.spyOn(pg.Client.prototype, 'query');
    spy.mockImplementation(function (this: pg.Client, ...args: unknown[]) {
      return typeof args[0] === 'string' && args[0].includes("e.action = 'process_start'")
        ? Promise.reject(new Error('canceling statement due to statement timeout'))
        : query.apply(this, args);
    });
    try {
      const pipeline = createPipeline({
        pool: db.pool,
        onBackgroundError: (err, work) => failed.push(`${work}: ${(err as Error).message}`),
      });
      const summary = await pipeline.ingest([shell], sysmon);
      await pipeline.drain();
      expect(summary).toMatchObject({ accepted: 1, rejected: 0 });
    } finally {
      spy.mockRestore();
    }
    expect(failed).toEqual(['event-completion: canceling statement due to statement timeout']);
    expect(await stored()).toEqual({ parent: 'git', logged: null });
    expect(await titles()).toEqual([]);
  });

  it('finds the parent that an earlier run stored, and the rule that reads it fires', async () => {
    await createPipeline({ pool: db.pool }).ingest([git], sysmon);
    // Another run: the server was restarted in between, and its memory is empty.
    const pipeline = createPipeline({ pool: db.pool });
    await pipeline.ingest([shell], sysmon);
    await pipeline.drain();
    expect(await stored()).toEqual({ parent: 'git -p help', logged: 'git' });
    expect(await titles()).toEqual(['Shell Execution via Git - Linux']);
  });
});

describe('pipeline prepare hook', () => {
  it('runs before the first line is processed and on every run', async () => {
    const order: string[] = [];
    const eventStore = recordingStore();
    const pipeline = createPipeline({
      parsers: new Map([['linux_auth', fakeParser()]]),
      eventStore: {
        insertMany: (events) => {
          order.push('store');
          return eventStore.insertMany(events);
        },
      },
      detector: actionDetector().detector,
      prepare: () => {
        order.push('prepare');
        return Promise.resolve();
      },
    });
    await pipeline.ingest(['2026-10-25T12:00:00Z root login'], ctx);
    await pipeline.ingest(['2026-10-25T12:00:01Z root login'], ctx);
    expect(order).toEqual(['prepare', 'store', 'prepare', 'store']);
  });

  it('fails the run when prepare fails, and the next run tries again', async () => {
    let attempts = 0;
    const pipeline = createPipeline({
      parsers: new Map([['linux_auth', fakeParser()]]),
      eventStore: recordingStore(),
      detector: actionDetector().detector,
      prepare: () => {
        attempts += 1;
        return attempts === 1 ? Promise.reject(new Error('database down')) : Promise.resolve();
      },
    });
    await expect(pipeline.ingest(['2026-10-25T12:00:00Z root login'], ctx)).rejects.toThrow(
      'database down',
    );
    const summary = await pipeline.ingest(['2026-10-25T12:00:00Z root login'], ctx);
    expect(summary.accepted).toBe(1);
  });
});
