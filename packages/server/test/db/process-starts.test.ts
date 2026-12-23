/**
 * Finding the start of a process among the stored events (S15b): by the three things that
 * name it and nothing else, through the index of words, and without keeping anybody waiting.
 */
import { randomUUID } from 'node:crypto';
import type { NormalizedEvent, SourceType } from '@centinela/shared';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { readDayParts, readPlan } from '../../src/capacity/measure.js';
import { createEventStore } from '../../src/db/events-write.js';
import { createProcessStartReader } from '../../src/db/process-starts.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const START_MS = Date.parse('2026-12-23T01:00:00Z');
const guid = (n: number) => `{0a1b2c3d-24db-6b2b-9d30-${n.toString(16).padStart(12, '0')}}`;

const SOURCE = 'journald' as const;

interface Start {
  source?: SourceType;
  n: number;
  pid?: number;
  parent?: number;
  host?: string;
  action?: string;
  commandLine?: string;
}

const event = ({ n, pid = n, parent = 1, ...rest }: Start): NormalizedEvent => ({
  id: randomUUID(),
  ts: new Date(START_MS + n * 1000).toISOString(),
  ingestedAt: new Date(START_MS + n * 1000).toISOString(),
  source: rest.source ?? SOURCE,
  host: rest.host ?? 'app-01',
  logsources: [],
  category: 'process',
  action: rest.action ?? 'process_start',
  outcome: 'success',
  message: `<Event>${n}</Event>`,
  fields: {
    ProcessGuid: guid(n),
    ProcessId: String(pid),
    CommandLine: rest.commandLine ?? `node job-${n}.js`,
    ParentProcessGuid: guid(parent),
    ParentProcessId: String(parent),
  },
});

describe('the stored start of a process', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
    await createEventStore(db.pool).insertMany([
      event({ n: 1, commandLine: 'gunicorn -c app.py web:app' }),
      event({ n: 1, action: 'process_end', commandLine: 'the end' }),
      event({ n: 1, host: 'web-01', commandLine: 'gunicorn on another host' }),
      event({ n: 1, source: 'sysmon_linux', commandLine: 'gunicorn as anybody could write it' }),
      // Two python3 of the same second, with one GUID (microsoft/Sysmon-Linux#84).
      event({ n: 2, pid: 5781, commandLine: 'python3 one.py' }),
      event({ n: 2, pid: 5782, commandLine: 'python3 two.py' }),
      // Stored twice: rsyslog cut the line, journald did not.
      event({ n: 3, commandLine: 'java -cp /opt/app' }),
      event({ n: 3, commandLine: 'java -cp /opt/app/lib/one.jar Main' }),
      event({ n: 3, commandLine: 'java -cp /opt' }),
      // Children of the first: they say its GUID too.
      ...Array.from({ length: 3000 }, (_, i) => event({ n: 100 + i, parent: i % 50 })),
    ]);
    await db.pool.query('VACUUM ANALYZE events');
  });
  afterAll(() => db.cleanup());

  const read = (...wanted: Array<{ n: number; pid?: number; host?: string }>) =>
    createProcessStartReader(db.pool)(
      wanted.map(({ n, pid = n, host = 'app-01' }) => ({
        source: SOURCE,
        host,
        guid: guid(n),
        pid: String(pid),
      })),
    );

  it('is the one with its source, its host, its GUID and its id', async () => {
    const name = { source: SOURCE, host: 'app-01' };
    expect(await read({ n: 1 })).toEqual([
      { ...name, guid: guid(1), pid: '1', commandLine: 'gunicorn -c app.py web:app' },
    ]);
    expect(await read({ n: 2, pid: 5782 })).toEqual([
      { ...name, guid: guid(2), pid: '5782', commandLine: 'python3 two.py' },
    ]);
  });

  it('is found for several at once, and only where there is one', async () => {
    const found = await read({ n: 1, host: 'web-01' }, { n: 150 }, { n: 99 }, { n: 2, pid: 9 });
    expect(found.map(({ commandLine }) => commandLine).sort()).toEqual([
      'gunicorn on another host',
      'node job-150.js',
    ]);
  });

  it('has the longest of the command lines that were stored for it', async () => {
    expect((await read({ n: 3 })).map(({ commandLine }) => commandLine)).toEqual([
      'java -cp /opt/app/lib/one.jar Main',
    ]);
  });

  it('is found whatever the digits of its GUID look like', async () => {
    // PostgreSQL parts `1e57ab` as a number and what is left, `ab`.
    const odd = '{0a1b2c3d-24e4-6b2b-5e20-1e57ab000000}';
    const start = event({ n: 9000, commandLine: 'python3 odd.py' });
    start.fields.ProcessGuid = odd;
    await createEventStore(db.pool).insertMany([start]);
    const found = await createProcessStartReader(db.pool)([
      { source: SOURCE, host: 'app-01', guid: odd, pid: '9000' },
    ]);
    expect(found.map(({ commandLine }) => commandLine)).toEqual(['python3 odd.py']);
  });

  it('is not looked for when there is nothing to look for, whatever the name says', async () => {
    const reader = createProcessStartReader(db.pool);
    expect(await reader([])).toEqual([]);
    const asked = { source: SOURCE, host: 'app-01' };
    expect(await reader([{ ...asked, guid: "' | ' & !()", pid: '1' }])).toEqual([]);
    expect(await reader([{ ...asked, guid: "{x' | y}", pid: "1' OR 1=1" }])).toEqual([]);
  });

  it('comes from the index of words, not from reading every event', async () => {
    const asked = vi.spyOn(pg.Client.prototype, 'query');
    await read({ n: 1 });
    const calls = asked.mock.calls as unknown as Array<[text: string, values?: unknown[]]>;
    const [text, values] = calls.find(([sql]) => sql.includes('FROM events')) ?? [''];
    asked.mockRestore();
    const { rows } = await db.pool.query<{ 'QUERY PLAN': unknown }>(
      `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ${text}`,
      values,
    );
    const plan = readPlan(rows[0]?.['QUERY PLAN'], await readDayParts(db.pool));
    expect(plan.scans.join(' ')).toContain('events_words');
    // Its end, its children and the start on the other host say that GUID too.
    expect(plan.discarded).toBeLessThan(100);
  });

  it('keeps nobody waiting for a database that is busy', async () => {
    const busy = await db.pool.connect();
    try {
      await busy.query('BEGIN');
      await busy.query('LOCK TABLE events IN ACCESS EXCLUSIVE MODE');
      const lookup = createProcessStartReader(db.pool, 50);
      await expect(
        lookup([{ source: SOURCE, host: 'app-01', guid: guid(1), pid: '1' }]),
      ).rejects.toMatchObject({ code: '57014' });
    } finally {
      await busy.query('ROLLBACK');
      busy.release();
    }
    // The limit was that statement's: the connection serves the next without it.
    const { rows } = await db.pool.query('SHOW statement_timeout');
    expect(rows).toEqual([{ statement_timeout: '0' }]);
    expect(await read({ n: 1 })).toHaveLength(1);
  });
});
