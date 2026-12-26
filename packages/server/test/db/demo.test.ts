/** `npm run demo -- --reset`, and the hosts of the demo (S54). */
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { clearDemo, nameDemoHosts } from '../../src/db/demo.js';
import { createEventReader } from '../../src/db/events-recovery.js';
import { insertEventsInTransaction } from '../../src/db/events-write.js';
import { listHosts } from '../../src/db/hosts.js';
import { withTransaction } from '../../src/db/sql.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { HOUR, ago, testEvent } from '../helpers/seed.js';

describe('the demo in the database', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  const stream = (kind: string, host: string, source = 'linux_auth', id = randomUUID()) =>
    db.pool.query(
      `INSERT INTO ingest_streams (id, kind, source, host, accepted) VALUES ($1, $2, $3, $4, 9)`,
      [id, kind, source, host],
    );
  const names = async () =>
    (await listHosts(db.pool, new Date())).map(({ name, status }) => [name, status]);

  it('has its hosts as if they sent their files, and never silent', async () => {
    await stream('cli', 'web-01');
    await stream('cli', 'web-01', 'web_access');
    await stream('cli', 'files-of-somebody');
    await stream('token', 'real-01');
    await nameDemoHosts(db.pool, ['web-01', 'dc-01']);
    expect(await names()).toEqual([
      ['dc-01', 'waiting'],
      ['real-01', 'ok'],
      ['web-01', 'ok'],
    ]);
    const { rows } = await db.pool.query(
      `SELECT DISTINCT silent_after_seconds AS after FROM hosts`,
    );
    expect(rows).toEqual([{ after: null }]);
  });

  it('says that a host sent in a day what the other pages have of that day', async () => {
    // Three days arrive at once, and what a host sent is counted by when it arrived.
    const id = randomUUID();
    await stream('cli', 'app-01', 'linux_auth', id);
    const events = [1, 23, 25, 70].map((hours) =>
      testEvent({ host: 'app-01', ts: ago(hours * HOUR) }),
    );
    await withTransaction(db.pool, (client) => insertEventsInTransaction(client, events, id));
    await nameDemoHosts(db.pool, ['app-01']);
    const [host] = (await listHosts(db.pool, new Date())).filter(({ name }) => name === 'app-01');
    expect(host).toMatchObject({ eventsLast24h: 2, sources: ['linux_auth'], status: 'ok' });
    // What it did is of the last days all the same.
    expect((await db.pool.query('SELECT 1 FROM events')).rowCount).toBe(4);
    // The demo looked at them already. A server that starts and does it again says of every alert
    // that it happened twice.
    expect(await createEventReader(db.pool).after(null, 10)).toEqual([]);
  });

  it('is emptied with everything that hangs from it, and leaves the rest', async () => {
    // PostgreSQL refuses to empty a table to which one that stays refers, also without rows, so
    // this fails when a migration brings another one.
    const [alert, id, entry] = [randomUUID(), randomUUID(), randomUUID()];
    const run = (sql: string, values: unknown[]) => db.pool.query(sql, values);
    await run(
      `INSERT INTO alerts (id, rule_id, rule_title, rule_type, level, status, dedup_key, count,
                           first_seen, last_seen, techniques, tactics, entities)
       VALUES ($1, 'r', 'R', 'sigma', 'high', 'new', 'k', 1, now(), now(), '{}', '{}', '{}')`,
      [alert],
    );
    await run(
      `INSERT INTO cases (id, number, title, opened_at, opened_by, updated_at)
       VALUES ($1, 1, 'One', now(), 'ana', now())`,
      [id],
    );
    await run(
      `INSERT INTO case_alerts (tenant_id, alert_id, case_id, added_at, added_by)
       SELECT tenant_id, $1, id, now(), 'ana' FROM cases WHERE id = $2`,
      [alert, id],
    );
    await run(
      `INSERT INTO case_tasks (tenant_id, id, case_id, text, added_at, added_by)
       SELECT tenant_id, $1, id, 'Look', now(), 'ana' FROM cases WHERE id = $2`,
      [randomUUID(), id],
    );
    await run(
      `INSERT INTO record_links (link, kind, row_id, linked_at, seal) VALUES (1, 'case', $1, now(), $2)`,
      [entry, Buffer.alloc(32)],
    );
    await clearDemo(db.pool);
    for (const table of ['alerts', 'cases', 'case_tasks', 'record_links']) {
      expect((await run(`SELECT 1 FROM ${table}`, [])).rowCount, table).toBe(0);
    }
    // What came through a token of a real machine is not of the demo.
    expect(await names()).toEqual([['real-01', 'ok']]);
    // It can be done again, also when there is nothing.
    await clearDemo(db.pool);
  });
});
