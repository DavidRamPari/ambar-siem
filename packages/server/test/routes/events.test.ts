import { once } from 'node:events';
import { get } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  eventHistogramSchema,
  eventsPageSchema,
  eventValuesSchema,
  MAX_SEARCH_LENGTH,
  normalizedEventSchema,
  problemSchema,
} from '@centinela/shared';
import request from 'supertest';
import { v7 as uuidv7 } from 'uuid';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { encodeCursor } from '../../src/db/cursor.js';
import { exportEvents } from '../../src/db/event-export.js';
import { frequentValues } from '../../src/db/events-read.js';
import { createEventStore } from '../../src/db/events-write.js';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { ago, HOUR, MINUTE, testEvent } from '../helpers/seed.js';

const T0 = Date.now();

const events = [
  testEvent({ ts: ago(10 * MINUTE, T0) }),
  testEvent({ ts: ago(20 * MINUTE, T0), user: 'admin', srcIp: '198.51.100.23' }),
  testEvent({ ts: ago(30 * MINUTE, T0), outcome: 'success', action: 'ssh_login', user: 'deploy' }),
  testEvent({
    ts: ago(40 * MINUTE, T0),
    source: 'nginx_access',
    host: 'Web-01',
    logsources: [{ category: 'webserver' }, { service: 'nginx' }],
    category: 'web',
    action: 'http_request',
    outcome: 'failure',
    user: undefined,
    srcIp: '2001:db8::10',
    message:
      '2001:db8::10 - - [25/Oct/2026:10:00:00 -0500] "GET /index.php?id=1%27%20UNION%20ALL%20SELECT HTTP/1.1" 500 0 "-" "sqlmap/1.8#stable"',
    fields: { 'cs-method': 'GET', 'sc-status': 500, 'source.ip': '2001:db8::10' },
  }),
  testEvent({
    ts: ago(50 * MINUTE, T0),
    host: 'db-01',
    action: 'sudo_not_in_sudoers',
    category: 'iam',
    user: 'intern',
    srcIp: undefined,
    srcPort: undefined,
    logsources: [
      { product: 'linux', service: 'sudo' },
      { product: 'linux', service: 'auth' },
    ],
    message:
      'intern : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/intern ; USER=root ; COMMAND=/bin/cat /etc/shadow',
    fields: { 'process.name': 'sudo', 'event.action': 'sudo_not_in_sudoers' },
  }),
  // Outside the default 24-hour range.
  testEvent({ ts: ago(30 * HOUR, T0), user: 'old' }),
  // Same timestamp as another event: ties are ordered by id.
  ...Array.from({ length: 3 }, () => testEvent({ ts: ago(60 * MINUTE, T0), user: 'tie' })),
];

describe('GET /api/events and /api/events/:id', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];

  beforeAll(async () => {
    db = await createTestDatabase();
    ({ app } = createTestApp({ pool: db.pool }));
    await createEventStore(db.pool).insertMany(events);
  });
  afterAll(() => db.cleanup());

  async function list(query: string) {
    const res = await request(app).get(`/api/events?${query}`).expect(200);
    return eventsPageSchema.parse(res.body);
  }

  async function users(query: string) {
    return (await list(query)).items.map((e) => e.user ?? e.srcIp);
  }

  describe('happy path', () => {
    it('returns the last 24 hours newest first, as schema-valid events', async () => {
      const page = await list('');
      expect(page.items).toHaveLength(8);
      expect(page.nextCursor).toBeNull();
      const times = page.items.map((e) => e.ts);
      expect(times).toEqual([...times].sort().reverse());
      expect(page.items.some((e) => e.user === 'old')).toBe(false);
    });

    it('returns stored events exactly, rebuilding their logsources', async () => {
      const page = await list('source=nginx_access');
      expect(page.items).toEqual([events[3]]);
      const sudo = (await list('action=sudo_not_in_sudoers')).items[0];
      expect(sudo?.logsources).toEqual([
        { product: 'linux', service: 'sudo' },
        { product: 'linux', service: 'auth' },
      ]);
      expect(sudo?.srcIp).toBeUndefined();
    });

    it('defaults `to` to now when only `from` is given (S3-03)', async () => {
      const page = await list(`from=${encodeURIComponent(ago(35 * HOUR, T0))}`);
      expect(page.items).toHaveLength(9);
    });

    it('honours an explicit range', async () => {
      const from = encodeURIComponent(ago(45 * MINUTE, T0));
      const to = encodeURIComponent(ago(15 * MINUTE, T0));
      expect(await users(`from=${from}&to=${to}`)).toEqual(['admin', 'deploy', '2001:db8::10']);
    });

    it.each([
      ['source', 'source=nginx_access', ['2001:db8::10']],
      ['host (case-insensitive)', 'host=WEB-01', ['2001:db8::10']],
      ['user', 'user=deploy', ['deploy']],
      ['IPv4', 'ip=198.51.100.23', ['admin']],
      ['IPv6', 'ip=2001:db8::10', ['2001:db8::10']],
      ['action', 'action=sudo_not_in_sudoers', ['intern']],
      ['outcome', 'outcome=success', ['deploy']],
      ['combined filters', 'host=bastion-01&outcome=failure&user=admin', ['admin']],
    ])('filters by %s', async (_name, query, expected) => {
      expect(await users(query)).toEqual(expected);
    });

    it.each([
      ['the beginning of a word', 'sqlmap', ['2001:db8::10']],
      ['every word, in any case', 'FAILED password 198.51.100.23', ['admin']],
      ['a path', '/etc/shadow', ['intern']],
      ['an address', '203.0.113.45', ['root', 'deploy', 'tie', 'tie', 'tie']],
      ['a word that is not there', 'mimikatz', []],
      ['a word the line does not say: the host', 'web-01', ['2001:db8::10']],
      ['nothing, which is everything of the period', ' ', 8],
      [
        'one value or another, and not something',
        'user:(admin or deploy) not outcome:success',
        ['admin'],
      ],
      ['a field of the log', 'sc-status>=500', ['2001:db8::10']],
      ['a field by a name it is not stored under', 'process.name:SUDO', ['intern']],
      ['a network', 'ip:198.51.100.0/24', ['admin']],
      ['a field that is not there', 'not user:*', ['2001:db8::10']],
    ])('searches for %s', async (_name, q, expected) => {
      const found = await users(`q=${encodeURIComponent(q)}`);
      if (typeof expected === 'number') expect(found).toHaveLength(expected);
      else expect(found).toEqual(expected);
    });

    it.each(["' OR 1=1--", '&|!():*<->', '\\', "it's", 'a & b | !c', '%_\\%', '\n\t', '$1 $2'])(
      'takes for text what is not of the language (%s)',
      async (q) => {
        await list(`q=${encodeURIComponent(q)}`);
      },
    );
  });

  describe('pagination', () => {
    it('walks every page exactly once, ties ordered by id', async () => {
      const seen: string[] = [];
      let cursor: string | null = null;
      let pages = 0;
      do {
        const page = await list(`limit=2${cursor ? `&cursor=${cursor}` : ''}`);
        expect(page.items.length).toBeLessThanOrEqual(2);
        seen.push(...page.items.map((e) => e.id));
        cursor = page.nextCursor;
        pages += 1;
      } while (cursor !== null);
      expect(pages).toBe(4);
      const all = (await list('limit=200')).items.map((e) => e.id);
      expect(seen).toEqual(all);
      const ties = events.filter((e) => e.user === 'tie').map((e) => e.id);
      expect(all.filter((id) => ties.includes(id))).toEqual([...ties].sort().reverse());
    });

    it('returns no cursor when the last page is exactly full', async () => {
      expect((await list('limit=8')).nextCursor).toBeNull();
      expect((await list('limit=7')).nextCursor).not.toBeNull();
    });

    it('returns an empty page after the last event', async () => {
      const last = (await list('limit=200')).items.at(-1);
      if (!last) throw new Error('no events');
      const page = await list(`cursor=${encodeCursor(last)}`);
      expect(page).toEqual({ items: [], nextCursor: null });
    });
  });

  describe('validation', () => {
    it.each([
      ['limit above 200', 'limit=201'],
      ['limit 0', 'limit=0'],
      ['a non-numeric limit', 'limit=ten'],
      ['a cursor that is not base64url', 'cursor=abc$'],
      ['a cursor the server did not produce', `cursor=${Buffer.from('x|y').toString('base64url')}`],
      ['`from` after `to`', `from=${ago(0, T0)}&to=${ago(HOUR, T0)}`],
      ['a date without an offset', 'from=2026-10-25T10:00:00'],
      ['an unknown source', 'source=windows'],
      ['an unknown outcome', 'outcome=maybe'],
      ['an invalid IP', 'ip=10.20'],
      ['a repeated filter', 'user=a&user=b'],
      ['an empty filter', 'host='],
      ['a search that is too long', `q=${'x'.repeat(1001)}`],
    ])('answers 400 for %s', async (_name, query) => {
      const res = await request(app).get(`/api/events?${query}`).expect(400);
      expect(res.headers['content-type']).toMatch(/^application\/problem\+json/);
      expect(problemSchema.parse(res.body).errors?.length).toBeGreaterThan(0);
    });
  });

  describe('a search that cannot be answered', () => {
    it('is told where it is wrong', async () => {
      const q = encodeURIComponent('failed user:(root or');
      const res = await request(app).get(`/api/events?q=${q}`).expect(400);
      expect(problemSchema.parse(res.body).errors).toEqual([
        { path: 'q', message: 'something is missing here (character 21)' },
      ]);
    });

    /** Runs `work` while nobody can read events: a search waits for the table as for a slow disk. */
    async function whileLocked(work: () => Promise<void>): Promise<void> {
      const client = await db.pool.connect();
      try {
        await client.query('BEGIN');
        await client.query('LOCK TABLE events IN ACCESS EXCLUSIVE MODE');
        await work();
      } finally {
        await client.query('ROLLBACK');
        client.release();
      }
    }
    /** Searches that wait for the table. */
    const waiting = async (): Promise<number> => {
      const { rows } = await db.pool.query<{ n: number }>(
        `SELECT count(*)::int AS n FROM pg_locks l JOIN pg_class c ON c.oid = l.relation
          WHERE NOT l.granted AND c.relnamespace = $1::regnamespace`,
        [db.schema],
      );
      return rows[0]?.n ?? 0;
    };
    const until = async (holds: () => Promise<boolean>) => {
      for (let tries = 0; tries < 500; tries += 1) {
        if (await holds()) return;
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      throw new Error('it never happened');
    };

    it.each(['', '/values?fields=user', '/histogram', '/export'])(
      'is told what to do when it takes too long (/api/events%s)',
      async (path) => {
        const { app: hurried } = createTestApp({
          pool: db.pool,
          searchLimits: { ms: 100, atOnce: 4, waiting: 4 },
        });
        await whileLocked(async () => {
          const res = await request(hurried).get(`/api/events${path}`).expect(422);
          const problem = problemSchema.parse(res.body);
          expect(problem.detail).toBe('The search took longer than 0.1 seconds');
          expect(problem.errors).toEqual([
            {
              path: 'q',
              message: 'ask for a shorter period, or add a word or a value to look for',
            },
          ]);
        });
      },
    );

    it('is told to come back when there are too many', async () => {
      const { app: small } = createTestApp({
        pool: db.pool,
        searchLimits: { ms: 30_000, atOnce: 1, waiting: 0 },
      });
      let first: Promise<request.Response> | undefined;
      await whileLocked(async () => {
        first = request(small)
          .get('/api/events')
          .then((res) => res);
        await until(async () => (await waiting()) === 1);
        const res = await request(small).get('/api/events').expect(503);
        expect(res.headers['retry-after']).toBe('5');
        expect(problemSchema.parse(res.body).detail).toMatch(/^Too many searches/);
      });
      // The one that was already running answers as soon as it can.
      expect((await first)?.status).toBe(200);
      await request(small).get('/api/events').expect(200);
    });

    it('stops when whoever asked leaves', async () => {
      const server = app.listen(0, '127.0.0.1');
      await once(server, 'listening');
      const { port } = server.address() as AddressInfo;
      try {
        await whileLocked(async () => {
          const asked = get({ host: '127.0.0.1', port, path: '/api/events?q=katz' });
          asked.on('error', () => undefined);
          await until(async () => (await waiting()) === 1);
          asked.destroy();
          await until(async () => (await waiting()) === 0);
        });
      } finally {
        server.close();
        await once(server, 'close');
      }
    });
  });

  describe('GET /api/events/values', () => {
    const values = async (query: string) =>
      eventValuesSchema.parse(
        (await request(app).get(`/api/events/values?${query}`).expect(200)).body,
      );

    it('counts the values of each field among the events found, the most frequent first', async () => {
      expect(await values('fields=user,outcome')).toEqual({
        events: 8,
        complete: true,
        fields: [
          {
            field: 'user',
            events: 7,
            different: 5,
            values: [
              { value: 'tie', events: 3 },
              { value: 'admin', events: 1 },
              { value: 'deploy', events: 1 },
              { value: 'intern', events: 1 },
              { value: 'root', events: 1 },
            ],
          },
          {
            field: 'outcome',
            events: 8,
            different: 2,
            values: [
              { value: 'failure', events: 7 },
              { value: 'success', events: 1 },
            ],
          },
        ],
      });
      const some = await values(`fields=user&limit=1&q=${encodeURIComponent('not user:tie')}`);
      expect(some).toMatchObject({
        events: 5,
        fields: [{ events: 4, different: 4, values: [{ value: 'admin', events: 1 }] }],
      });
    });

    it('takes a field of the log, stored under its name or not, and one nobody has', async () => {
      const name = "x' OR '1'='1";
      const { fields } = await values(
        `fields=cs-method,source.ip,${encodeURIComponent(name)}&source=nginx_access`,
      );
      expect(fields).toEqual([
        { field: 'cs-method', events: 1, different: 1, values: [{ value: 'GET', events: 1 }] },
        {
          field: 'source.ip',
          events: 1,
          different: 1,
          values: [{ value: '2001:db8::10', events: 1 }],
        },
        { field: name, events: 0, different: 0, values: [] },
      ]);
    });

    it('answers with no values when no event is found', async () => {
      expect(await values('fields=user&q=mimikatz')).toEqual({
        events: 0,
        complete: true,
        fields: [{ field: 'user', events: 0, different: 0, values: [] }],
      });
    });

    it('looks at the newest events when there are too many, and says so', async () => {
      const range = { from: new Date(T0 - 24 * HOUR), to: new Date(T0) };
      expect(await frequentValues(db.pool, ['outcome'], range, 10, 2)).toMatchObject({
        events: 2,
        complete: false,
        fields: [{ field: 'outcome', events: 2 }],
      });
      const all = await frequentValues(db.pool, ['user'], range, 10, 8);
      expect(all).toMatchObject({ events: 8, complete: true, fields: [{ events: 7 }] });
    });

    it('cuts a value that is too long to be searched for', async () => {
      const [web] = (await values('fields=message&source=nginx_access')).fields;
      expect(web?.values).toEqual([{ value: events[3]?.message, events: 1 }]);
      const message = `${'a '.repeat(900)}end`;
      const range = { from: new Date(T0 - 90 * HOUR), to: new Date(T0 - 80 * HOUR) };
      await createEventStore(db.pool).insertMany([testEvent({ ts: ago(85 * HOUR, T0), message })]);
      const { fields } = await frequentValues(db.pool, ['message'], range, 10);
      expect(fields[0]?.values).toEqual([
        { value: message.slice(0, MAX_SEARCH_LENGTH + 1), events: 1 },
      ]);
    });

    it('needs one field, and takes a dozen', async () => {
      for (const query of [
        '',
        'fields=%20',
        'fields=,',
        `fields=${'x'.repeat(257)}`,
        `fields=${Array.from({ length: 13 }, (_, n) => `f${n}`).join(',')}`,
        'fields=user&limit=51',
        'fields=user&q=(',
      ]) {
        await request(app).get(`/api/events/values?${query}`).expect(400);
      }
      expect((await values('fields=user,user&fields=host')).fields.map((f) => f.field)).toEqual([
        'user',
        'host',
      ]);
    });
  });

  describe('GET /api/events/histogram', () => {
    const histogram = async (query: string) =>
      eventHistogramSchema.parse(
        (await request(app).get(`/api/events/histogram?${query}`).expect(200)).body,
      );

    it('counts the events a search finds, and the ones of each step', async () => {
      const day = await histogram('');
      expect(day.events).toBe(8);
      expect(day.overTime.reduce((sum, { count }) => sum + count, 0)).toBe(8);
      expect(day.overTime.every(({ t }) => Date.parse(t) % HOUR === 0)).toBe(true);

      const ties = await histogram(`bucket=5m&q=${encodeURIComponent('user:tie')}`);
      const at = Math.floor((T0 - 60 * MINUTE) / (5 * MINUTE)) * 5 * MINUTE;
      expect(ties).toEqual({ events: 3, overTime: [{ t: new Date(at).toISOString(), count: 3 }] });
      expect(await histogram('q=mimikatz')).toEqual({ events: 0, overTime: [] });

      const days = await histogram('bucket=1d&utcOffset=-300');
      expect(days.overTime.every(({ t }) => t.endsWith('T05:00:00.000Z'))).toBe(true);
    });

    it('refuses what it does not understand', async () => {
      await request(app).get('/api/events/histogram?bucket=1w').expect(400);
      await request(app).get('/api/events/histogram?q=%22').expect(400);
    });
  });

  describe('GET /api/events/export', () => {
    it('gives a CSV file with what a search finds, and writes down who took it', async () => {
      const q = encodeURIComponent('user:(admin or intern)');
      const res = await request(app).get(`/api/events/export?q=${q}`).expect(200);
      expect(res.headers['content-type']).toBe('text/csv; charset=utf-8');
      expect(res.headers['content-disposition']).toMatch(
        /^attachment; filename="events-\d{4}-\d\d-\d\d\.csv"$/,
      );
      const [head, first, second, end] = res.text.split('\r\n');
      expect(head).toBe(
        '\ufefftime,host,source,category,action,outcome,user,source_ip,source_port,message',
      );
      expect(first).toContain(',admin,198.51.100.23,');
      expect(second).toContain('db-01,linux_auth,iam,sudo_not_in_sudoers,failure,intern,,,');
      expect(end).toBe('');
      const { rows } = await db.pool.query<{ actor: string; details: Record<string, unknown> }>(
        "SELECT actor, details FROM audit_log WHERE action = 'events.export' ORDER BY seq",
      );
      expect(rows).toHaveLength(1);
      expect(rows[0]?.actor).toBe(TEST_USERNAME);
      expect(rows[0]?.details).toMatchObject({
        q: 'user:(admin or intern)',
        format: 'csv',
        events: 2,
      });
    });

    it('gives every field of each event, one per line, as NDJSON', async () => {
      const res = await request(app)
        .get('/api/events/export?format=ndjson&source=nginx_access')
        .buffer(true)
        .parse((stream, done) => {
          let text = '';
          stream.on('data', (piece: Buffer) => (text += piece.toString('utf8')));
          stream.on('end', () => done(null, text));
        })
        .expect(200);
      const lines = String(res.body).trim().split('\n');
      expect(lines.map((line) => normalizedEventSchema.parse(JSON.parse(line)))).toEqual([
        events[3],
      ]);
    });

    it('reads page after page, and no more than the most', async () => {
      const range = { from: new Date(T0 - 48 * HOUR), to: new Date(T0) };
      const lines = async (most?: number) => {
        const pieces: string[] = [];
        const pages = exportEvents((search) => search(db.pool), range, 'ndjson', most);
        for await (const piece of pages) pieces.push(piece);
        return pieces.join('').split('\n').length - 1;
      };
      expect(await lines()).toBe(9);
      expect(await lines(4)).toBe(4);
    });

    it('takes no format it does not know', async () => {
      await request(app).get('/api/events/export?format=xlsx').expect(400);
    });
  });

  describe('GET /api/events/:id', () => {
    it('returns one event', async () => {
      const res = await request(app).get(`/api/events/${events[1]?.id}`).expect(200);
      expect(normalizedEventSchema.parse(res.body)).toEqual(events[1]);
    });

    it('answers 404 for an unknown id and 400 for an invalid one', async () => {
      const missing = await request(app).get(`/api/events/${uuidv7()}`).expect(404);
      expect(problemSchema.parse(missing.body).detail).toBe('Event not found');
      await request(app).get('/api/events/not-a-uuid').expect(400);
    });
  });
});
