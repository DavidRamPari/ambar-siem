/**
 * What a host sent that nobody could read, through the API and on PostgreSQL (S59, ARCHITECTURE
 * §8.24): the lines come as a shipper sends them, and an analyst sees which ones they were.
 */
import { hostListSchema, unreadLinesSchema, type UnreadLines } from '@centinela/shared';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { DEV_INGEST_TOKEN } from '../../src/config.js';
import { forgetUnread, noteUnread } from '../../src/db/unread-lines.js';
import type { UnreadNote } from '../../src/pipeline/unread.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { HOUR } from '../helpers/seed.js';

const DAY = 24 * HOUR;

const GOOD =
  '203.0.113.9 - - [26/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 612 "-" "curl/8.4.0"';

describe('what nobody could read', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  beforeEach(async () => {
    db = await createTestDatabase();
    ({ app } = createTestApp({ pool: db.pool }));
  });
  afterEach(() => db.cleanup());

  const send = (
    lines: readonly string[],
    query = 'source=nginx_access&host=web-01',
    type = 'text/plain',
  ) =>
    request(app)
      .post(`/api/ingest?${query}`)
      .set('Authorization', `Bearer ${DEV_INGEST_TOKEN}`)
      .set('Content-Type', type)
      .send(lines.join('\n'))
      .expect(200);
  async function unreadOf(host: string): Promise<UnreadLines['items']> {
    const res = await request(app).get(`/api/hosts/${host}/unread`).expect(200);
    return unreadLinesSchema.parse(res.body).items;
  }
  const hosts = async () =>
    hostListSchema.parse((await request(app).get('/api/hosts').expect(200)).body).items;

  it('is there with its reason and as it came, whoever wrote it', async () => {
    const hostile = '203.0.113.66 "<script>alert(1)</script>" \u202e and nothing else';
    await send([GOOD, hostile, 'one', GOOD]);
    const items = await unreadOf('web-01');
    expect(items).toEqual([
      {
        source: 'nginx_access',
        reason: 'not an access log line',
        lines: 2,
        firstAt: expect.any(String) as string,
        lastAt: items[0]?.firstAt,
        samples: [hostile, 'one'].map((text) => ({ at: items[0]?.firstAt, text, cut: false })),
      },
    ]);
    const [host] = await hosts();
    expect(host).toMatchObject({ linesRejected: 2, lastRejectedAt: items[0]?.lastAt });
  });

  it('has the first ones and the last ones, though somebody buries one under others', async () => {
    await send(['first', 'second']);
    await send(Array.from({ length: 500 }, (_, i) => `noise ${i}`));
    // What was noted is written at each look, and joined with what there was.
    expect((await unreadOf('web-01'))[0]?.samples.map(({ text }) => text)).toEqual([
      'first',
      'second',
      'noise 0',
      'noise 497',
      'noise 498',
      'noise 499',
    ]);
    await send(['last']);
    const [item] = await unreadOf('web-01');
    expect(item?.lines).toBe(503);
    expect(item?.samples.map(({ text }) => text)).toEqual([
      'first',
      'second',
      'noise 0',
      'noise 498',
      'noise 499',
      'last',
    ]);
    expect(Date.parse(item?.lastAt ?? '')).toBeGreaterThan(Date.parse(item?.firstAt ?? ''));
  });

  it('is told apart by the log, the host and the reason, and the last one goes first', async () => {
    const undated = GOOD.replace('26/Dec/2026', '32/Dec/2026');
    await send([undated]);
    await send(['x'], 'source=linux_auth&host=web-01');
    await send(['y'], 'source=linux_auth&host=db-01');
    await send(['{"a":', '{"n":1}'], 'source=linux_auth&host=web-01', 'application/x-ndjson');
    const said = (await unreadOf('web-01')).map(({ source, reason, samples }) => [
      source,
      reason,
      samples[0]?.text,
    ]);
    expect(said.slice(0, 2).sort()).toEqual([
      ['linux_auth', 'invalid NDJSON line', '{"a":'],
      ['linux_auth', 'no message in object', '{"n":1}'],
    ]);
    expect(said.slice(2)).toEqual([
      ['linux_auth', 'not a syslog line', 'x'],
      ['nginx_access', 'invalid timestamp', undated],
    ]);
    expect((await unreadOf('db-01')).map(({ samples }) => samples[0]?.text)).toEqual(['y']);
    expect(await unreadOf('nobody')).toEqual([]);
  });

  it('is not what somebody uploads, who is told in the answer', async () => {
    await request(app)
      .post('/api/ingest/upload?source=nginx_access&host=web-01')
      .set('Content-Type', 'text/plain')
      .send('one')
      .expect(200)
      .expect((res) => expect(res.body).toMatchObject({ rejected: 1 }));
    expect(await unreadOf('web-01')).toEqual([]);
  });

  it('is told to whoever sends without the lines, which they have', async () => {
    const answer = await send(['{"a":'], 'source=linux_auth&host=web-01', 'application/x-ndjson');
    expect(answer.body).toMatchObject({
      rejected: 1,
      rejections: [{ line: 1, reason: 'invalid NDJSON line' }],
    });
    expect(answer.text).not.toContain('"text"');
  });

  it('is written though the log of another one was taken out meanwhile', async () => {
    await send(['one']);
    const [known] = await unreadOf('web-01');
    const { rows } = await db.pool.query<{ id: string }>('SELECT id FROM ingest_streams');
    const note = (streamId: string): UnreadNote => ({
      streamId,
      reason: 'odd',
      lines: 1,
      firstAt: new Date(),
      lastAt: new Date(),
      samples: [],
    });
    await noteUnread(db.pool, [
      note('00000000-0000-4000-8000-000000000009'),
      note(rows[0]?.id ?? ''),
    ]);
    expect((await unreadOf('web-01')).map(({ reason }) => reason)).toEqual(['odd', known?.reason]);
  });

  it('leaves thirty days after the last one', async () => {
    await send(['one']);
    expect(await unreadOf('web-01')).toHaveLength(1);
    await forgetUnread(db.pool, new Date(Date.now() + 29 * DAY));
    expect(await unreadOf('web-01')).toHaveLength(1);
    await forgetUnread(db.pool, new Date(Date.now() + 31 * DAY));
    expect(await unreadOf('web-01')).toEqual([]);
    expect(await hosts()).toMatchObject([{ linesRejected: 1, lastRejectedAt: null }]);
  });
});
