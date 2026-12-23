/** What the rules have to look at, from what is ingested to what the API says (S29). */
import {
  attackResponseSchema,
  coverageResponseSchema,
  ruleDetailResponseSchema,
  rulesPageSchema,
  type Feed,
} from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { IngestContext } from '../../src/pipeline/index.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const DAY_MS = 24 * 60 * 60 * 1000;
/** Enumerate All Information With Whoami.EXE: about a process of Windows. */
const WHOAMI = 'c248c896-e412-4279-8c15-1c558067b6fa';

const process = (computer: string, at = new Date()) =>
  JSON.stringify({
    Event: {
      System: {
        Provider: { '#attributes': { Name: 'Microsoft-Windows-Sysmon' } },
        EventID: 1,
        TimeCreated: { '#attributes': { SystemTime: at.toISOString() } },
        Channel: 'Microsoft-Windows-Sysmon/Operational',
        Computer: computer,
      },
      EventData: { Image: 'C:\\Windows\\System32\\notepad.exe', CommandLine: 'notepad.exe' },
    },
  });

describe('GET /api/coverage', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  let deps: ReturnType<typeof createTestApp>['deps'];
  /** How long after now it is asked. */
  let later = 0;

  beforeAll(async () => {
    db = await createTestDatabase();
    ({ app, deps } = createTestApp({
      pool: db.pool,
      coverageNow: () => new Date(Date.now() + later),
    }));
  });
  beforeEach(async () => {
    later = 0;
    await db.pool.query('UPDATE ingest_streams SET arrivals = $1', ['{}']);
  });
  afterAll(() => db.cleanup());

  const send = (host: string, lines: string[], more: Partial<IngestContext> = {}) =>
    deps.pipeline.ingest(lines, {
      source: 'windows_event',
      host,
      receivedAt: new Date(),
      timezone: 'UTC',
      stream: { kind: 'collector', tokenId: null },
      ...more,
    });

  async function coverage() {
    const res = await request(app).get('/api/coverage').expect(200);
    const body = coverageResponseSchema.parse(res.body);
    return { ...body, of: (feed: Feed) => body.feeds.find((one) => one.feed === feed) };
  }

  async function technique(id: string) {
    const res = await request(app).get('/api/attack').expect(200);
    const all = attackResponseSchema.parse(res.body).tactics.flatMap((one) => one.techniques);
    return all.find((one) => one.id === id);
  }

  it('says that every rule waits when nobody has sent anything', async () => {
    const { rules, techniques, of } = await coverage();
    expect(rules.enabled).toBeGreaterThan(3000);
    expect(rules.waiting).toBe(rules.enabled);
    expect(techniques.seen).toBe(0);
    expect(of('windows_sysmon')).toMatchObject({ arrives: false });
  });

  it('changes when a source is connected, and when it stops sending', async () => {
    const before = await technique('T1059.001');
    expect(before?.waiting).toBe(before?.rules);

    await send('pc-1', [process('pc-1')]);
    const now = await coverage();
    expect(now.of('windows_sysmon')).toMatchObject({
      arrives: true,
      machines: { sending: 1, without: 0 },
    });
    expect(now.rules.waiting).toBeLessThan(now.rules.enabled - 1300);
    const connected = await technique('T1059.001');
    expect(connected?.rules).toBe(before?.rules);
    expect(connected?.waiting).toBeLessThan(before?.waiting ?? 0);

    later = 8 * DAY_MS;
    const gone = await coverage();
    expect(gone.rules.waiting).toBe(gone.rules.enabled);
    expect(gone.of('windows_sysmon')).toMatchObject({ arrives: false });
    expect((await technique('T1059.001'))?.waiting).toBe(before?.waiting);
  });

  it('remembers what is rare while its machine goes on sending', async () => {
    const before = new Date(Date.now() - 20 * DAY_MS);
    await send('pc-1', [process('pc-1', before)], { receivedAt: before });
    await send('pc-1', ['{"not":"an event"}']);
    expect((await coverage()).of('windows_sysmon')).toMatchObject({ arrives: true });
    later = 11 * DAY_MS;
    await db.pool.query(`UPDATE ingest_streams SET last_seen_at = now() + interval '11 days'`);
    expect((await coverage()).of('windows_sysmon')).toMatchObject({ arrives: false });
    await db.pool.query(`UPDATE ingest_streams SET last_seen_at = now()`);
  });

  it('marks the rules, and finds those that wait', async () => {
    const list = async (query: string) =>
      rulesPageSchema.parse((await request(app).get(`/api/rules?${query}`).expect(200)).body);
    const detail = async () =>
      ruleDetailResponseSchema.parse((await request(app).get(`/api/rules/${WHOAMI}`)).body);

    expect((await list('q=whoami&waiting=false')).items).toEqual([]);
    expect((await detail()).waiting).toBe(true);

    await send('pc-1', [process('pc-1')]);
    const ready = (await list('q=whoami&waiting=false')).items;
    expect(ready.map(({ id }) => id)).toContain(WHOAMI);
    expect(ready.every(({ waiting }) => !waiting)).toBe(true);
    expect((await list('q=whoami&waiting=true')).items.map(({ id }) => id)).not.toContain(WHOAMI);
    const idle = (await list('waiting=true&limit=5')).items;
    expect(idle.map(({ waiting }) => waiting)).toEqual(Array.from({ length: 5 }, () => true));
    expect((await detail()).waiting).toBe(false);
  });

  it('knows a file that somebody uploads from a machine that sends', async () => {
    await send('pc-9', [process('pc-9')], { stream: { kind: 'upload', tokenId: null } });
    expect((await coverage()).of('windows_sysmon')).toMatchObject({
      arrives: true,
      machines: { sending: 0, without: 0 },
    });
  });

  it('says of how many machines it is not known yet, and learns it with what they send', async () => {
    await send('pc-1', [process('pc-1')]);
    // As a database that was made before this was written down.
    await db.pool.query('UPDATE ingest_streams SET arrivals = NULL');
    expect((await coverage()).unknown).toBe(1);
    // The next day, as what is written down of today is not written again.
    await send('pc-1', [process('pc-1')], { receivedAt: new Date(Date.now() + DAY_MS) });
    expect(await coverage()).toMatchObject({ unknown: 0 });
  });

  it('knows a machine that sends only what no rule looks at', async () => {
    const line = '<13>Dec 23 14:59:00 printer-1 lpd: anything at all';
    await send('printer-1', [line], { source: 'syslog' });
    expect(await coverage()).toMatchObject({ unknown: 0 });
    const { rows } = await db.pool.query(
      `SELECT arrivals FROM ingest_streams WHERE host = 'printer-1'`,
    );
    expect(rows).toEqual([{ arrivals: {} }]);
  });

  it('keeps nothing of the names that a log makes up, and writes each thing once a day', async () => {
    const queries = vi.spyOn(db.pool, 'query');
    const lines = Array.from(
      { length: 500 },
      (_, i) => `Dec 23 14:59:00 srv-1 made-up-${i}[812]: anything at all`,
    );
    const linux = { source: 'linux_auth', stream: { kind: 'token', tokenId: null } } as const;
    await send('srv-1', lines, linux);
    await send('srv-1', lines, linux);
    const written = queries.mock.calls.filter(([sql]) => String(sql).includes('SET arrivals'));
    queries.mockRestore();
    expect(written).toHaveLength(1);
    const { rows } = await db.pool.query<{ arrivals: Record<string, string> }>(
      `SELECT arrivals FROM ingest_streams WHERE host = 'srv-1'`,
    );
    const day = new Date().toISOString().slice(0, 10);
    expect(rows).toEqual([
      { arrivals: { 'linux_logs linux||': day, 'linux_logs linux|auth|': day } },
    ]);
  });
});
