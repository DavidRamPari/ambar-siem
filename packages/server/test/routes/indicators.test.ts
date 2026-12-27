/** Threat indicators in the API (S27, ARCHITECTURE §5.13 and §9). */
import {
  THREAT_FIELDS,
  alertDetailResponseSchema,
  alertsPageSchema,
  auditPageSchema,
  entityDetailSchema,
  eventsPageSchema,
  eventValuesSchema,
  indicatorFileResultSchema,
  indicatorListSchema,
  indicatorListsSchema,
  indicatorPageSchema,
  problemSchema,
  type IndicatorFileResult,
  type IndicatorList,
  type IndicatorListCreateBody,
} from '@centinela/shared';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { DEV_INGEST_TOKEN } from '../../src/config.js';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

/** Read once: the time between two events is then the one that the test says, to the millisecond. */
const NOW = Date.now();
const at = (minutesAgo: number) =>
  new Date(NOW - minutesAgo * 60_000).toISOString().replace('Z', '+00:00');
const accepted = (ip: string, minutesAgo = 5, host = 'db-01') =>
  `${at(minutesAgo)} ${host} sshd[7]: Accepted password for ana from ${ip} port 50022 ssh2`;
const failed = (ip: string, minutesAgo = 5, host = 'db-01') =>
  `${at(minutesAgo)} ${host} sshd[7]: Failed password for ana from ${ip} port 50022 ssh2`;

describe('threat indicators', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  let lookBack: ReturnType<typeof createTestApp>['lookBack'];

  beforeEach(async () => {
    db = await createTestDatabase();
    ({ app, lookBack } = createTestApp({ pool: db.pool }));
  });
  afterEach(async () => {
    await lookBack.stop();
    await db.cleanup();
  });

  async function ingest(...lines: string[]) {
    const res = await request(app)
      .post('/api/ingest?source=linux_auth&host=db-01')
      .set('Authorization', `Bearer ${DEV_INGEST_TOKEN}`)
      .type('text/plain')
      .send(lines.join('\n'));
    expect(res.status).toBe(200);
  }
  const make = async (body: Partial<IndicatorListCreateBody> = {}): Promise<IndicatorList> => {
    const res = await request(app)
      .post('/api/indicators/lists')
      .send({ name: 'Bots', ...body });
    expect(res.status).toBe(201);
    return indicatorListSchema.parse(res.body);
  };
  const lists = async () => {
    const res = await request(app).get('/api/indicators/lists').expect(200);
    return indicatorListsSchema.parse(res.body).items;
  };
  /** Brings a file to a list and waits until what is new in it was looked for. */
  const bring = async (
    { id }: IndicatorList,
    text: string,
    query = 'apply=true',
  ): Promise<IndicatorFileResult> => {
    const res = await request(app)
      .post(`/api/indicators/lists/${id}/file?${query}`)
      .type('text/plain')
      .send(text);
    expect(res.status).toBe(200);
    await lookBack.idle();
    return indicatorFileResultSchema.parse(res.body);
  };
  const alerts = async () => {
    const res = await request(app).get('/api/alerts').expect(200);
    return alertsPageSchema.parse(res.body).items;
  };
  const events = async (q: string) => {
    const res = await request(app).get('/api/events').query({ q }).expect(200);
    return eventsPageSchema.parse(res.body).items;
  };
  const audit = async (action: string) => {
    const res = await request(app).get(`/api/audit?action=${action}`).expect(200);
    return auditPageSchema.parse(res.body).items;
  };

  it('says before it changes anything what a file would do', async () => {
    const list = await make({ origin: 'https://lists.example', terms: 'CC0', days: 30 });
    expect(list).toMatchObject({
      name: 'Bots',
      origin: 'https://lists.example',
      terms: 'CC0',
      enabled: true,
      days: 30,
      counts: { address: 0, domain: 0, file: 0, expired: 0 },
      createdBy: TEST_USERNAME,
      lookBack: null,
    });
    const text = `203.0.113.9\nevil.example\n${'ab'.repeat(32)}\n10.0.0.1\n203.0.113.9`;
    expect(await bring(list, text, 'apply=false')).toEqual({
      found: { address: 1, domain: 1, file: 1 },
      added: 3,
      removed: 0,
      problems: [{ code: 'not-public', lines: 1, examples: [{ line: 4, value: '10.0.0.1' }] }],
      applied: false,
    });
    expect(await lists()).toEqual([list]);

    expect(await bring(list, text)).toMatchObject({ added: 3, applied: true });
    const [after] = await lists();
    expect(after?.counts).toEqual({ address: 1, domain: 1, file: 1, expired: 0 });
    expect(after?.lookBack).toMatchObject({ state: 'done', found: 0 });
    expect(Date.parse(after?.goodUntil ?? '')).toBe(
      Date.parse(after?.broughtAt ?? '') + 30 * 24 * 60 * 60 * 1000,
    );
    expect(await audit('indicators.import')).toMatchObject([
      { actor: TEST_USERNAME, target: 'Bots', details: { added: 3, removed: 0, mode: 'replace' } },
    ]);
  });

  it('raises an alert when somebody gets in from an address of a list, and not for trying', async () => {
    await bring(await make(), '203.0.113.0/24 ; A network of bots\n198.51.100.7');
    await ingest(failed('203.0.113.9'), failed('198.51.100.7'), accepted('192.0.2.1'));
    expect(await alerts()).toEqual([]);
    await ingest(accepted('203.0.113.9'));

    const [alert, ...others] = await alerts();
    expect(others).toEqual([]);
    expect(alert).toMatchObject({
      ruleTitle: 'Sign-in from an address of a threat list',
      level: 'high',
      host: 'db-01',
      entities: { ips: ['203.0.113.9'], users: ['ana'] },
      techniques: ['T1078'],
    });
    const res = await request(app)
      .get(`/api/alerts/${alert?.id ?? ''}`)
      .expect(200);
    const detail = alertDetailResponseSchema.parse(res.body);
    expect(detail.threats).toMatchObject([
      {
        kind: 'address',
        value: '203.0.113.0/24',
        seen: '203.0.113.9',
        note: 'A network of bots',
        list: { name: 'Bots' },
      },
    ]);
    expect(detail.why).toMatchObject({ type: 'sigma' });
    expect(detail.events[0]?.fields).toMatchObject({
      [THREAT_FIELDS.value]: '203.0.113.0/24',
      [THREAT_FIELDS.list]: 'Bots',
      [THREAT_FIELDS.field]: 'source.ip',
    });
    // The ones that only tried say it too, and whoever looks for the list finds them all.
    expect(await events('threat.feed.name:Bots')).toHaveLength(3);
    expect(await lists()).toMatchObject([{ matches: 3 }]);
  });

  it('finds what was stored before the list came, and raises the same alert', async () => {
    await ingest(accepted('203.0.113.9', 60), accepted('203.0.113.9', 5), accepted('192.0.2.1'));
    expect(await alerts()).toEqual([]);
    const list = await make();
    await bring(list, '203.0.113.9');

    const [alert, ...others] = await alerts();
    expect(others).toEqual([]);
    expect(alert).toMatchObject({ count: 2, level: 'high', status: 'new' });
    expect(Date.parse(alert?.lastSeen ?? '') - Date.parse(alert?.firstSeen ?? '')).toBe(
      55 * 60_000,
    );
    const res = await request(app)
      .get(`/api/alerts/${alert?.id ?? ''}`)
      .expect(200);
    expect(alertDetailResponseSchema.parse(res.body).why).not.toBeNull();
    expect(await events('threat.feed.name:Bots')).toHaveLength(2);
    expect(await lists()).toMatchObject([
      { matches: 2, lookBack: { state: 'done', events: 3, found: 2 } },
    ]);

    // The same list again: there is nothing new to look for, and nothing is counted twice.
    await bring(list, '203.0.113.9\n203.0.113.10');
    expect(await alerts()).toMatchObject([{ count: 2 }]);
    expect(await lists()).toMatchObject([{ matches: 2 }]);
  });

  it('is what a rule of the dashboard can look at too, in what arrives and in what is stored', async () => {
    const id = '0b9e3c1a-5a0f-4a57-9f7e-2b1f6f0f7a27';
    const source = `title: Somebody of my list tried
id: ${id}
logsource:
    category: threat_indicator
detection:
    selection:
        threat.feed.name|contains: Bots
        event.outcome: failure
    condition: selection
level: medium
`;
    await request(app).post('/api/rules').send({ source }).expect(201);
    await request(app).patch(`/api/rules/${id}`).send({ enabled: true }).expect(200);
    await ingest(failed('203.0.113.9', 60));
    expect(await alerts()).toEqual([]);
    await bring(await make(), '203.0.113.9');
    expect(await alerts()).toMatchObject([{ ruleTitle: 'Somebody of my list tried', count: 1 }]);
    await ingest(failed('203.0.113.9', 2, 'db-02'));
    expect((await alerts()).map(({ host }) => host).sort()).toEqual(['db-01', 'db-02']);
  });

  it('stops comparing with one that is off, and catches up when it is on again', async () => {
    const list = await make();
    await bring(list, '203.0.113.9');
    const turn = async (enabled: boolean) => {
      const res = await request(app).patch(`/api/indicators/lists/${list.id}`).send({ enabled });
      expect(res.status).toBe(200);
      await lookBack.idle();
    };
    await turn(false);
    await ingest(accepted('203.0.113.9'));
    expect(await alerts()).toEqual([]);
    await turn(true);
    expect(await alerts()).toMatchObject([{ count: 1 }]);
    expect(await audit('indicators.update')).toMatchObject([
      { target: 'Bots', details: { enabled: true } },
      { target: 'Bots', details: { enabled: false } },
    ]);
  });

  it('does not compare with what is past its date', async () => {
    const soon = new Date(Date.now() + 1_500).toISOString();
    await bring(await make(), `ioc,expires\n203.0.113.9,${soon}\n203.0.113.10,`);
    await new Promise((resolve) => setTimeout(resolve, 1_600));
    await ingest(accepted('203.0.113.9'), accepted('203.0.113.10', 4, 'db-02'));
    expect(await alerts()).toMatchObject([{ host: 'db-02' }]);
    expect(await lists()).toMatchObject([{ counts: { address: 2, expired: 1 } }]);

    // A list that nobody brings again is not compared either.
    await db.pool.query(
      "UPDATE indicator_lists SET days = 1, brought_at = now() - interval '2 days'",
    );
    await lookBack.changed();
    await ingest(accepted('203.0.113.10', 3, 'db-03'));
    expect(await alerts()).toHaveLength(1);

    // Whoever brings it again finds what arrived meanwhile, though nothing in it is new.
    const [list] = await lists();
    if (list === undefined) throw new Error('the list is not there');
    expect(await bring(list, '203.0.113.10')).toMatchObject({ added: 0, applied: true });
    expect((await alerts()).map(({ host }) => host).sort()).toEqual(['db-02', 'db-03']);
  });

  it('adds to a list or takes the place of what it had', async () => {
    const list = await make();
    await bring(list, '203.0.113.1\n203.0.113.2 # a note');
    expect(await bring(list, '203.0.113.3', 'mode=add&apply=true')).toMatchObject({
      added: 1,
      removed: 0,
    });
    expect(await bring(list, '203.0.113.2 # another\n203.0.113.4')).toMatchObject({
      found: { address: 2 },
      added: 1,
      removed: 2,
    });
    const res = await request(app).get(`/api/indicators/lists/${list.id}/indicators`).expect(200);
    expect(indicatorPageSchema.parse(res.body)).toMatchObject({
      total: 2,
      items: [
        { value: '203.0.113.2', note: 'another' },
        { value: '203.0.113.4', note: null },
      ],
    });
  });

  it('finds one by how it begins, and nothing in it is a pattern', async () => {
    const list = await make();
    await bring(list, 'a_b.example\naxb.example\n203.0.113.1');
    const find = async (query: string) => {
      const res = await request(app).get(`/api/indicators/lists/${list.id}/indicators?${query}`);
      expect(res.status).toBe(200);
      return indicatorPageSchema.parse(res.body).items.map(({ value }) => value);
    };
    expect(await find('q=A_B')).toEqual(['a_b.example']);
    expect(await find('q=%25')).toEqual([]);
    expect(await find('kind=address')).toEqual(['203.0.113.1']);
    expect(await find('limit=1&offset=1')).toEqual(['a_b.example']);
  });

  it('leaves the events and the alerts when a list is deleted', async () => {
    const list = await make();
    await bring(list, '203.0.113.9');
    await ingest(accepted('203.0.113.9'));
    await request(app).delete(`/api/indicators/lists/${list.id}`).expect(204);
    expect(await lists()).toEqual([]);
    const [alert] = await alerts();
    const res = await request(app)
      .get(`/api/alerts/${alert?.id ?? ''}`)
      .expect(200);
    const detail = alertDetailResponseSchema.parse(res.body);
    expect(detail.threats).toEqual([]);
    expect(detail.events[0]?.fields[THREAT_FIELDS.list]).toBe('Bots');
    await ingest(accepted('203.0.113.9', 1, 'db-09'));
    expect(await alerts()).toHaveLength(1);
    expect(await audit('indicators.delete')).toMatchObject([{ target: 'Bots' }]);
  });

  it('says in the page of an address which lists have it', async () => {
    await bring(await make(), '203.0.113.0/24 # Bots of a network');
    await bring(await make({ name: 'Another' }), '203.0.113.9');
    const res = await request(app).get('/api/entities/address/203.0.113.9').expect(200);
    expect(entityDetailSchema.parse(res.body).threats).toMatchObject([
      { value: '203.0.113.9', list: { name: 'Another' } },
      { value: '203.0.113.0/24', list: { name: 'Bots' }, note: 'Bots of a network' },
    ]);
  });

  it('is counted by which of its entries finds the most, also among other lists (S61)', async () => {
    await bring(await make(), '203.0.113.0/24\n198.51.100.7');
    await bring(await make({ name: 'Bots 2' }), '198.51.100.7\n192.0.2.9');
    await ingest(
      ...[1, 2, 3].map((n) => failed(`203.0.113.${n}`, 9 - n)),
      failed('198.51.100.7', 4),
      failed('192.0.2.9', 3),
      failed('81.2.69.1', 2),
    );
    // As the page of the list asks (`eventsOfList` in the dashboard): its name is the whole of
    // what the event says, or one of some with commas between them.
    const most = async (name: string) => {
      const ways = [`"${name}"`, `"${name}, "*`, `*", ${name}"`, `*", ${name}, "*`];
      const { body } = await request(app)
        .get('/api/events/values')
        .query({ q: `threat.feed.name:(${ways.join(' or ')})`, fields: THREAT_FIELDS.value })
        .expect(200);
      return eventValuesSchema.parse(body).fields[0]?.values;
    };
    expect(await most('Bots')).toEqual([
      { value: '203.0.113.0/24', events: 3 },
      { value: '198.51.100.7', events: 1 },
    ]);
    expect(await most('Bots 2')).toEqual([
      { value: '192.0.2.9', events: 1 },
      { value: '198.51.100.7', events: 1 },
    ]);
    expect(await most('Bot')).toEqual([]);
  });

  it('refuses what is not a list', async () => {
    const list = await make();
    const status = async (send: () => request.Test) => {
      const res = await send();
      problemSchema.parse(res.body);
      return res.status;
    };
    const file = (id: string) => request(app).post(`/api/indicators/lists/${id}/file?apply=true`);
    expect(await status(() => file(list.id).send({ text: '203.0.113.9' }))).toBe(415);
    const nobody = '00000000-0000-7000-8000-000000000099';
    expect(await status(() => file(nobody).type('text/plain').send('203.0.113.9'))).toBe(404);
    expect(await status(() => request(app).delete('/api/indicators/lists/x'))).toBe(400);
    const named = (name: string) => () => request(app).post('/api/indicators/lists').send({ name });
    expect(await status(named('bots'))).toBe(409);
    expect(await status(named(' '))).toBe(400);
    expect(await status(named('x'.repeat(101)))).toBe(400);
    // One with nothing in it changes nothing: it is another file, or one that came broken.
    await bring(list, '203.0.113.9');
    expect(await bring(list, '<html>Too many requests</html>')).toMatchObject({ applied: false });
    expect(await lists()).toMatchObject([{ counts: { address: 1 } }]);
  });

  it('is for whoever has signed in', async () => {
    const { app: open, lookBack: other } = createTestApp({ pool: db.pool, signedIn: false });
    await request(open).get('/api/indicators/lists').expect(401);
    await request(open).post('/api/indicators/lists').send({ name: 'x' }).expect(401);
    await other.stop();
  });
});
