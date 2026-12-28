/**
 * The devices that send syslog (S65, ARCHITECTURE §8.25): adding and taking one out, what the
 * collector of the installation is told, and what it may send with its token.
 */
import {
  DEFAULT_SILENT_AFTER_SECONDS,
  MAX_DEVICES,
  MAX_REFUSED,
  auditPageSchema,
  collectorDevicesSchema,
  deviceListSchema,
  deviceSchema,
  eventsPageSchema,
  hostListSchema,
  hostRetiredSchema,
  ingestSummarySchema,
  problemSchema,
} from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const SYSLOG_TOKEN = 'collector-token-of-the-tests-0123456789abcdef';
const FIREWALL = {
  name: 'FW-01',
  address: '10.20.0.1',
  kind: 'fortigate',
  timezone: 'America/Lima',
} as const;

/** What a FortiGate writes when somebody mistypes in the VPN, as the collector passes it on. */
const envelope = (devname: string, more: Record<string, unknown> = {}) =>
  JSON.stringify({
    message:
      `<185>date=2026-12-26 time=09:00:01 devname="${devname}" devid="FGT60FTK00000001" ` +
      `eventtime=${Date.now()}000000 tz="-0500" logid="0101039426" type="event" subtype="vpn" ` +
      'action="ssl-login-fail" remip=203.0.113.77 user="ana" reason="sslvpn_login_permission_denied"',
    transport: 'tcp',
    peer: '10.20.0.1',
    received: new Date().toISOString(),
    hosts: [devname.toLowerCase()],
    ...more,
  });

describe('the devices that send syslog', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];

  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());
  beforeEach(async () => {
    await db.pool.query('TRUNCATE events, devices, hosts, ingest_streams, audit_log CASCADE');
    // A server remembers which streams it has written down.
    ({ app } = createTestApp({ pool: db.pool, env: { SYSLOG_TOKEN, SYSLOG_PORT: '1514' } }));
  });

  const add = (body: Record<string, unknown> = {}) =>
    request(app)
      .post('/api/devices')
      .send({ ...FIREWALL, ...body });
  const list = async () =>
    deviceListSchema.parse((await request(app).get('/api/devices').expect(200)).body);
  /** What the collector asks, and whom else it heard. */
  const ask = (refused: unknown = [], to = app) =>
    request(to)
      .post('/api/collector/devices')
      .set('Authorization', `Bearer ${SYSLOG_TOKEN}`)
      .send({ refused });
  const send = (source: string, host: string, ...lines: string[]) =>
    request(app)
      .post(`/api/ingest?source=${source}&host=${host}&ack=stored`)
      .set('Authorization', `Bearer ${SYSLOG_TOKEN}`)
      .set('Content-Type', 'application/x-ndjson')
      .send(lines.join('\n'));

  describe('adding one', () => {
    it('leaves it in the list, with a host that waits for it and an entry in the audit log', async () => {
      const device = deviceSchema.parse((await add().expect(201)).body);
      expect(device).toMatchObject({ ...FIREWALL, createdBy: TEST_USERNAME });
      expect((await list()).items).toEqual([device]);
      const hosts = hostListSchema.parse((await request(app).get('/api/hosts')).body).items;
      expect(hosts).toMatchObject([{ name: 'FW-01', status: 'waiting', declared: true }]);
      const audit = auditPageSchema.parse((await request(app).get('/api/audit')).body);
      expect(audit.items[0]).toMatchObject({
        actor: TEST_USERNAME,
        action: 'device.create',
        target: 'FW-01',
        details: { address: '10.20.0.1', kind: 'fortigate', timezone: 'America/Lima' },
      });
    });

    it('is not done twice for a name, however it is written, nor for an address', async () => {
      await add().expect(201);
      const name = problemSchema.parse((await add({ name: 'fw-01', address: '10.20.0.2' })).body);
      expect(name).toMatchObject({ status: 409, errors: [{ path: 'name' }] });
      const address = problemSchema.parse((await add({ name: 'fw-02' })).body);
      expect(address).toMatchObject({
        status: 409,
        detail: 'FW-01 sends from this address',
        errors: [{ path: 'address' }],
      });
      // The same address, written in another way.
      await add({ name: 'fw-06', address: '2001:db8::7' }).expect(201);
      await add({ name: 'fw-07', address: '2001:0db8:0:0:0:0:0:7' }).expect(409);
      await add({ name: 'fw-08', address: '::ffff:10.20.0.1' }).expect(409);
      expect((await list()).items.map((one) => one.address)).toEqual(['10.20.0.1', '2001:db8::7']);
    });

    it('takes the IPv6 way of writing an IPv4 address for that address, in letters too (review)', async () => {
      // 10.20.0.1 is 0a14:0001. The collector gets its messages as coming from 10.20.0.1, so a
      // second device with it would take what the first one sends, and the first would go silent.
      await add().expect(201);
      for (const address of ['::ffff:a14:1', '0:0:0:0:0:FFFF:0A14:0001', '::ffff:0a14:1']) {
        const taken = problemSchema.parse((await add({ name: 'fw-09', address })).body);
        expect(taken).toMatchObject({ status: 409, detail: 'FW-01 sends from this address' });
      }
      // Alone, it is the IPv4 address that it stands for: nobody listens to IPv6 for it.
      const other = deviceSchema.parse(
        (await add({ name: 'fw-10', address: '::FFFF:a14:b' }).expect(201)).body,
      );
      expect(other.address).toBe('10.20.0.11');
      await request(app).patch('/api/devices/fw-10').send({ address: '::ffff:a14:1' }).expect(409);
      // An address of IPv6 that only looks like it stays what it is.
      const real = deviceSchema.parse(
        (await add({ name: 'fw-11', address: '::fffe:a14:1' }).expect(201)).body,
      );
      expect(real.address).toBe('::fffe:a14:1');
      // And the address of nobody is not somebody's for being written so.
      await add({ name: 'fw-12', address: '::ffff:0:0' }).expect(400);
    });

    it.each([
      ['a network', { address: '10.20.0.0/24' }],
      ['a name for an address', { address: 'fw.example' }],
      ['the address of nobody', { address: '0.0.0.0' }],
      ['the address of everybody', { address: '255.255.255.255' }],
      ['one of many at once', { address: '239.1.2.3' }],
      ['one of many at once in IPv6', { address: 'ff02::1' }],
      ['a name with spaces', { name: 'fw 01' }],
      ['a kind that there is not', { kind: 'toaster' }],
      ['a time zone that there is not', { timezone: 'Lima' }],
      ['something else', { hosts: ['*'] }],
    ])('is refused with %s', async (_what, body) => {
      await add(body).expect(400);
      expect((await list()).items).toEqual([]);
    });

    it('is for administrators', async () => {
      const { app: open } = createTestApp({ pool: db.pool, signedIn: false });
      await request(open).post('/api/devices').send(FIREWALL).expect(401);
      await request(open).get('/api/devices').expect(401);
    });

    it('has an end', async () => {
      await db.pool.query(
        `INSERT INTO devices (name, address, kind, timezone, created_by)
         SELECT 'sw-' || n, '10.30.0.0'::inet + n, 'other', 'UTC', 'ana' FROM generate_series(1, $1) n`,
        [MAX_DEVICES],
      );
      await add().expect(409);
    });
  });

  describe('the collector', () => {
    it('is told from whom to take messages, and nobody else is', async () => {
      await add().expect(201);
      await add({ name: 'sw-01', address: '10.20.0.3', kind: 'other', timezone: 'UTC' }).expect(
        201,
      );
      const { items } = collectorDevicesSchema.parse((await ask().expect(200)).body);
      expect(items).toEqual([
        { ...FIREWALL },
        { name: 'sw-01', address: '10.20.0.3', kind: 'other', timezone: 'UTC' },
      ]);
      await request(app).post('/api/collector/devices').send({ refused: [] }).expect(401);
      await request(app)
        .post('/api/collector/devices')
        .set('Authorization', 'Bearer another-token-of-somebody-else')
        .send({ refused: [] })
        .expect(401);
    });

    it('says who else sends something, until it is a device', async () => {
      await add().expect(201);
      const seen = [
        { address: '10.20.0.99', lastSeenAt: '2026-12-26T14:01:00.000Z' },
        { address: '2001:db8::9', lastSeenAt: '2026-12-26T14:00:00.000Z' },
      ];
      await ask(seen).expect(200);
      expect((await list()).collector.refused).toEqual(seen);
      await request(app).patch('/api/devices/FW-01').send({ address: '10.20.0.99' }).expect(200);
      expect((await list()).collector.refused).toEqual(seen.slice(1));
      await ask([]).expect(200);
      expect((await list()).collector.refused).toEqual([]);
    });

    it('says which one it cannot listen to, and what is of Docker', async () => {
      await add().expect(201);
      const docker = {
        address: '172.18.0.1',
        lastSeenAt: '2026-12-28T06:00:00.000Z',
        docker: true,
      };
      const told = (body: object) =>
        request(app)
          .post('/api/collector/devices')
          .set('Authorization', `Bearer ${SYSLOG_TOKEN}`)
          .send(body);
      // The second one was taken out since it asked.
      await told({ refused: [docker], unheard: ['FW-01', 'gone-01'] }).expect(200);
      expect((await list()).collector).toMatchObject({ refused: [docker], unheard: ['FW-01'] });
      await told({ refused: [], unheard: ['<b>x</b>'] }).expect(400);
      // One of before does not say it.
      await told({ refused: [] }).expect(200);
      expect((await list()).collector.unheard).toEqual([]);
    });

    it.each([
      [
        'something that is no address',
        [{ address: '<b>x</b>', lastSeenAt: '2026-12-26T14:01:00Z' }],
      ],
      ['no time', [{ address: '10.20.0.99' }]],
      [
        'more than there is room for',
        Array.from({ length: MAX_REFUSED + 1 }, (_, i) => ({
          address: `10.20.0.${i}`,
          lastSeenAt: '2026-12-26T14:01:00.000Z',
        })),
      ],
    ])('is not listened to with %s', async (_what, refused) => {
      await ask(refused).expect(400);
      expect((await list()).collector).toMatchObject({ lastSeenAt: null, refused: [] });
    });

    it('is known to be there by what it asks', async () => {
      const { app: started } = createTestApp({ pool: db.pool, env: { SYSLOG_TOKEN } });
      const said = async () =>
        deviceListSchema.parse((await request(started).get('/api/devices')).body).collector;
      expect(await said()).toEqual({
        on: true,
        working: false,
        lastSeenAt: null,
        port: 514,
        refused: [],
        unheard: [],
      });
      await ask([], started).expect(200);
      const { working, lastSeenAt } = await said();
      expect(working).toBe(true);
      expect(Date.parse(lastSeenAt ?? '')).toBeGreaterThan(Date.now() - 60_000);
      expect((await list()).collector.port).toBe(1514);
    });

    it('is nobody in an installation without one', async () => {
      const { app: without } = createTestApp({ pool: db.pool });
      const { collector } = deviceListSchema.parse(
        (await request(without).get('/api/devices')).body,
      );
      expect(collector).toMatchObject({ on: false, working: false, lastSeenAt: null });
      await ask([], without).expect(401);
      await request(without)
        .post('/api/ingest?source=syslog&host=FW-01')
        .set('Authorization', `Bearer ${SYSLOG_TOKEN}`)
        .set('Content-Type', 'text/plain')
        .send('x')
        .expect(401);
    });
  });

  describe('what the collector sends', () => {
    it('is of the devices that there are, each with what it is', async () => {
      await add().expect(201);
      const sent = ingestSummarySchema.parse(
        (await send('fortigate', 'FW-01', envelope('FW-01')).expect(200)).body,
      );
      expect(sent).toMatchObject({ accepted: 1, rejected: 0 });
      const { rows } = await db.pool.query<{ kind: string; host: string; token_id: null }>(
        'SELECT kind, host, token_id FROM ingest_streams',
      );
      expect(rows).toEqual([{ kind: 'collector', host: 'FW-01', token_id: null }]);
      const [host] = hostListSchema.parse((await request(app).get('/api/hosts')).body).items;
      expect(host).toMatchObject({ name: 'FW-01', status: 'ok', eventsLast24h: 1 });
    });

    it('is of no other host, whatever the messages say, nor of a source that is not syslog', async () => {
      await add().expect(201);
      await send('fortigate', 'dc-01', envelope('dc-01')).expect(403);
      await send('windows_event', 'FW-01', '{}').expect(403);
      // The firewall says that it is another machine, and the collector lets it.
      for (const more of [{ hosts: ['*'] }, { host: 'dc-01' }]) {
        const lied = ingestSummarySchema.parse(
          (await send('fortigate', 'FW-01', envelope('dc-01', more)).expect(200)).body,
        );
        expect(lied).toMatchObject({ accepted: 0, rejected: 1 });
      }
    });

    it('is of the device, whatever it calls itself', async () => {
      await add({ name: 'firewall.lima' }).expect(201);
      await send('fortigate', 'firewall.lima', envelope('FW-01', { host: 'firewall.lima' })).expect(
        200,
      );
      const [event] = eventsPageSchema.parse((await request(app).get('/api/events')).body).items;
      expect(event).toMatchObject({
        host: 'firewall.lima',
        fields: { 'observer.name': 'FW-01' },
      });
    });

    it('is of nobody when there are no devices', async () => {
      await send('syslog', 'FW-01', envelope('FW-01')).expect(403);
      await send('syslog', '', envelope('FW-01')).expect(400);
    });
  });

  describe('changing one', () => {
    const change = (body: Record<string, unknown>, name = 'FW-01') =>
      request(app).patch(`/api/devices/${name}`).send(body);

    it('moves it to another address, and says so in the audit log', async () => {
      await add().expect(201);
      const changed = deviceSchema.parse(
        (await change({ address: '10.20.0.9', kind: 'other' }).expect(200)).body,
      );
      expect(changed).toMatchObject({ ...FIREWALL, address: '10.20.0.9', kind: 'other' });
      expect((await list()).items).toEqual([changed]);
      const audit = auditPageSchema.parse((await request(app).get('/api/audit')).body);
      expect(audit.items[0]).toMatchObject({
        action: 'device.update',
        target: 'FW-01',
        details: { address: '10.20.0.9', kind: 'other' },
      });
      // Its own address is no address of another.
      await change({ address: '10.20.0.9', timezone: 'UTC' }).expect(200);
    });

    it('does not take the address of another, nor what is no change', async () => {
      await add().expect(201);
      await add({ name: 'sw-01', address: '10.20.0.3' }).expect(201);
      const taken = problemSchema.parse((await change({ address: '10.20.0.3' })).body);
      expect(taken).toMatchObject({ status: 409, detail: 'sw-01 sends from this address' });
      await change({}).expect(400);
      await change({ name: 'fw-09' }).expect(400);
      await change({ address: 'fw.example' }).expect(400);
      await change({ kind: 'other' }, 'fw-404').expect(404);
      expect((await list()).items[0]).toMatchObject(FIREWALL);
    });
  });

  describe('taking one out', () => {
    it('leaves nothing of one that never sent', async () => {
      await add().expect(201);
      await request(app).delete('/api/devices/FW-01').expect(204);
      expect((await list()).items).toEqual([]);
      expect((await request(app).get('/api/hosts')).body).toEqual({ items: [] });
      await request(app).delete('/api/devices/FW-01').expect(404);
      const audit = auditPageSchema.parse((await request(app).get('/api/audit')).body);
      expect(audit.items[0]).toMatchObject({ action: 'device.delete', target: 'FW-01' });
    });

    it('is done from the page of the hosts too, while it has sent nothing', async () => {
      await add().expect(201);
      await request(app).delete('/api/hosts/FW-01').expect(204);
      expect((await list()).items).toEqual([]);
      const audit = auditPageSchema.parse((await request(app).get('/api/audit')).body);
      expect(audit.items.slice(0, 2).map(({ action }) => action)).toEqual([
        'device.delete',
        'host.delete',
      ]);
      await add().expect(201);
      await send('fortigate', 'FW-01', envelope('FW-01')).expect(200);
      await request(app).delete('/api/hosts/FW-01').expect(409);
      expect((await list()).items).toHaveLength(1);
    });

    it('keeps what it sent, takes no more of it, and does not say that it is silent', async () => {
      await add().expect(201);
      await send('fortigate', 'FW-01', envelope('FW-01')).expect(200);
      await request(app).delete('/api/devices/FW-01').expect(204);
      await send('fortigate', 'FW-01', envelope('FW-01')).expect(403);
      const [host] = hostListSchema.parse((await request(app).get('/api/hosts')).body).items;
      expect(host).toMatchObject({ name: 'FW-01', status: 'retired', eventsLast24h: 1 });
      // When it comes back, somebody is told when it stops.
      await add().expect(201);
      const [back] = hostListSchema.parse((await request(app).get('/api/hosts')).body).items;
      expect(back).toMatchObject({
        status: 'waiting',
        silentAfterSeconds: DEFAULT_SILENT_AFTER_SECONDS,
      });
    });

    it('does not retire one that sends with Fluent Bit now (S67)', async () => {
      await add().expect(201);
      await send('fortigate', 'FW-01', envelope('FW-01')).expect(200);
      await db.pool.query(
        `INSERT INTO ingest_streams (id, kind, source, host)
         VALUES (gen_random_uuid(), 'token', 'journald', 'FW-01')`,
      );
      await request(app).delete('/api/devices/FW-01').expect(204);
      const [host] = hostListSchema.parse((await request(app).get('/api/hosts')).body).items;
      expect(host).toMatchObject({ status: 'ok', retiredAt: null });
    });

    it('goes with its host when somebody retires it (S67)', async () => {
      await add().expect(201);
      await send('fortigate', 'FW-01', envelope('FW-01')).expect(200);
      const retired = hostRetiredSchema.parse(
        (await request(app).post('/api/hosts/FW-01/retire').expect(200)).body,
      );
      expect(retired).toMatchObject({ host: { status: 'retired' }, stillAllowed: [] });
      expect((await list()).items).toEqual([]);
      await send('fortigate', 'FW-01', envelope('FW-01')).expect(403);
    });
  });

  it('each device has its own limits, and one that writes without end does not use those of another', async () => {
    const { app: small } = createTestApp({
      pool: db.pool,
      env: { SYSLOG_TOKEN, RATE_LIMIT_INGEST_PER_MINUTE: '2' },
    });
    await add().expect(201);
    await add({ name: 'sw-01', address: '10.20.0.3', kind: 'other' }).expect(201);
    const one = (host: string) =>
      request(small)
        .post(`/api/ingest?source=syslog&host=${host}&ack=stored`)
        .set('Authorization', `Bearer ${SYSLOG_TOKEN}`)
        .set('Content-Type', 'application/x-ndjson')
        .send(JSON.stringify({ message: `<13>1 - ${host} - - - - hello`, transport: 'udp' }));
    await one('FW-01').expect(200);
    await one('fw-01').expect(200);
    await one('FW-01').expect(429);
    await one('sw-01').expect(200);
  });
});
