/**
 * PLAN S65 acceptance: somebody adds a firewall in the dashboard, and nothing else is written
 * anywhere. The collector of the installation learns of it, takes its messages, and whoever tries
 * accounts in its VPN raises an alert. Before it was added, and after it is taken out, nobody
 * listens to it.
 */
import { mkdtempSync, rmSync } from 'node:fs';
import { createSocket } from 'node:dgram';
import type { Server } from 'node:http';
import { connect, type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createManagedCollector, type ManagedCollector } from '@centinela/collector';
import { deviceListSchema, hostListSchema } from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, expect, it } from 'vitest';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const SYSLOG_TOKEN = 'collector-token-of-the-tests-0123456789abcdef';

let db: TestDatabase;
let app: ReturnType<typeof createTestApp>['app'];
let server: Server;
let spool: string;
let collector: ManagedCollector;

beforeAll(async () => {
  db = await createTestDatabase();
  ({ app } = createTestApp({
    pool: db.pool,
    env: { SYSLOG_TOKEN },
    pipeline: { reorder: { windowMs: 0, idleMs: 100 } },
  }));
  server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', () => resolve()));
  spool = mkdtempSync(join(tmpdir(), 'devices-e2e-'));
  collector = createManagedCollector({
    server: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    token: SYSLOG_TOKEN,
    spool,
    port: 0,
    askEveryMs: 3_600_000,
  });
  await collector.start();
});
afterAll(async () => {
  await collector.stop();
  await new Promise<void>((resolve) => server.close(() => resolve()));
  rmSync(spool, { recursive: true, force: true });
  await db.cleanup();
});

/** What a FortiGate writes when somebody does not get into its VPN, some seconds ago. */
function failure(user: string, ago: number): string {
  const at = Date.now() - ago * 1000;
  const line =
    `<185>date=2026-12-26 time=09:00:00 devname="FW-01" devid="FGT60FTK00000001" ` +
    `eventtime=${at}000000 tz="-0500" logid="0101039426" type="event" subtype="vpn" level="alert" ` +
    'vd="root" logdesc="SSL VPN login fail" action="ssl-login-fail" tunneltype="ssl-web" ' +
    `tunnelid=0 remip=203.0.113.77 user="${user}" group="N/A" ` +
    'reason="sslvpn_login_permission_denied" msg="SSL user failed to logged in"';
  // As `set mode reliable` sends it: the length first (RFC 6587).
  return `${Buffer.byteLength(line)} ${line}`;
}

async function until(check: () => Promise<boolean>, what: string): Promise<void> {
  const started = Date.now();
  while (!(await check())) {
    if (Date.now() - started > 15_000) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

it('a firewall that is added in the dashboard is seen, and one that is taken out is not', async () => {
  expect(collector.running()).toBeUndefined();
  await request(app)
    .post('/api/devices')
    .send({ name: 'FW-01', address: '127.0.0.1', kind: 'fortigate', timezone: 'America/Lima' })
    .expect(201);
  await collector.ask();
  const said = deviceListSchema.parse((await request(app).get('/api/devices')).body);
  expect(said.collector.lastSeenAt).not.toBeNull();

  const port = collector.running()?.listeners()[0]?.port ?? 0;
  const socket = connect({ port, host: '127.0.0.1' });
  await new Promise<void>((resolve) => socket.once('connect', () => resolve()));
  ['admin', 'test', 'ventas', 'soporte', 'ana.torres'].forEach((user, i) => {
    socket.write(failure(user, 300 - i * 30));
  });
  const titles = async () => {
    const { rows } = await db.pool.query<{ rule_title: string; host: string }>(
      'SELECT rule_title, host FROM alerts',
    );
    return rows;
  };
  await until(async () => (await titles()).length > 0, 'the alert');
  expect(await titles()).toEqual([
    { rule_title: 'VPN accounts tried from a single source', host: 'FW-01' },
  ]);
  const [host] = hostListSchema.parse((await request(app).get('/api/hosts')).body).items;
  expect(host).toMatchObject({ name: 'FW-01', status: 'ok', sources: ['fortigate'] });

  await request(app).delete('/api/devices/FW-01').expect(204);
  await collector.ask();
  expect(collector.running()).toBeUndefined();
  socket.destroy();
});

it('a MikroTik is seen as it comes, without a priority, a time nor a name (S66)', async () => {
  await db.pool.query('TRUNCATE alerts, events CASCADE');
  await request(app)
    .post('/api/devices')
    .send({ name: 'rb-01', address: '127.0.0.1', kind: 'mikrotik', timezone: 'America/Lima' })
    .expect(201);
  await collector.ask();
  const port = collector
    .running()
    ?.listeners()
    .find(({ protocol }) => protocol === 'udp')?.port;
  const socket = createSocket('udp4');
  for (const line of [
    'system,error,critical login failure for user -2 from 203.0.113.77 via ssh',
    'system,info user ops added by ssh:-2@203.0.113.77 (/user add name=ops group=full)',
  ]) {
    await new Promise<void>((resolve, reject) =>
      socket.send(line, port ?? 0, '127.0.0.1', (err) => (err ? reject(err) : resolve())),
    );
  }
  socket.close();
  const alerts = async () => {
    const { rows } = await db.pool.query<{ rule_title: string; host: string }>(
      'SELECT rule_title, host FROM alerts ORDER BY rule_title',
    );
    return rows;
  };
  await until(async () => (await alerts()).length >= 3, 'the alerts');
  expect(await alerts()).toEqual([
    { rule_title: 'Account added on a MikroTik', host: 'rb-01' },
    { rule_title: 'MikroTik taken over without a password', host: 'rb-01' },
    { rule_title: 'Try to skip the SSH sign-in of a MikroTik', host: 'rb-01' },
  ]);
  const { items } = hostListSchema.parse((await request(app).get('/api/hosts')).body);
  expect(items.find(({ name }) => name === 'rb-01')).toMatchObject({
    status: 'ok',
    sources: ['mikrotik'],
  });
  await request(app).delete('/api/devices/rb-01').expect(204);
  await collector.ask();
});
