/** Hosts, users and addresses in the API (S28, ARCHITECTURE §9). */
import {
  alertDetailResponseSchema,
  alertsPageSchema,
  auditPageSchema,
  entityDetailSchema,
  entityListSchema,
  entitySchema,
  inventoryResultSchema,
  problemSchema,
  MAX_INVENTORY_PROBLEMS,
  type EntityPatchBody,
  type InventoryResult,
} from '@centinela/shared';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { DEV_INGEST_TOKEN } from '../../src/config.js';
import type { Countries } from '../../src/context/countries.js';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const DB_IP = { name: 'DB-IP', url: 'https://db-ip.com', builtAt: null };
/** Everything public is in Peru. */
const countries: Countries = { of: () => 'PE', source: () => DB_IP };

const at = (minutesAgo: number) =>
  new Date(Date.now() - minutesAgo * 60_000).toISOString().replace('Z', '+00:00');
const login = (user: string, ip: string, host = 'db-01') =>
  `${at(30)} ${host} sshd[7]: Accepted publickey for ${user} from ${ip} port 50022 ssh2`;
/** Raises "Sudo attempt by a user not in sudoers", which is medium: 16 points. */
const sudo = (user: string, host = 'db-01') =>
  `${at(20)} ${host} sudo[9]:   ${user} : user NOT in sudoers ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/cat`;
/** Raises "SSH brute force from a single source", of so many points as it has. */
const bruteForce = (ip: string, users: readonly string[], host = 'db-01') =>
  Array.from(
    { length: 12 },
    (_, i) =>
      `${at(10 - i / 60)} ${host} sshd[8]: Failed password for ${users[i % users.length]} from ${ip} port 4000 ssh2`,
  );

describe('entities API', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];

  beforeEach(async () => {
    db = await createTestDatabase();
    ({ app } = createTestApp({ pool: db.pool, countries }));
  });
  afterEach(() => db.cleanup());

  async function ingest(...lines: string[]) {
    const res = await request(app)
      .post('/api/ingest?source=linux_auth&host=db-01')
      .set('Authorization', `Bearer ${DEV_INGEST_TOKEN}`)
      .type('text/plain')
      .send(lines.join('\n'));
    expect(res.status).toBe(200);
  }
  const list = async (query = '') => {
    const res = await request(app).get(`/api/entities${query}`).expect(200);
    return entityListSchema.parse(res.body);
  };
  const detail = async (kind: string, name: string) => {
    const res = await request(app).get(`/api/entities/${kind}/${encodeURIComponent(name)}`);
    expect(res.status).toBe(200);
    return entityDetailSchema.parse(res.body);
  };
  const say = (kind: string, name: string, body: EntityPatchBody) =>
    request(app)
      .patch(`/api/entities/${kind}/${encodeURIComponent(name)}`)
      .send(body);
  const upload = async (text: string, apply: boolean): Promise<InventoryResult> => {
    const res = await request(app).post('/api/inventory').send({ text, apply });
    expect(res.status).toBe(200);
    return inventoryResultSchema.parse(res.body);
  };
  const audit = async (action: string) => {
    const res = await request(app).get(`/api/audit?action=${action}`).expect(200);
    return auditPageSchema.parse(res.body).items;
  };

  it('knows whoever appears in what arrives, and adds up their alerts', async () => {
    await ingest(login('intern', '10.0.0.9'), login('ana', '10.0.0.8'), sudo('intern'));
    const hosts = await list();
    expect(hosts).toMatchObject({ total: 1, atRisk: { host: 1, user: 1, address: 0 }, full: null });
    expect(hosts.items).toMatchObject([
      { kind: 'host', name: 'db-01', points: 16, risk: 'medium', openAlerts: 1, stated: false },
    ]);
    const users = await list('?kind=user&show=all');
    expect(users.items.map(({ name, points }) => [name, points])).toEqual([
      ['intern', 16],
      ['ana', 0],
    ]);

    const { entity, reasons } = await detail('user', 'INTERN');
    expect(entity).toMatchObject({ name: 'intern', points: 16, topRule: reasons[0]?.ruleTitle });
    expect(reasons).toMatchObject([{ level: 'medium', alerts: 1, points: 16 }]);
    // The same ones that are counted, also when the alert writes the name in another way.
    await ingest(sudo('Intern', 'DB-01'));
    const { alerts, entity: again } = await detail('user', 'intern');
    expect(alerts.map(({ host, entities }) => [host, entities.users])).toEqual([
      ['DB-01', ['Intern']],
      ['db-01', ['intern']],
    ]);
    expect(again.openAlerts).toBe(2);
    expect((await detail('host', 'db-01')).alerts).toEqual(alerts);
  });

  it('says in an alert whom it is about, and where its addresses are', async () => {
    await ingest(login('ana', '10.0.0.8'), ...bruteForce('200.48.0.7', ['ana', 'oracle', 'root']));
    await say('host', 'db-01', { importance: 'critical', owner: 'Luis' }).expect(200);
    const page = alertsPageSchema.parse((await request(app).get('/api/alerts')).body);
    const [alert] = page.items;
    const res = await request(app).get(`/api/alerts/${alert?.id}`).expect(200);
    const { about, countries: source } = alertDetailResponseSchema.parse(res.body);
    expect(source).toEqual(DB_IP);
    const summary = about.map(({ kind, name, importance, knownSince, address }) => ({
      kind,
      name,
      importance,
      known: knownSince !== null,
      country: address?.country ?? null,
    }));
    expect(summary).toEqual([
      { kind: 'host', name: 'db-01', importance: 'critical', known: true, country: null },
      { kind: 'user', name: 'ana', importance: 'normal', known: true, country: null },
      // Nobody has seen it get in. And root, which every machine has, is not here.
      { kind: 'user', name: 'oracle', importance: 'normal', known: false, country: null },
      { kind: 'address', name: '200.48.0.7', importance: 'normal', known: false, country: 'PE' },
    ]);
  });

  it('says whose the countries are only where it shows one', async () => {
    await ingest(...bruteForce('200.48.0.7', ['root']), ...bruteForce('10.0.0.3', ['root']));
    expect((await list()).countries).toBeNull();
    expect((await list('?kind=address')).countries).toEqual(DB_IP);
    expect(await detail('address', '200.48.0.7')).toMatchObject({
      entity: { address: { network: 'public', country: 'PE' } },
      countries: DB_IP,
    });
    expect(await detail('address', '10.0.0.3')).toMatchObject({
      entity: { address: { network: 'private', country: null } },
      countries: null,
    });
  });

  it('keeps what an analyst says, with who said it', async () => {
    await ingest(login('ana', '10.0.0.8'), sudo('ana'));
    const res = await say('host', 'DB-01', {
      importance: 'critical',
      owner: '  Luis ',
      note: 'The accounts',
    });
    expect(res.status).toBe(200);
    expect(entitySchema.parse(res.body)).toMatchObject({
      name: 'db-01',
      importance: 'critical',
      owner: 'Luis',
      note: 'The accounts',
      stated: true,
      points: 32,
      risk: 'medium',
    });
    // What is not sent stays, and what is empty is cleared.
    await say('host', 'db-01', { note: '' }).expect(200);
    const { entity } = await detail('host', 'db-01');
    expect(entity).toMatchObject({ importance: 'critical', owner: 'Luis', note: null });
    // The same again is not a change.
    await say('host', 'db-01', { owner: 'Luis' }).expect(200);
    const rows = await audit('entity.update');
    expect(rows.map(({ actor, target, details }) => ({ actor, target, details }))).toEqual([
      { actor: TEST_USERNAME, target: 'db-01', details: { kind: 'host', note: null } },
      {
        actor: TEST_USERNAME,
        target: 'DB-01',
        details: { kind: 'host', importance: 'critical', owner: 'Luis', note: 'The accounts' },
      },
    ]);
  });

  it('takes what is said of a name that has not come yet, and leaves nothing when it is unsaid', async () => {
    await say('host', 'fw-01', { importance: 'high' }).expect(200);
    await say('address', '2001:DB8:0::7', { note: 'The VPN' }).expect(200);
    expect((await list('?show=all')).items).toMatchObject([{ name: 'fw-01', knownSince: null }]);
    expect((await list('?kind=address&show=all')).items).toMatchObject([
      { name: '2001:db8::7', note: 'The VPN' },
    ]);
    await say('host', 'fw-01', { importance: 'normal' }).expect(200);
    expect((await list('?show=all')).total).toBe(0);
    // One that was seen stays, with nothing said of it.
    await ingest(login('ana', '10.0.0.8'));
    await say('user', 'ana', { owner: 'x' }).expect(200);
    await say('user', 'ana', { owner: null }).expect(200);
    expect((await list('?kind=user&show=all')).items).toMatchObject([
      { name: 'ana', stated: false },
    ]);
  });

  it('refuses what cannot be', async () => {
    const wrong = async (res: request.Test) => problemSchema.parse((await res.expect(400)).body);
    await wrong(request(app).get('/api/entities/printer/x'));
    await wrong(request(app).get('/api/entities/address/web-01'));
    await wrong(request(app).get(`/api/entities/host/${'h'.repeat(513)}`));
    await wrong(request(app).get('/api/entities?kind=everything'));
    await wrong(request(app).get('/api/entities?limit=201'));
    await wrong(request(app).get('/api/entities?q=%00'));
    await wrong(say('host', 'db-01', {}));
    await wrong(say('host', 'db-01', { importance: 'urgent' as 'high' }));
    await wrong(say('host', 'db-01', { note: 'x'.repeat(1_001) }));
    await wrong(say('host', 'db-01', { note: 'a\u0000b' }));
    const { errors } = await wrong(say('user', 'root', { importance: 'critical' }));
    expect(errors).toEqual([
      { path: 'name', message: 'every machine has this account: say it of the host' },
    ]);
    expect(await audit('entity.update')).toEqual([]);
  });

  it('takes names with anything in them', async () => {
    const names = ['ANDES\\maría', "o'neil", 'a/b?c#d', '100%', '<img src=x>', '../../etc'];
    for (const name of names) await say('user', name, { note: name }).expect(200);
    const { items } = await list('?kind=user&show=all');
    expect(items.map(({ note }) => note).sort()).toEqual([...names].sort());
    for (const name of names) expect((await detail('user', name)).entity.note).toBe(name);
  });

  describe('the inventory as a file', () => {
    const CSV =
      'kind,name,importance,owner\nhost,DB-01,critical,Luis\nuser,ana,high,\nhost,fw-01,,\n';

    it('says what it would change before it does, and does it all at once', async () => {
      await ingest(login('ana', '10.0.0.8'));
      await say('user', 'ana', { importance: 'high', note: 'stays' }).expect(200);
      const plan = { added: 1, changed: 1, same: 1, wrong: 0, problems: [] };
      expect(await upload(CSV, false)).toEqual({ ...plan, applied: false });
      expect((await detail('host', 'db-01')).entity.stated).toBe(false);

      expect(await upload(CSV, true)).toEqual({ ...plan, applied: true });
      expect((await detail('host', 'db-01')).entity).toMatchObject({
        name: 'db-01',
        importance: 'critical',
        owner: 'Luis',
      });
      expect((await detail('user', 'ana')).entity).toMatchObject({
        importance: 'high',
        note: 'stays',
      });
      expect((await list('?show=all')).items.map(({ name }) => name)).toEqual(['db-01', 'fw-01']);
      expect(await upload(CSV, true)).toMatchObject({ added: 0, changed: 0, same: 3 });
      expect((await audit('entity.import')).map(({ details }) => details)).toEqual([
        { added: 0, changed: 0, rows: 3 },
        { added: 1, changed: 1, rows: 3 },
      ]);
    });

    it('changes nothing while a row is wrong, and names the first ones', async () => {
      const bad = Array.from({ length: 60 }, (_, i) => `printer,p-${i},low,`).join('\n');
      const result = await upload(`${CSV}${bad}\n`, true);
      expect(result).toMatchObject({ added: 3, wrong: 60, applied: false });
      expect(result.problems).toHaveLength(MAX_INVENTORY_PROBLEMS);
      expect(result.problems[0]).toEqual({ line: 5, code: 'kind', value: 'printer' });
      expect((await list('?show=all')).total).toBe(0);
      expect(await audit('entity.import')).toEqual([]);
    });

    it('comes back as it was', async () => {
      await ingest(login('ana', '10.0.0.8'));
      await upload(CSV, true);
      await say('host', 'fw-01', { note: '=1+1\nand "more"' }).expect(200);
      const res = await request(app).get('/api/inventory').expect(200);
      expect(res.headers['content-type']).toBe('text/csv; charset=utf-8');
      expect(res.headers['content-disposition']).toMatch(
        /^attachment; filename="inventory-\d{4}-\d\d-\d\d\.csv"$/,
      );
      expect(await upload(res.text, false)).toMatchObject({ added: 0, changed: 0, same: 3 });
    });

    // An account that somebody made on a Linux and called like those of a computer is in the
    // inventory (S91), and so is its row in the file. Nothing can be said of it yet, and the
    // file that Ámbar had just given was refused whole for that row (whole-version review).
    it('comes back with an account that is called like those of every machine', async () => {
      await ingest(login('ana', '10.0.0.8'), login('support$', '10.0.0.9'));
      await upload(CSV, true);
      const { text } = await request(app).get('/api/inventory').expect(200);
      expect(text).toContain('user,support$,');
      expect(await upload(text, true)).toMatchObject({ wrong: 0, problems: [], applied: true });
      // Saying something of it is still refused, in the file as in its page.
      const said = text.replace('user,support$,normal,', 'user,support$,high,');
      expect(await upload(said, true)).toMatchObject({
        problems: [{ code: 'shared', value: 'support$' }],
        applied: false,
      });
    });

    it('can be long, and not longer than its limit', async () => {
      const rows = Array.from({ length: 20_001 }, (_, i) => `pc-${i},high,${'n'.repeat(60)}`);
      const many = (count: number) => `host,importance,note\n${rows.slice(0, count).join('\n')}\n`;
      expect(await upload(many(20_000), true)).toMatchObject({ added: 20_000, applied: true });
      expect((await list('?show=all&limit=1')).total).toBe(20_000);
      const res = await request(app)
        .post('/api/inventory')
        .send({ text: 'host\npc-x\n', apply: true });
      expect(res.status).toBe(409);
      expect((await list('?show=all&limit=1')).total).toBe(20_000);
      const text = 'x'.repeat(2_000_001);
      await request(app).post('/api/inventory').send({ text, apply: false }).expect(400);
    });
  });

  it('is for whoever is signed in', async () => {
    const outside = createTestApp({ pool: db.pool, signedIn: false }).app;
    for (const path of ['/api/entities', '/api/entities/host/db-01', '/api/inventory']) {
      await request(outside).get(path).expect(401);
    }
    await request(outside)
      .post('/api/inventory')
      .send({ text: 'host\nx', apply: true })
      .expect(401);
    await request(outside).patch('/api/entities/host/x').send({ note: 'x' }).expect(401);
  });
});
