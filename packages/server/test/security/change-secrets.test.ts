/**
 * Another SESSION_SECRET or CONNECTOR_SECRET_KEY without losing what the one before it sealed
 * (S41): the codes of the apps, what the notifications and the actions send with, the credentials
 * of the connectors and the chain of what was done.
 */
import {
  actionCreatedSchema,
  apiKeyCreatedSchema,
  connectorSummarySchema,
  destinationCreatedSchema,
  secondFactorDraftSchema,
} from '@centinela/shared';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { recordAudit } from '../../src/auth/audit.js';
import { withTransaction } from '../../src/db/sql.js';
import { sealRecordsOf } from '../../src/records/links.js';
import { changeSecrets } from '../../src/security/change-secrets.js';
import { createTestApp } from '../helpers/app.js';
import {
  TEST_PASSWORD,
  TEST_PASSWORD_HASH,
  createSignedInSession,
  createTestAccount,
} from '../helpers/auth.js';
import { appCode } from '../helpers/authenticator.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const BEFORE = 'the-session-secret-that-somebody-saw';
const AFTER = 'the-session-secret-that-nobody-has-seen';
const connectorKey = (word: string) => Buffer.alloc(32, word).toString('base64');
const log = { info: vi.fn(), warn: vi.fn() };

let db: TestDatabase;
beforeEach(async () => {
  db = await createTestDatabase();
});
afterEach(async () => {
  vi.clearAllMocks();
  await db.cleanup();
});

const ambar = (env: Record<string, string>) => createTestApp({ pool: db.pool, env });
const old = () => ambar({ SESSION_SECRET: BEFORE, CONNECTOR_SECRET_KEY: connectorKey('before') });
const CHANGED = {
  SESSION_SECRET: AFTER,
  SESSION_SECRET_PREVIOUS: BEFORE,
  CONNECTOR_SECRET_KEY: connectorKey('after'),
  CONNECTOR_SECRET_KEY_PREVIOUS: connectorKey('before'),
};
const change = () => {
  const { deps } = ambar(CHANGED);
  return changeSecrets(db.pool, deps.config, log);
};
/** As it is once the old ones are out of the configuration. */
const current = () => ambar({ SESSION_SECRET: AFTER, CONNECTOR_SECRET_KEY: connectorKey('after') });
const write = (actor: string) =>
  withTransaction(db.pool, (client) =>
    recordAudit(client, { actor, origin: null, action: 'rule.update' }),
  );

/** One of each thing that is sealed, and whether it can be opened. */
async function fill() {
  const { app, deps } = old();
  const url = 'https://hooks.example.org/ambar';
  const destination = destinationCreatedSchema.parse(
    (
      await request(app)
        .post('/api/destinations')
        .send({
          name: 'The office',
          kind: 'webhook',
          settings: {},
          credentials: { url },
          language: 'es',
          rules: { level: 'high', hours: null, cases: false, summaryAt: null, timeZone: 'UTC' },
          dashboardUrl: null,
        })
        .expect(201)
    ).body,
  ).destination.id;
  const action = actionCreatedSchema.parse(
    (
      await request(app)
        .post('/api/actions')
        .send({
          name: 'Block an address',
          description: 'For a day.',
          target: 'address',
          approvers: 'other',
          credentials: { url },
        })
        .expect(201)
    ).body,
  ).action.id;
  const connector = connectorSummarySchema.parse(
    (
      await request(app)
        .post('/api/connectors')
        .send({
          kind: 'm365',
          name: 'm365-andes',
          settings: {
            tenantId: 'aaaaaaaa-1111-4111-8111-111111111111',
            clientId: 'bbbbbbbb-2222-4222-8222-222222222222',
            contentTypes: ['Audit.Exchange'],
            domains: ['andes.example'],
          },
          credentials: { clientSecret: 'a-client-secret' },
        })
        .expect(201)
    ).body,
  ).id;
  const username = 'ana';
  await createTestAccount(db.pool, { username, role: 'analyst' });
  const { headers } = await createSignedInSession(deps.config, db.pool, username);
  const asked = await request(app)
    .post('/api/auth/second-factor/draft')
    .set(headers)
    .send({ password: TEST_PASSWORD })
    .expect(200);
  const { draft, secret } = secondFactorDraftSchema.parse(asked.body);
  const code = appCode(secret, -1);
  await request(app).post('/api/auth/second-factor').set(headers).send({ draft, code }).expect(200);

  const failure = async (on: typeof app, path: string) =>
    ((await request(on).post(`/api/${path}/test`).expect(200)).body as { error: { code: string } })
      .error.code;
  /** What each of them says when it is tried. No test has a network, so one that opens fails there. */
  return async (on: typeof app) => ({
    destination: await failure(on, `destinations/${destination}`),
    action: await failure(on, `actions/${action}`),
    connector: await failure(on, `connectors/${connector}`),
    signIn: (
      await request(on)
        .post('/api/auth/login')
        .send({ username, password: TEST_PASSWORD, code: appCode(secret) })
    ).status,
  });
}
const OPENS = {
  destination: 'unreachable',
  action: 'unreachable',
  connector: 'unavailable',
  signIn: 200,
};

describe('changing the secrets', () => {
  it('goes on opening all that was sealed, without the old ones', async () => {
    const tryAll = await fill();
    // This is what happened before: nothing could be opened, and it had to be written again.
    const lost = await tryAll(current().app);
    expect(lost).toMatchObject({ destination: 'unreadable', action: 'unreadable', signIn: 401 });
    expect(lost.connector).not.toBe(OPENS.connector);

    await change();
    const { app, deps } = current();
    expect(await tryAll(app)).toEqual(OPENS);
    expect(await deps.records.look()).toMatchObject({ total: 0 });
    const { rows } = await db.pool.query(
      `SELECT actor, details FROM audit_log WHERE action = 'secret.change' ORDER BY seq`,
    );
    expect(rows).toEqual([
      { actor: null, details: { name: 'SESSION_SECRET', secrets: 3, unreadable: 0 } },
      { actor: null, details: { name: 'CONNECTOR_SECRET_KEY', secrets: 1, unreadable: 0 } },
    ]);
  });

  it('goes on taking the keys of the account of the configuration, whose password is the same', async () => {
    // What says in the database that its password is the one of last time is made with the
    // secret: with another secret it looked like another password, which ends its keys, its
    // passkeys and with whom of the provider it opens. Those of the other accounts went on.
    const made = await request(old().app)
      .post('/api/auth/keys')
      .send({ password: TEST_PASSWORD, name: 'A program', role: 'viewer', days: 30 })
      .expect(201);
    const { secret } = apiKeyCreatedSchema.parse(made.body);
    const asks = async (on: ReturnType<typeof ambar>['app']) =>
      (await request(on).get('/api/status').set('Authorization', `Bearer ${secret}`)).status;
    expect(await asks(old().app)).toBe(200);
    await change();
    expect(await asks(ambar(CHANGED).app)).toBe(200);
    expect(await asks(current().app)).toBe(200);
    // Another password in the configuration still ends them.
    const other = { ...CHANGED, ADMIN_PASSWORD_HASH: `${TEST_PASSWORD_HASH}x` };
    expect(await asks(ambar(other).app)).toBe(401);
  });

  it('does it once, however many times the server starts with the old ones there', async () => {
    const tryAll = await fill();
    await change();
    await write('luis');
    await change();
    await change();
    const { app, deps } = current();
    expect(await tryAll(app)).toEqual(OPENS);
    expect(await deps.records.look()).toMatchObject({ total: 0 });
    const { rowCount } = await db.pool.query(
      `SELECT FROM audit_log WHERE action = 'secret.change'`,
    );
    expect(rowCount).toBe(2);
    // A start with nothing to seal says that the old one is there only for somebody else.
    const said = log.warn.mock.calls.map(([details, words]: unknown[]) => [details, words]);
    const nothing = expect.stringContaining('nothing needs it') as string;
    expect(said).toEqual(
      ['SESSION_SECRET', 'CONNECTOR_SECRET_KEY', 'SESSION_SECRET', 'CONNECTOR_SECRET_KEY'].map(
        (name) => [{ sealed: 0, unreadable: 0, links: 0, remove: `${name}_PREVIOUS` }, nothing],
      ),
    );
  });

  it('leaves alone what neither of the two can open, and says how much it is', async () => {
    await fill();
    sealRecordsOf(db.pool, AFTER);
    await db.pool.query(`UPDATE destinations SET credentials = decode(repeat('01', 40), 'hex')`);
    await change();
    expect(log.warn).toHaveBeenCalledWith(
      expect.objectContaining({ sealed: 2, unreadable: 1 }),
      expect.any(String),
    );
  });

  it('repairs the chain when somebody changed the secret and gave the old one later', async () => {
    sealRecordsOf(db.pool, BEFORE);
    for (let i = 0; i < 12; i += 1) await write(`before-${i}`);
    sealRecordsOf(db.pool, AFTER);
    await write('after');
    const look = () => current().deps.records.look();
    expect(await look()).toMatchObject({ total: 12, otherSecret: true });
    await change();
    expect(await look()).toMatchObject({ entries: 14, total: 0 });
  });

  it('does not make good what somebody had changed', async () => {
    sealRecordsOf(db.pool, BEFORE);
    for (const actor of ['ana', 'luis', 'eva', 'raul', 'sol']) await write(actor);
    await db.pool.query(`UPDATE audit_log SET actor = 'nobody' WHERE actor = 'luis'`);
    await db.pool.query(`DELETE FROM audit_log WHERE actor = 'raul'`);
    await change();
    const { found } = await current().deps.records.look();
    expect(found).toMatchObject([
      { what: 'changed', entry: { by: 'nobody' } },
      { what: 'missing', entries: 1 },
    ]);
  });

  it('waits for the database, and says so once', async () => {
    const { deps } = ambar(CHANGED);
    let tries = 0;
    const pool = Object.create(db.pool) as typeof db.pool;
    pool.connect = (() => {
      tries += 1;
      if (tries > 3) return db.pool.connect();
      return Promise.reject(Object.assign(new Error('no'), { code: 'ECONNREFUSED' }));
    }) as typeof pool.connect;
    sealRecordsOf(pool, AFTER);
    await changeSecrets(pool, deps.config, log, 1);
    expect(tries).toBeGreaterThan(3);
    const waited = log.warn.mock.calls.filter(([, words]: unknown[]) =>
      /waiting/.test(String(words)),
    );
    expect(waited).toHaveLength(1);
    // What is wrong with something else is not waited for.
    await db.pool.query('DROP TABLE actions CASCADE');
    await expect(changeSecrets(pool, deps.config, log, 1)).rejects.toThrow('actions');
  });

  it('does nothing when no secret changes', async () => {
    const { deps } = old();
    await write('ana');
    await changeSecrets(db.pool, deps.config, log);
    expect(log.info).not.toHaveBeenCalled();
    expect((await db.pool.query('SELECT FROM audit_log')).rowCount).toBe(1);
  });
});
