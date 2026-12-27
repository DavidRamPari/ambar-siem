import {
  auditPageSchema,
  huntResponseSchema,
  MAX_HUNT_DAYS,
  problemSchema,
} from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createEventStore } from '../../src/db/events-write.js';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { ago, HOUR, RULES, testEvent } from '../helpers/seed.js';

const RULE = RULES.notInSudoers.id;
const path = (id: string = RULE) => `/api/rules/${id}/hunt`;

describe('/api/rules/:id/hunt', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  beforeAll(async () => {
    db = await createTestDatabase();
    ({ app } = createTestApp({ pool: db.pool }));
  });
  afterAll(() => db.cleanup());
  beforeEach(async () => {
    await db.pool.query('TRUNCATE events, hunts, audit_log');
  });

  const period = { from: ago(48 * HOUR), to: ago(0) };
  const last = async () =>
    huntResponseSchema.parse((await request(app).get(path()).expect(200)).body).hunt;
  const audit = async () =>
    auditPageSchema.parse((await request(app).get('/api/audit').expect(200)).body).items;
  const detail = (body: unknown) => problemSchema.parse(body).detail;

  it('runs a rule over what is stored, and gives what it found to whoever asks', async () => {
    expect(await last()).toBeNull();
    const event = testEvent({
      ts: ago(2 * HOUR),
      logsources: [{ product: 'linux', service: 'sudo' }],
      action: 'sudo_not_in_sudoers',
      message: 'mallory : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh',
      fields: { 'process.name': 'sudo', 'event.action': 'sudo_not_in_sudoers' },
    });
    await createEventStore(db.pool).insertMany([event, testEvent()]);
    const started = await request(app).post(path()).send(period).expect(201);
    expect(huntResponseSchema.parse(started.body).hunt).toMatchObject({
      ...period,
      startedBy: TEST_USERNAME,
    });
    const hunt = await vi.waitFor(async () => {
      const now = await last();
      if (now?.state !== 'done') throw new Error('running');
      return now;
    }, 20_000);
    expect(hunt).toMatchObject({ matches: 1, alerts: 1, firstMatch: event.ts });
    expect(hunt.found[0]?.event?.id).toBe(event.id);

    const [entry] = await audit();
    expect(entry).toMatchObject({
      action: 'hunt.start',
      actor: TEST_USERNAME,
      target: RULE,
      details: { title: 'Sudo attempt by a user not in sudoers', ...period },
    });
  });

  it('stops one, and leaves one that ended as it is', async () => {
    const client = await db.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('LOCK TABLE events IN ACCESS EXCLUSIVE MODE');
      await request(app).post(path()).send(period).expect(201);
      const other = await request(app).post(path(RULES.bruteforce.id)).send(period).expect(409);
      expect(detail(other.body)).toBe('Another hunt is running');
      const stopped = await request(app).post(`${path()}/stop`).expect(200);
      expect(huntResponseSchema.parse(stopped.body).hunt?.state).toBe('stopped');
    } finally {
      await client.query('ROLLBACK');
      client.release();
    }
    const again = await request(app).post(`${path()}/stop`).expect(200);
    expect(huntResponseSchema.parse(again.body).hunt).toEqual(await last());
    expect((await audit()).map(({ action }) => action)).toEqual(['hunt.stop', 'hunt.start']);
  });

  it('refuses a rule there is not, one the engine cannot run, and a period that is none', async () => {
    await request(app).get(path(RULES.removed.id)).expect(404);
    await request(app).post(path(RULES.removed.id)).send(period).expect(404);
    await request(app)
      .post(`${path(RULES.removed.id)}/stop`)
      .expect(404);
    const { deps } = createTestApp({ pool: db.pool });
    await deps.rules.ready();
    const unsupported = deps.rules.list().find((rule) => !rule.supported);
    if (unsupported) {
      const res = await request(app).post(path(unsupported.id)).send(period).expect(409);
      expect(detail(res.body)).toBe('The engine cannot run this rule');
    }
    const long = { from: ago((MAX_HUNT_DAYS * 24 + 1) * HOUR), to: ago(0) };
    const bodies = [{}, { from: period.to, to: period.from }, long, { ...period, q: 'x' }];
    for (const body of bodies) await request(app).post(path()).send(body).expect(400);
    expect(await last()).toBeNull();
  });

  it('is for whoever signed in', async () => {
    const { app: signedOut } = createTestApp({ pool: db.pool, signedIn: false });
    await request(signedOut).get(path()).expect(401);
    await request(signedOut).post(path()).send(period).expect(401);
    await request(signedOut).post(`${path()}/stop`).expect(401);
  });
});
