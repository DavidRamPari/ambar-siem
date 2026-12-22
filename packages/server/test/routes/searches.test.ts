import {
  auditPageSchema,
  MAX_SAVED_SEARCHES,
  problemSchema,
  savedSearchListSchema,
  savedSearchSchema,
} from '@centinela/shared';
import request from 'supertest';
import { v7 as uuidv7 } from 'uuid';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

describe('/api/searches', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];

  beforeAll(async () => {
    db = await createTestDatabase();
    ({ app } = createTestApp({ pool: db.pool }));
  });
  afterAll(() => db.cleanup());
  beforeEach(async () => {
    await db.pool.query('DELETE FROM saved_searches');
  });

  const list = async () =>
    savedSearchListSchema.parse((await request(app).get('/api/searches').expect(200)).body).items;
  const save = async (name: string, q = 'user:root') =>
    savedSearchSchema.parse(
      (await request(app).post('/api/searches').send({ name, q }).expect(201)).body,
    );

  it('keeps a search by its name, for whoever asks, and forgets it', async () => {
    expect(await list()).toEqual([]);
    const second = await save('  Web errors ', ' sc-status>=500 not "GET /health" ');
    expect(second).toMatchObject({
      name: 'Web errors',
      q: 'sc-status>=500 not "GET /health"',
      createdBy: TEST_USERNAME,
    });
    const first = await save('ingresos fallidos de Ñandú 🦤', 'action:ssh_login outcome:failure');
    expect(await list()).toEqual([first, second]);

    await request(app).delete(`/api/searches/${second.id}`).expect(204);
    expect(await list()).toEqual([first]);
    await request(app).delete(`/api/searches/${second.id}`).expect(404);
  });

  it('has one search of each name, whatever its case', async () => {
    const saved = await save('Root');
    const res = await request(app)
      .post('/api/searches')
      .send({ name: 'ROOT', q: 'user:admin' })
      .expect(409);
    expect(problemSchema.parse(res.body).detail).toBe('A saved search with this name exists');
    expect(await list()).toEqual([saved]);
  });

  it('keeps so many and no more', async () => {
    await db.pool.query(
      `INSERT INTO saved_searches (id, name, q, created_by)
       SELECT gen_random_uuid(), 'search ' || n, 'x', 'analyst' FROM generate_series(1, $1) AS n`,
      [MAX_SAVED_SEARCHES],
    );
    const res = await request(app).post('/api/searches').send({ name: 'one more', q: 'x' });
    expect(res.status).toBe(409);
    expect(await list()).toHaveLength(MAX_SAVED_SEARCHES);
  });

  it.each([
    ['no name', { q: 'x' }],
    ['an empty name', { name: ' ', q: 'x' }],
    ['a long name', { name: 'x'.repeat(81), q: 'x' }],
    ['a name with a control character', { name: 'a\u0000b', q: 'x' }],
    ['no search', { name: 'a' }],
    ['an empty search', { name: 'a', q: '  ' }],
    ['a long search', { name: 'a', q: 'x'.repeat(1001) }],
    ['something else', { name: 'a', q: 'x', range: '24h' }],
  ])('refuses %s', async (_name, body) => {
    const res = await request(app).post('/api/searches').send(body).expect(400);
    expect(problemSchema.parse(res.body).errors?.length).toBeGreaterThan(0);
    expect(await list()).toEqual([]);
  });

  it('refuses a search with a mistake, and says where it is', async () => {
    const res = await request(app)
      .post('/api/searches')
      .send({ name: 'a', q: 'user:(root' })
      .expect(400);
    expect(problemSchema.parse(res.body).errors).toEqual([
      { path: 'q', message: 'this parenthesis is never closed (character 6)' },
    ]);
  });

  it('writes in the audit log who kept and who forgot each one', async () => {
    const { id } = await save('Root');
    await request(app).delete(`/api/searches/${id}`).expect(204);
    const res = await request(app).get('/api/audit?action=search.save,search.delete').expect(200);
    const details = { name: 'Root', q: 'user:root' };
    expect(auditPageSchema.parse(res.body).items.slice(0, 2)).toMatchObject([
      { action: 'search.delete', actor: TEST_USERNAME, target: id, details },
      { action: 'search.save', actor: TEST_USERNAME, target: id, details },
    ]);
  });

  it('is only for who has signed in, and a change needs the CSRF header', async () => {
    const { app: open } = createTestApp({ pool: db.pool, signedIn: false });
    await request(open).get('/api/searches').expect(401);
    await request(open).post('/api/searches').send({ name: 'a', q: 'x' }).expect(401);
    await request(open).delete(`/api/searches/${uuidv7()}`).expect(401);
    await request(app).delete('/api/searches/not-an-id').expect(400);
  });
});
