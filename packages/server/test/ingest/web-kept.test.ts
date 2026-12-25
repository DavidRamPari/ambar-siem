/**
 * Requests to a watched web server that whoever sends them writes so that their line is not kept.
 * A line that is rejected is never evaluated, so for Ámbar the request was not there. Through the
 * ingest API, on PostgreSQL.
 *
 * - A null character in the query, written `%00`. The parser decodes the query to show it,
 *   PostgreSQL takes no text with that character, and a line that the database refuses is
 *   rejected (S16-R09).
 * - A user with a space in it. nginx logs the user of the `Authorization` header of every
 *   request, as it comes, and the line then had one field more than an access log has.
 * - A referer and a user agent that make the line longer than a line may be. The line is cut,
 *   and what was left of it was not an access log line.
 */
import { alertsPageSchema, eventsPageSchema, ingestSummarySchema } from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEV_INGEST_TOKEN } from '../../src/config.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const AUTH = `Bearer ${DEV_INGEST_TOKEN}`;
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/** A line of a combined access log of a minute ago, of a scanner that everybody knows. */
function scan(target: string, address: string, user: string): string {
  const at = new Date(Date.now() - 60_000);
  const two = (n: number) => String(n).padStart(2, '0');
  const time =
    `${two(at.getUTCDate())}/${MONTHS[at.getUTCMonth()]}/${at.getUTCFullYear()}` +
    `:${two(at.getUTCHours())}:${two(at.getUTCMinutes())}:${two(at.getUTCSeconds())} +0000`;
  return `${address} - ${user} [${time}] "GET ${target} HTTP/1.1" 200 512 "-" "sqlmap/1.8#stable"`;
}

/** The same, with what nginx writes for a referer and a user agent of 7,900 quotes each. */
function padded(target: string, address: string): string {
  const quotes = '\\x22'.repeat(7_900);
  const high = '\\xFF'.repeat(7_900);
  return scan(`${target}&x=${high}`, address, '-').replace(
    '"-" "sqlmap/1.8#stable"',
    `"${quotes}" "${quotes}"`,
  );
}

describe('a web request written so that its line is not kept', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];

  beforeAll(async () => {
    db = await createTestDatabase();
    ({ app } = createTestApp({ pool: db.pool }));
  });
  afterAll(() => db.cleanup());

  it.each([
    ['a null character in its query', 'nginx_access', "/products?id=1'%20OR%201=1--%00", '-'],
    ['one in a query that is not well written', 'apache_access', '/products?id=%zz%00', '-'],
    ['a user with a space', 'nginx_access', '/products?id=3', 'a b'],
    ['a user with brackets', 'nginx_access', '/products?id=4', 'x [25/Dec/2026'],
    ['a user that is a space', 'nginx_access', '/products?id=5', ' '],
  ])('is stored and raises its alert: %s', async (name, source, target, user) => {
    // An address for each one, so that each finds its own event and its own alert.
    const ip = `203.0.113.${70 + name.length}`;
    const res = await request(app)
      .post(`/api/ingest?source=${source}&host=web-01`)
      .set('Authorization', AUTH)
      .type('text/plain')
      .send(scan(target, ip, user));
    expect(res.status).toBe(200);
    expect(ingestSummarySchema.parse(res.body)).toMatchObject({ accepted: 1, rejected: 0 });

    const events = await request(app).get('/api/events').query({ ip }).expect(200);
    expect(eventsPageSchema.parse(events.body).items).toMatchObject([
      { srcIp: ip, fields: { 'cs-uri-query': target.slice(target.indexOf('?') + 1) } },
    ]);
    const alerts = await request(app).get('/api/alerts').query({ ip }).expect(200);
    expect(alertsPageSchema.parse(alerts.body).items).toMatchObject([
      { ruleTitle: 'Suspicious User-Agents Related To Recon Tools', host: 'web-01' },
    ]);
  });

  it.each([
    ['as text', 'text/plain', (text: string) => text],
    [
      'as a shipper sends it',
      'application/x-ndjson',
      (text: string) => JSON.stringify({ message: text }),
    ],
  ])(
    'is stored and raises its alert: a line longer than a line may be, %s',
    async (name, type, body) => {
      const ip = `203.0.113.${200 + name.length}`;
      const written = padded('/descargar?file=../../../etc/passwd', ip);
      expect(written.length).toBeGreaterThan(90_000);
      const res = await request(app)
        .post('/api/ingest?source=nginx_access&host=web-01')
        .set('Authorization', AUTH)
        .type(type)
        .send(body(written));
      expect(res.status).toBe(200);
      expect(ingestSummarySchema.parse(res.body)).toMatchObject({ accepted: 1, rejected: 0 });

      const events = await request(app).get('/api/events').query({ ip }).expect(200);
      expect(eventsPageSchema.parse(events.body).items).toMatchObject([
        { srcIp: ip, fields: { 'cs-uri-stem': '/descargar', 'log.flags': 'truncated' } },
      ]);
      const alerts = await request(app).get('/api/alerts').query({ ip }).expect(200);
      expect(alertsPageSchema.parse(alerts.body).items).toMatchObject([
        { ruleTitle: 'Path Traversal Exploitation Attempts', host: 'web-01' },
      ]);
    },
  );
});
