/**
 * A request to a watched web server with a null character in its query, written `%00`. The parser
 * decodes the query to show it, PostgreSQL takes no text with that character, and a line that the
 * database refuses is rejected and never evaluated (S16-R09): whoever sent the request decided
 * that it was not there. Through the ingest API, on PostgreSQL.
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
function scan(target: string, address: string): string {
  const at = new Date(Date.now() - 60_000);
  const two = (n: number) => String(n).padStart(2, '0');
  const time =
    `${two(at.getUTCDate())}/${MONTHS[at.getUTCMonth()]}/${at.getUTCFullYear()}` +
    `:${two(at.getUTCHours())}:${two(at.getUTCMinutes())}:${two(at.getUTCSeconds())} +0000`;
  return `${address} - - [${time}] "GET ${target} HTTP/1.1" 200 512 "-" "sqlmap/1.8#stable"`;
}

describe('a web request with a null character in its query', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];

  beforeAll(async () => {
    db = await createTestDatabase();
    ({ app } = createTestApp({ pool: db.pool }));
  });
  afterAll(() => db.cleanup());

  it.each([
    ['nginx_access', "/products?id=1'%20OR%201=1--%00", '203.0.113.71'],
    ['apache_access', '/products?id=%zz%00', '203.0.113.72'],
  ])(
    'is stored and raises its alert, as the same one without it (%s)',
    async (source, target, ip) => {
      const send = async (line: string) => {
        const res = await request(app)
          .post(`/api/ingest?source=${source}&host=web-01`)
          .set('Authorization', AUTH)
          .type('text/plain')
          .send(line);
        expect(res.status).toBe(200);
        return ingestSummarySchema.parse(res.body);
      };
      expect(await send(scan(target, ip))).toMatchObject({ accepted: 1, rejected: 0 });

      const events = await request(app).get('/api/events').query({ ip }).expect(200);
      expect(eventsPageSchema.parse(events.body).items).toMatchObject([
        { srcIp: ip, fields: { 'cs-uri-query': target.slice(target.indexOf('?') + 1) } },
      ]);
      const alerts = await request(app).get('/api/alerts').query({ ip }).expect(200);
      expect(alertsPageSchema.parse(alerts.body).items).toMatchObject([
        { ruleTitle: 'Suspicious User-Agents Related To Recon Tools', host: 'web-01' },
      ]);
    },
  );
});
