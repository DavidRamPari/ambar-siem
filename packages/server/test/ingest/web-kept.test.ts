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
 * - The same with Caddy and Traefik (S68), which take a megabyte of headers, and a character that
 *   Traefik does not escape.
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

  /** The titles of the alerts about an address, in their own order. */
  const raised = async (ip: string) => {
    const alerts = await request(app).get('/api/alerts').query({ ip }).expect(200);
    return alertsPageSchema
      .parse(alerts.body)
      .items.map(({ ruleTitle }) => ruleTitle)
      .toSorted();
  };
  const TRAVERSAL = 'Path Traversal Exploitation Attempts';
  /** And that it was not read to its end (S70). */
  const CUT = 'Web request too long to be read whole';

  const TOOL = 'Suspicious User-Agents Related To Recon Tools';
  const PROBE = 'SQL injection probe in a web request';

  it.each([
    [
      'a null character in its query',
      'nginx_access',
      "/products?id=1'%20OR%201=1--%00",
      '-',
      [PROBE, TOOL],
    ],
    [
      'one in a query that is not well written',
      'apache_access',
      '/products?id=%zz%00',
      '-',
      [TOOL],
    ],
    ['a user with a space', 'nginx_access', '/products?id=3', 'a b', [TOOL]],
    ['a user with brackets', 'nginx_access', '/products?id=4', 'x [25/Dec/2026', [TOOL]],
    ['a user that is a space', 'nginx_access', '/products?id=5', ' ', [TOOL]],
  ])('is stored and raises its alert: %s', async (name, source, target, user, alerts) => {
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
    expect(await raised(ip)).toEqual(alerts);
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
      expect(await raised(ip)).toEqual([TRAVERSAL, CUT]);
    },
  );

  const WHO = { remote_ip: '10.0.0.2', remote_port: '4000', proto: 'HTTP/2.0', method: 'GET' };
  const now = () => new Date(Date.now() - 60_000).toISOString();
  it.each([
    [
      'a header of 600,000 quotes, to Caddy',
      'caddy_access',
      [TRAVERSAL, CUT],
      '203.0.113.231',
      (ip: string) =>
        JSON.stringify({
          level: 'info',
          ts: Date.now() / 1_000 - 60,
          logger: 'http.log.access.log0',
          msg: 'handled request',
          request: {
            ...WHO,
            client_ip: ip,
            host: 'tienda.example',
            uri: '/descargar?file=../../../etc/passwd',
            headers: { 'X-Relleno': ['"'.repeat(600_000)], 'User-Agent': ['x'] },
          },
          status: 200,
        }).slice(0, 1_048_575),
    ],
    [
      'a user agent of 200,000 letters, to Traefik that writes JSON',
      'traefik_access',
      [TRAVERSAL, CUT],
      '203.0.113.232',
      (ip: string) =>
        JSON.stringify({
          ClientAddr: '10.0.0.2:4000',
          ClientHost: `198.51.100.1, ${ip}`,
          RequestMethod: 'GET',
          RequestPath: '/descargar?file=../../../etc/passwd',
          StartUTC: now(),
          'request_User-Agent': 'x'.repeat(200_000),
        }),
    ],
    [
      'a backslash and a quote, to Traefik that writes text',
      'traefik_access',
      [TRAVERSAL],
      '203.0.113.233',
      (ip: string) =>
        scan('/descargar?q="&file=../../../etc/passwd', ip, '-').replace(
          '"sqlmap/1.8#stable"',
          '"x\\" 9 "shop@docker" "http://172.18.0.3:80" 1ms',
        ),
    ],
  ])('is stored and raises its alert: %s', async (_name, source, titles, ip, line) => {
    const res = await request(app)
      .post(`/api/ingest?source=${source}&host=web-01`)
      .set('Authorization', AUTH)
      .type('application/x-ndjson')
      .send(JSON.stringify({ file: '/var/log/x/access.log', message: line(ip) }));
    expect(res.status).toBe(200);
    expect(ingestSummarySchema.parse(res.body)).toMatchObject({ accepted: 1, rejected: 0 });
    expect(await raised(ip)).toEqual(titles);
  });

  it('says which of the sites it was, by the file of its log or by what the line says', async () => {
    const line = (ip: string) => scan('/', ip, '-');
    const records = [
      { file: '/var/log/nginx/blog.example.access.log', message: line('203.0.113.241') },
      { file: '/var/log/nginx/access.log', message: line('203.0.113.242') },
      {
        file: '/var/log/apache2/other_vhosts_access.log',
        message: `tienda.example:443 ${line('203.0.113.243')}`,
      },
      { message: line('203.0.113.244') },
      { file: '/srv/blog/logs/access.log', message: line('203.0.113.245') },
    ];
    const res = await request(app)
      .post('/api/ingest?source=apache_access&host=web-01')
      .set('Authorization', AUTH)
      .type('application/x-ndjson')
      .send(records.map((record) => JSON.stringify(record)).join('\n'));
    expect(ingestSummarySchema.parse(res.body)).toMatchObject({ accepted: 5, rejected: 0 });
    const of = async (ip: string) => {
      const page = await request(app).get('/api/events').query({ ip }).expect(200);
      const [event] = eventsPageSchema.parse(page.body).items;
      return [event?.fields['log.file.path'], event?.fields['url.domain']];
    };
    expect(await of('203.0.113.241')).toEqual([
      '/var/log/nginx/blog.example.access.log',
      undefined,
    ]);
    // The one that a server has as it comes says nothing.
    expect(await of('203.0.113.242')).toEqual([undefined, undefined]);
    expect(await of('203.0.113.243')).toEqual([undefined, 'tienda.example']);
    expect(await of('203.0.113.244')).toEqual([undefined, undefined]);
    expect(await of('203.0.113.245')).toEqual(['/srv/blog/logs/access.log', undefined]);
  });
});
