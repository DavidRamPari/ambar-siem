/**
 * A delivery that somebody else made long (S69). Fluent Bit puts in one what a machine wrote in
 * a second, and writes it as JSON, where a quote takes two characters and an `é` six. Whoever
 * visits a site, or has any account in a machine, decides how long their line is. Until S69 a
 * delivery of more than 5 MB was refused, and Fluent Bit does not send again what was refused: a
 * request with a long header took with it whatever else happened in that second. Through the
 * ingest API, on PostgreSQL.
 */
import {
  alertsPageSchema,
  eventsPageSchema,
  ingestSummarySchema,
  type SourceType,
} from '@centinela/shared';
import request from 'supertest';
import { gzipSync } from 'node:zlib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEV_INGEST_TOKEN } from '../../src/config.js';
import { TOO_LONG_REASON } from '../../src/ingest/body.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { journalEntry } from '../parsers/sysmon-linux-samples.js';

const AUTH = `Bearer ${DEV_INGEST_TOKEN}`;
/** What was the most that a delivery could have. */
const BEFORE = 5 * 1024 * 1024;

describe('a delivery that somebody made long', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];

  beforeAll(async () => {
    db = await createTestDatabase();
    ({ app } = createTestApp({ pool: db.pool }));
  });
  afterAll(() => db.cleanup());

  async function deliver(source: SourceType, host: string, lines: string[], gzip = false) {
    const body = lines.join('\n');
    const res = await request(app)
      .post(`/api/ingest?source=${source}&host=${host}`)
      .set('Authorization', AUTH)
      .type('application/x-ndjson')
      .set(gzip ? { 'Content-Encoding': 'gzip' } : {})
      .send(gzip ? gzipSync(body) : body);
    expect(res.status).toBe(200);
    return { bytes: Buffer.byteLength(body), summary: ingestSummarySchema.parse(res.body) };
  }

  /** As Fluent Bit writes a text: whatever is not a plain character, by its number. */
  const asFluentBit = (value: unknown) =>
    JSON.stringify(value).replace(
      /[\u0080-\uffff]/g,
      (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`,
    );

  /** A request that Caddy noted a minute ago, with what its sender put in a header. */
  const caddy = (ip: string, uri: string, header = 'curl/8.5.0') =>
    JSON.stringify({
      level: 'info',
      ts: Date.now() / 1_000 - 60,
      logger: 'http.log.access.log0',
      msg: 'handled request',
      request: {
        remote_ip: ip,
        remote_port: '4000',
        client_ip: ip,
        proto: 'HTTP/2.0',
        method: 'GET',
        host: 'tienda.example',
        uri,
        headers: { 'User-Agent': [header] },
      },
      status: 200,
    });

  it('has what the others asked of a site, beside two requests with a megabyte of a header', async () => {
    const long = (ip: string) => {
      const line = caddy(ip, '/', 'é'.repeat(520_000));
      // Fluent Bit cuts a line at a megabyte.
      return Buffer.from(line).subarray(0, 1_048_576).toString();
    };
    const messages = [
      caddy('198.51.100.1', '/before'),
      long('203.0.113.10'),
      long('203.0.113.10'),
      caddy('203.0.113.11', '/descargar?file=../../../etc/passwd'),
      caddy('198.51.100.2', '/after'),
    ];
    const { bytes, summary } = await deliver(
      'caddy_access',
      'web-01',
      messages.map((message) => asFluentBit({ file: '/var/log/caddy/access.log', message })),
    );
    expect(bytes).toBeGreaterThan(BEFORE);
    expect(summary).toMatchObject({ accepted: 5, rejected: 0 });
    const alerts = await request(app).get('/api/alerts').query({ ip: '203.0.113.11' }).expect(200);
    expect(alertsPageSchema.parse(alerts.body).items).toMatchObject([
      { ruleTitle: 'Path Traversal Exploitation Attempts', host: 'web-01' },
    ]);
  });

  it('has the sign-ins of a machine, beside what any of its users wrote in its journal', async () => {
    const at = (seconds: number) => String((Date.now() - 60_000 + seconds * 1_000) * 1_000);
    const failed = (ip: string, seconds: number) =>
      journalEntry({
        _HOSTNAME: 'db-01',
        __REALTIME_TIMESTAMP: at(seconds),
        _SOURCE_REALTIME_TIMESTAMP: at(seconds),
        MESSAGE: `Failed password for root from ${ip} port 50122 ssh2`,
      });
    const lines = [
      failed('203.0.113.21', 0),
      // A user may write an entry of 32 MB, and a character that is not a letter takes six.
      journalEntry({
        _HOSTNAME: 'db-01',
        __REALTIME_TIMESTAMP: at(1),
        _SOURCE_REALTIME_TIMESTAMP: at(1),
        _COMM: 'logger',
        SYSLOG_IDENTIFIER: 'x',
        MESSAGE: '\u0001'.repeat(1_500_000),
      }),
      failed('203.0.113.22', 2),
    ];
    const { bytes, summary } = await deliver('journald', 'db-01', lines, true);
    expect(bytes).toBeGreaterThan(BEFORE);
    // Nobody reads an entry as long as that one, and it is told.
    expect(summary).toMatchObject({
      accepted: 2,
      rejected: 1,
      rejections: [{ line: 2, reason: 'line too long' }],
    });
    for (const ip of ['203.0.113.21', '203.0.113.22']) {
      const events = await request(app).get('/api/events').query({ ip }).expect(200);
      expect(eventsPageSchema.parse(events.body).items).toMatchObject([
        { host: 'db-01', action: 'ssh_login', outcome: 'failure' },
      ]);
    }
  });

  it('has what came before an end that never comes, and says that there was more', async () => {
    // 10 GB of zeros in 10 MB: a gzip stream may have several members.
    const member = gzipSync(Buffer.alloc(1024 * 1024));
    const bomb = Buffer.concat([
      gzipSync(`${asFluentBit({ message: caddy('198.51.100.3', '/first') })}\n`),
      ...Array.from({ length: 10_240 }, () => member),
    ]);
    expect(bomb.length).toBeLessThan(12 * 1024 * 1024);
    const res = await request(app)
      .post('/api/ingest?source=caddy_access&host=web-02')
      .set('Authorization', AUTH)
      .set('Content-Encoding', 'gzip')
      .type('application/x-ndjson')
      .send(bomb);
    expect(res.status).toBe(200);
    const summary = ingestSummarySchema.parse(res.body);
    expect(summary).toMatchObject({ accepted: 1, rejected: 2 });
    expect(summary.rejections.at(-1)).toEqual({ line: 3, reason: TOO_LONG_REASON });
  });
});
