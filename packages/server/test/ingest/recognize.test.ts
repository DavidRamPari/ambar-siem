/** Which log a file is, by its first lines (S72): what real servers wrote, and what is no log. */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
import { generate } from '@centinela/loggen';
import { recognizedLogSchema, type SourceType } from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { recognizeLog } from '../../src/ingest/recognize.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { createTestApp } from '../helpers/app.js';
import { signIn } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const AT = new Date('2026-12-27T12:00:00Z');
const parsers = createParserRegistry();
const recognize = (text: string, name?: string) => recognizeLog(parsers, text, { name, at: AT });

const written = (file: string) =>
  readFileSync(join(import.meta.dirname, '../parsers', file), 'utf8')
    .split('\n')
    .filter((line) => !line.startsWith('#'))
    .join('\n');

/** What real servers wrote, the name of its file and which log it is. */
const REAL: Array<[string, string, SourceType]> = [
  ['recorded/ubuntu-24.04-auth.log', 'auth.log', 'linux_auth'],
  ['recorded/ubuntu-24.04-journal.ndjson', 'journal.json', 'journald'],
  ['recorded/ubuntu-24.04-sysmon.log', 'syslog', 'sysmon_linux'],
  ['web/written/npm-proxy.txt', 'proxy-host-1_access.log', 'nginx_access'],
  ['web/written/caddy.txt', 'access.log', 'caddy_access'],
  ['web/written/traefik.txt', 'access.log', 'traefik_access'],
  ['web/written/traefik-text.txt', 'access.log', 'traefik_access'],
  // nginx reads these too, so the name of the file says whose they are.
  ['web/written/apache-vhosts.txt', 'other_vhosts_access.log', 'apache_access'],
  ['web/written/apache-common.txt', 'ssl_access_log', 'apache_access'],
  // Without that name they are the ones of nginx.
  ['web/written/apache-vhosts.txt', 'access.log', 'nginx_access'],
];

describe('which log a file is', () => {
  it.each(REAL)('knows what a real server wrote in %s', (file, name, source) => {
    const found = recognize(written(file), name);
    expect(found.source).toBe(source);
    expect(found.read).toBeGreaterThan(0);
  });

  it.each(REAL)('knows it with the line ends of Windows too (%s, %s)', (file, name, source) => {
    // A file that went through Windows has a carriage return before each line end: an auth.log
    // was no log, and an access log of nginx was the one of Traefik (unseen review, R11).
    const found = recognize(written(file).replaceAll('\n', '\r\n'), name);
    expect(found.source).toBe(source);
    expect(found).toEqual(recognize(written(file), name));
  });

  it.each([
    ['saved on Windows', '{\r\n  "name": "ambar",\r\n  "version": "0.4.2"\r\n}\r\n', 4],
    ['with carriage returns alone', '{\r  "name": "ambar",\r  "version": "0.4.2"\r}\r', 1],
  ])('says of a file of JSON %s that it is no log, and ends', (_how, document, lines) => {
    // Every parser reads its lines, which begin like JSON and have a space that JSON does not
    // know (S68-R01). Nothing in this thread can stop a reading that goes on for ever, so the
    // engine does.
    const found: unknown = runInNewContext(
      'read()',
      { read: () => recognize(document, 'package.json') },
      { timeout: 60_000 },
    );
    expect(found).toEqual({ source: null, lines, read: 0, from: null });
  });

  it('knows every file of the demonstration', () => {
    const { files } = generate({
      seed: 7,
      days: 3,
      startMs: Date.parse('2026-12-20T00:00:00Z'),
      small: true,
    });
    expect(files.map(({ content, file }) => recognize(content, file).source)).toEqual(
      files.map(({ source }) => source),
    );
  });

  it('tells what Sysmon writes from any other log of Windows (S73)', () => {
    const event = (Channel: string, Name: string, EventID: number) =>
      JSON.stringify({
        Event: {
          System: {
            Provider: { '#attributes': { Name } },
            EventID,
            Channel,
            Computer: 'ws-0187',
            TimeCreated: { '#attributes': { SystemTime: '2026-12-21T14:03:12.1234567Z' } },
          },
          EventData: { Image: 'C:\\Windows\\System32\\cmd.exe' },
        },
      });
    const sysmon = event(
      'Microsoft-Windows-Sysmon/Operational',
      'Microsoft-Windows-Sysmon',
      // One that Ámbar knows nothing about.
      999,
    );
    const cleared = event('System', 'Microsoft-Windows-Eventlog', 104);
    expect(recognize(sysmon).source).toBe('sysmon');
    // Taken for Sysmon's, no rule would look at it.
    expect(recognize(cleared).source).toBe('windows_event');
    expect(recognize([sysmon, sysmon, cleared].join('\n')).source).toBe('windows_event');
    // The flat one of a shipper does not say of whom it is.
    const flat = { EventID: 1, UtcTime: '2026-10-21 14:41:10.004', Image: 'C:\\x.exe' };
    expect(recognize(JSON.stringify(flat)).source).toBe('sysmon');
  });

  it.each<[string, string, SourceType]>([
    [
      'a FortiGate',
      '<189>date=2026-12-21 time=14:03:12 devname="fw-01" devid="FG1" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.0.0.5 dstip=198.51.100.9 action="close"',
      'fortigate',
    ],
    [
      'a MikroTik, with its topics',
      'system,info,account user admin logged in from 10.20.0.15 via web\nroute,ospf,info neighbor is down',
      'mikrotik',
    ],
    [
      'a switch',
      '<30>Dec 27 10:00:00 sw-01 link: port 3 up\n<30>Dec 27 10:00:01 sw-01 link: port 3 down',
      'syslog',
    ],
    [
      'the kernel of a Linux',
      'Dec 27 10:00:00 pc kernel: [1.0] usb 1-1: new device\nDec 27 10:00:01 pc systemd[1]: Started x.',
      'linux_auth',
    ],
    [
      'Microsoft 365',
      '{"CreationTime":"2026-12-12T03:46:00","Id":"4f1c0a52-9d7e-4c1b-8a55-1b2c3d4e5f60","Operation":"UserLoggedIn","OrganizationId":"0f8fad5b-d9cb-469f-a165-70867728950e","RecordType":15,"UserType":0,"UserId":"ana@example.com","Workload":"AzureActiveDirectory","ClientIP":"198.51.100.7"}',
      'm365_audit',
    ],
  ])('knows what %s says', (_, text, source) => {
    expect(recognize(text).source).toBe(source);
  });

  it.each([
    ['nothing', ''],
    ['a letter', 'Hello,\n\nthis is no log.\nGood bye'],
    ['a table', 'name,price\nlamp,20\nchair,45'],
    ['other JSON', '{"a":1}\n{"a":2}'],
    ['HTML', '<!doctype html>\n<title>x</title>\n<p>x</p>'],
    ['what is mostly something else', `${'x\n'.repeat(9)}Dec 27 10:00:00 pc sshd[1]: x`],
  ])('does not say that %s is a log', (_, text) => {
    expect(recognize(text)).toMatchObject({ source: null, read: 0, from: null });
  });

  it('goes on with the others when one cannot read a line', () => {
    const fails = { source: 'caddy_access', input: 'object' } as const;
    const failing = {
      ...fails,
      parse: () => {
        throw new RangeError('Invalid time value');
      },
    };
    const some = new Map([...parsers, ['caddy_access', failing] as const]);
    const text = written('recorded/ubuntu-24.04-auth.log');
    expect(recognizeLog(some, text, { at: AT })).toEqual(recognize(text));
  });

  it('looks at the first two hundred lines that say something, and says when they were', () => {
    const line = (time: string) =>
      `Dec 27 ${time} pc sshd[1]: Accepted password for x from 192.0.2.1 port 1 ssh2\n`;
    const text = `\n\n${line('10:00:05')}${line('10:00:00').repeat(500)}${line('09:00:00')}`;
    expect(recognize(text)).toEqual({
      source: 'linux_auth',
      lines: 200,
      read: 200,
      from: '2026-12-27T10:00:00.000Z',
    });
  });
});

describe('POST /api/ingest/recognize', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  const LINES = 'Dec 27 10:00:00 only-asked sshd[1]: Invalid user x from 192.0.2.1 port 1\n';

  it('says it to who can upload, and stores nothing', async () => {
    const { app } = createTestApp({ pool: db.pool });
    const res = await request(app)
      .post('/api/ingest/recognize?name=auth.log')
      .type('text/plain')
      .send(LINES)
      .expect(200);
    expect(recognizedLogSchema.parse(res.body)).toMatchObject({
      source: 'linux_auth',
      lines: 1,
      read: 1,
    });
    const { rows } = await db.pool.query(`SELECT 1 FROM events WHERE host = 'only-asked'`);
    expect(rows).toEqual([]);
    const audit = await db.pool.query(`SELECT 1 FROM audit_log WHERE action LIKE 'ingest%'`);
    expect(audit.rows).toEqual([]);
  });

  it('takes an empty file, and only text that is short', async () => {
    const { app } = createTestApp({ pool: db.pool });
    const send = (type: string, body: string) =>
      request(app).post('/api/ingest/recognize').type(type).send(body);
    expect((await send('text/plain', '')).body).toEqual({
      source: null,
      lines: 0,
      read: 0,
      from: null,
    });
    expect((await send('application/json', '{}')).status).toBe(415);
    expect((await send('text/plain', 'x'.repeat(256 * 1024 + 1))).status).toBe(413);
    const long = `/api/ingest/recognize?name=${'x'.repeat(256)}`;
    expect((await request(app).post(long).type('text/plain').send(LINES)).status).toBe(400);
  });

  it('asks for a session and its CSRF token', async () => {
    const { app } = createTestApp({ pool: db.pool, signedIn: false });
    const ask = () => request(app).post('/api/ingest/recognize').type('text/plain');
    expect((await ask().send(LINES)).status).toBe(401);
    const { cookie } = await signIn(app);
    expect((await ask().set('Cookie', cookie).send(LINES)).status).toBe(403);
  });
});
