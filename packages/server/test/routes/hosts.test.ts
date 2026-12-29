/**
 * Hosts API (S14, ARCHITECTURE §9): the list, stating a limit or a note, and adding a host
 * with its scoped token and Fluent Bit configuration, which is then used exactly as
 * Fluent Bit would use it.
 */
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import {
  WINDOWS_CHANNELS,
  hostCreatedSchema,
  hostListSchema,
  hostRetiredSchema,
  hostSummarySchema,
  ingestSummarySchema,
  problemSchema,
} from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { z } from 'zod';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME } from '../helpers/auth.js';
import { TEST_AUTHORITY, TEST_AUTHORITY_FINGERPRINT } from '../helpers/certificates.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { fluentBitOwnEntries, passesFilters } from '../helpers/fluent-bit.js';
import { MAX_ACTIVE_TOKENS } from '../../src/auth/ingest-tokens.js';
import { hostTokenLabel, hostTokenScope } from '../../src/routes/hosts.js';

const outputSchema = z.object({ uri: z.string(), header: z.string(), match: z.string() });
const configSchema = z.object({ pipeline: z.object({ outputs: z.array(outputSchema) }) });

const LINUX_BODY = {
  name: 'Web-01',
  system: 'linux',
  sources: ['linux_auth', 'nginx_access'],
  serverUrl: 'https://siem.example.org',
} as const;

/** auth.log lines as rsyslog writes them on web-01, one of them for another host. */
const AUTH_LINES = [
  '2026-11-30T09:00:01.000000-05:00 web-01 sshd[811]: Failed password for root from 203.0.113.45 port 40001 ssh2',
  '2026-11-30T09:00:02.000000-05:00 web-01 sshd[811]: Failed password for root from 203.0.113.45 port 40002 ssh2',
  '2026-11-30T09:00:03.000000-05:00 db-01 sshd[811]: Failed password for root from 203.0.113.45 port 40003 ssh2',
];

/** A failed sign-in (4625) as Fluent Bit's winevtlog input writes it, on `computer`. */
function failedLogon(computer: string, second: number): string {
  return JSON.stringify({
    ProviderName: 'Microsoft-Windows-Security-Auditing',
    ProviderGuid: '{54849625-5478-4994-A5BA-3E3B0328C30D}',
    EventID: 4625,
    Keywords: '0x8010000000000000',
    TimeCreated: `2026-11-30 10:15:${String(second).padStart(2, '0')} -0500`,
    EventRecordID: 18_230 + second,
    Channel: 'Security',
    Computer: computer,
    EventData: { TargetUserName: 'user01', LogonType: 3, IpAddress: '198.51.100.77' },
  });
}

describe('hosts API', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];

  beforeAll(async () => {
    db = await createTestDatabase();
    ({ app } = createTestApp({ pool: db.pool }));
  });
  afterAll(() => db.cleanup());
  beforeEach(async () => {
    await db.pool.query('DELETE FROM ingest_streams');
    await db.pool.query('DELETE FROM hosts');
    await db.pool.query('DELETE FROM audit_log');
  });

  async function auditRows(action: string) {
    const { rows } = await db.pool.query<{ actor: string; target: string; details: unknown }>(
      'SELECT actor, target, details FROM audit_log WHERE action = $1 ORDER BY seq',
      [action],
    );
    return rows;
  }

  async function tokenCount(): Promise<number> {
    const { rows } = await db.pool.query<{ count: string }>(
      'SELECT count(*) AS count FROM ingest_tokens',
    );
    return Number(rows[0]?.count ?? 0);
  }

  async function seen(host: string, lastSeen: Date, kind = 'token') {
    await db.pool.query(
      `INSERT INTO ingest_streams (id, kind, source, host, first_seen_at, last_seen_at)
       VALUES (gen_random_uuid(), $1, 'linux_auth', $2, $3, $3)`,
      [kind, host, lastSeen],
    );
  }

  /** Add a host, and send records the way its configuration's output for `source` says. */
  async function addHost(body: Record<string, unknown>, source: string) {
    const created = hostCreatedSchema.parse(
      (await request(app).post('/api/hosts').send(body).expect(201)).body,
    );
    const output = configSchema
      .parse(parse(created.config.text))
      .pipeline.outputs.find((o) => o.match === `ambar.${source}`);
    if (!output) throw new Error(`no ${source} output`);
    const header = [output.header.slice(0, 13), output.header.slice(14)] as const;
    return {
      created,
      header,
      send: async (records: readonly string[]) => {
        const res = await request(app)
          .post(output.uri)
          .set(...header)
          .set('Content-Type', 'application/x-ndjson')
          .set('Content-Encoding', 'gzip')
          .send(gzipSync(records.map((record) => `${record}\n`).join('')))
          .expect(200);
        return ingestSummarySchema.parse(res.body);
      },
    };
  }

  async function hostNamed(name: string) {
    const { items } = hostListSchema.parse((await request(app).get('/api/hosts')).body);
    return items.find((h) => h.name === name);
  }

  it('lists hosts seen sending and hosts added, by name', async () => {
    await seen('web-02', new Date(Date.now() - 2 * 86_400_000));
    await seen('web-01', new Date());
    await seen('laptop', new Date(), 'upload');
    await request(app).patch('/api/hosts/web-02').send({ note: 'old web server' }).expect(200);
    const res = await request(app).get('/api/hosts').expect(200);
    const { items } = hostListSchema.parse(res.body);
    expect(items.map((h) => [h.name, h.status, h.declared, h.note])).toEqual([
      ['web-01', 'ok', false, null],
      ['web-02', 'silent', true, 'old web server'],
    ]);
  });

  describe('PATCH /api/hosts/:name', () => {
    it('states a limit or a note, declares the host and audits the change', async () => {
      await seen('db-01', new Date());
      const res = await request(app)
        .patch('/api/hosts/db-01')
        .send({ silentAfterSeconds: 3600, note: 'primary database' })
        .expect(200);
      expect(hostSummarySchema.parse(res.body)).toMatchObject({
        name: 'db-01',
        declared: true,
        silentAfterSeconds: 3600,
        note: 'primary database',
        status: 'ok',
      });
      const never = await request(app)
        .patch('/api/hosts/db-01')
        .send({ silentAfterSeconds: null })
        .expect(200);
      expect(hostSummarySchema.parse(never.body)).toMatchObject({
        silentAfterSeconds: null,
        note: 'primary database',
      });
      expect(await auditRows('host.update')).toEqual([
        {
          actor: TEST_USERNAME,
          target: 'db-01',
          details: { silentAfterSeconds: 3600, note: 'primary database' },
        },
        { actor: TEST_USERNAME, target: 'db-01', details: { silentAfterSeconds: null } },
      ]);
    });

    it('answers 404 for a host Centinela does not know, and adds nothing', async () => {
      const res = await request(app).patch('/api/hosts/nobody').send({ note: 'x' }).expect(404);
      expect(problemSchema.parse(res.body).detail).toBe('Host not found');
      expect(hostListSchema.parse((await request(app).get('/api/hosts')).body).items).toEqual([]);
      expect(await auditRows('host.update')).toEqual([]);
    });

    it.each([
      ['an empty body', {}],
      ['an unknown key', { note: 'x', admin: true }],
      ['a limit under a minute', { silentAfterSeconds: 59 }],
      ['a limit over a year', { silentAfterSeconds: 31_536_001 }],
      ['a fractional limit', { silentAfterSeconds: 90.5 }],
      ['a note too long', { note: 'n'.repeat(1001) }],
    ])('refuses %s', async (_name, body) => {
      await seen('db-01', new Date());
      const res = await request(app).patch('/api/hosts/db-01').send(body).expect(400);
      expect(problemSchema.parse(res.body).status).toBe(400);
    });

    it('refuses a name the ingest endpoint would refuse', async () => {
      await request(app).patch('/api/hosts/a%20b').send({ note: 'x' }).expect(400);
      await request(app)
        .patch(`/api/hosts/${'x'.repeat(256)}`)
        .send({ note: 'x' })
        .expect(400);
    });
  });

  describe('POST /api/hosts', () => {
    it('adds a host with a scoped token and its configuration, shown once', async () => {
      const res = await request(app).post('/api/hosts').send(LINUX_BODY).expect(201);
      const created = hostCreatedSchema.parse(res.body);
      expect(created.host).toMatchObject({
        name: 'Web-01',
        declared: true,
        status: 'waiting',
        lastSeenAt: null,
        silentAfterSeconds: 86_400,
      });
      expect(created.token).toMatchObject({
        label: 'host Web-01',
        sources: ['linux_auth', 'nginx_access'],
        hosts: ['web-01'],
        revokedAt: null,
      });
      expect(created.secret).toMatch(/^cnt_[A-Za-z0-9_-]{43}$/);
      expect(created.config.filename).toBe('ambar.yaml');
      expect(created.authority).toBeNull();
      expect(created.config.text).toContain(`Authorization Bearer ${created.secret}`);
      expect(created.config.text).toContain('host=Web-01&ack=stored');

      const tokens = await request(app).get('/api/tokens').expect(200);
      expect(JSON.stringify(tokens.body)).not.toContain(created.secret);
      expect(await auditRows('host.create')).toEqual([
        {
          actor: TEST_USERNAME,
          target: 'Web-01',
          details: {
            system: 'linux',
            sources: ['linux_auth', 'nginx_access'],
            token: created.token.id,
          },
        },
      ]);
      expect(await auditRows('token.create')).toEqual([
        {
          actor: TEST_USERNAME,
          target: created.token.id,
          details: {
            label: 'host Web-01',
            prefix: created.token.prefix,
            sources: ['linux_auth', 'nginx_access'],
            hosts: ['web-01'],
          },
        },
      ]);
    });

    it('carries the authority of a server that has its own (S43)', async () => {
      const folder = await mkdtemp(join(tmpdir(), 'centinela-hosts-'));
      try {
        const path = join(folder, 'ca.crt');
        const own = createTestApp({ pool: db.pool, env: { HTTPS_CA_FILE: path } }).app;
        const tokens = async () =>
          (await db.pool.query('SELECT 1 FROM ingest_tokens')).rowCount ?? 0;
        const before = await tokens();
        const missing = await request(own)
          .post('/api/hosts')
          .send({ ...LINUX_BODY, name: 'own-01' });
        expect(missing.status).toBe(503);
        expect(problemSchema.parse(missing.body).errors?.[0]?.path).toBe('authority');
        // A host that could not trust the server is not added.
        expect(await tokens()).toBe(before);

        await writeFile(path, TEST_AUTHORITY);
        const added = await request(own)
          .post('/api/hosts')
          .send({ ...LINUX_BODY, name: 'own-01' })
          .expect(201);
        const created = hostCreatedSchema.parse(added.body);
        expect(created.authority).toEqual({
          filename: 'ambar-ca.crt',
          text: TEST_AUTHORITY,
          fingerprint: TEST_AUTHORITY_FINGERPRINT,
        });
        expect(created.config.text).toContain('tls.ca_file: "/var/lib/fluent-bit/ambar/');
        // Fluent Bit in the machine of the server sends without TLS.
        const local = await request(own)
          .post('/api/hosts')
          .send({ ...LINUX_BODY, name: 'own-02', serverUrl: 'http://localhost:8080' })
          .expect(201);
        expect(hostCreatedSchema.parse(local.body).authority).toBeNull();
      } finally {
        await rm(folder, { recursive: true, force: true });
      }
    });

    it('works as Fluent Bit sends with it: gzip NDJSON, ack=stored, only its host', async () => {
      const created = hostCreatedSchema.parse(
        (await request(app).post('/api/hosts').send(LINUX_BODY).expect(201)).body,
      );
      const config = configSchema.parse(parse(created.config.text));
      const output = config.pipeline.outputs.find((o) => o.match === 'ambar.linux_auth');
      if (!output) throw new Error('no linux_auth output');
      const [name, value] = [output.header.slice(0, 13), output.header.slice(14)];
      expect(name).toBe('Authorization');
      const body = gzipSync(
        AUTH_LINES.map((line) => `${JSON.stringify({ message: line })}\n`).join(''),
      );
      const res = await request(app)
        .post(output.uri)
        .set(name, value)
        .set('Content-Type', 'application/x-ndjson')
        .set('Content-Encoding', 'gzip')
        .send(body)
        .expect(200);
      expect(ingestSummarySchema.parse(res.body)).toMatchObject({
        accepted: 2,
        rejected: 1,
        rejections: [{ line: 3, reason: 'host not allowed for this token' }],
      });
      const [host] = hostListSchema.parse((await request(app).get('/api/hosts')).body).items;
      expect(host).toMatchObject({
        name: 'Web-01',
        sources: ['linux_auth'],
        status: 'ok',
        eventsLast24h: 2,
        linesRejected: 1,
      });

      // Another source or another host is outside the token's scope.
      await request(app)
        .post('/api/ingest?source=apache_access&host=Web-01')
        .set(name, value)
        .type('text/plain')
        .send('x')
        .expect(403);
      await request(app)
        .post('/api/ingest?source=linux_auth&host=db-01')
        .set(name, value)
        .type('text/plain')
        .send('x')
        .expect(403);
    });

    it('gives a token that writes for its own host, not for one whose name extends it (S14-R08)', async () => {
      const web = await addHost(
        { ...LINUX_BODY, name: 'web', sources: ['linux_auth'] },
        'linux_auth',
      );
      await addHost({ ...LINUX_BODY, name: 'web.dmz', sources: ['linux_auth'] }, 'linux_auth');
      expect(web.created.token.hosts).toEqual(['web']);

      // A request in the other host's name is refused before its body is read.
      await request(app)
        .post('/api/ingest?source=linux_auth&host=web.dmz&ack=stored')
        .set(...web.header)
        .type('text/plain')
        .send('x')
        .expect(403);
      // So is a line that names it inside one of its own requests.
      const line = (host: string, second: number) =>
        JSON.stringify({
          message: `2026-11-30T09:00:0${second}.000000-05:00 ${host} sshd[811]: Failed password for root from 203.0.113.45 port 4000${second} ssh2`,
        });
      expect(await web.send([line('web', 1), line('web.dmz', 2), line('WEB', 3)])).toMatchObject({
        accepted: 2,
        rejected: 1,
        rejections: [{ line: 2, reason: 'host not allowed for this token' }],
      });
      expect(await hostNamed('web')).toMatchObject({ status: 'ok', eventsLast24h: 2 });
      // Nothing was heard from the other host: it still waits for its first event.
      expect(await hostNamed('web.dmz')).toMatchObject({
        status: 'waiting',
        lastSeenAt: null,
        eventsLast24h: 0,
        linesRejected: 0,
      });
    });

    it('adds a host that sends its systemd journal: each entry at the time the journal gave it', async () => {
      const app01 = await addHost(
        { ...LINUX_BODY, name: 'app-01', sources: ['journald'] },
        'journald',
      );
      expect(app01.created.token).toMatchObject({ sources: ['journald'], hosts: ['app-01'] });
      expect(app01.created.config.text).toContain('name: systemd');

      // A record as Fluent Bit's systemd input and the configuration's output give it: the
      // fields of the entry, without the journal's `__` ones, and the record's time.
      const entry = (host: string, second: number) =>
        JSON.stringify({
          _TRANSPORT: 'syslog',
          PRIORITY: '6',
          SYSLOG_FACILITY: '4',
          SYSLOG_IDENTIFIER: 'sshd',
          SYSLOG_PID: '811',
          MESSAGE: `Failed password for root from 203.0.113.45 port 4000${second} ssh2`,
          _PID: '811',
          _UID: '0',
          _COMM: 'sshd',
          _HOSTNAME: host,
          date: `2026-11-30T14:00:0${second}.250000Z`,
        });
      expect(
        await app01.send([entry('app-01', 1), entry('db-01', 2), entry('APP-01', 3)]),
      ).toMatchObject({
        accepted: 2,
        rejected: 1,
        rejections: [{ line: 2, reason: 'host not allowed for this token' }],
      });
      // Not the time they arrived: a backlog sent after an outage keeps its order.
      const { rows } = await db.pool.query<{ ts: Date; action: string; outcome: string }>(
        `SELECT ts, action, outcome FROM events WHERE source = 'journald' ORDER BY ts`,
      );
      expect(rows).toEqual([
        { ts: new Date('2026-11-30T14:00:01.250Z'), action: 'ssh_login', outcome: 'failure' },
        { ts: new Date('2026-11-30T14:00:03.250Z'), action: 'ssh_login', outcome: 'failure' },
      ]);
      expect(await hostNamed('app-01')).toMatchObject({ sources: ['journald'], linesRejected: 1 });

      // The token is the journal's: the auth log of the same host is outside its scope.
      await request(app)
        .post('/api/ingest?source=linux_auth&host=app-01')
        .set(...app01.header)
        .type('text/plain')
        .send('x')
        .expect(403);
      await db.pool.query(`DELETE FROM events WHERE source = 'journald'`);
    });

    it("gives a journal host a configuration that leaves Fluent Bit's own messages out (S14b-R01)", async () => {
      const app01 = await addHost(
        { ...LINUX_BODY, name: 'app-01', sources: ['journald'] },
        'journald',
      );
      // After a delivery Fluent Bit writes its status and the answer's body, and as a
      // service it writes them to the journal. Centinela takes them like any entry and
      // answers with a body again, so sending them would make two more, every flush.
      const own = fluentBitOwnEntries('app-01', '2026-11-30T14:00:05.250000Z');
      const answer = await app01.send(own.map((entry) => JSON.stringify(entry)));
      expect(answer).toMatchObject({ accepted: 2, rejected: 0 });
      expect(JSON.stringify(answer)).not.toBe('');

      // So the file tells Fluent Bit to leave its own entries out, and only those.
      const sshd = {
        SYSLOG_IDENTIFIER: 'sshd',
        MESSAGE: 'Failed password for root from 203.0.113.45 port 40001 ssh2',
        _COMM: 'sshd',
        _EXE: '/usr/sbin/sshd',
        _HOSTNAME: 'app-01',
      };
      const sent = [...own, sshd].filter((record) =>
        passesFilters(app01.created.config.text, 'ambar.journald', record),
      );
      expect(sent).toEqual([sshd]);
      await db.pool.query(`DELETE FROM events WHERE source = 'journald'`);
    });

    it('refuses a host that would send the auth log and the journal: each sign-in twice', async () => {
      const before = await tokenCount();
      const res = await request(app)
        .post('/api/hosts')
        .send({ ...LINUX_BODY, sources: ['journald', 'linux_auth'] })
        .expect(400);
      expect(JSON.stringify(res.body)).toContain(
        'linux_auth and journald carry the same events: choose one',
      );
      expect(await hostNamed('Web-01')).toBeUndefined();
      expect(await tokenCount()).toBe(before);
      expect(await auditRows('host.create')).toEqual([]);
    });

    it('takes a Windows computer by the full name in its events, in any letter case (S14-R08)', async () => {
      const windows = {
        system: 'windows',
        sources: ['windows_event'],
        channels: ['security'],
        serverUrl: 'https://siem.example.org',
      };
      // Added by its short name, the events of a computer in a domain are refused.
      const short = await addHost({ ...windows, name: 'pc-07' }, 'windows_event');
      expect(
        await short.send([failedLogon('PC-07.corp.example', 1), failedLogon('pc-07', 2)]),
      ).toMatchObject({
        accepted: 1,
        rejected: 1,
        rejections: [{ line: 1, reason: 'host not allowed for this token' }],
      });
      // Added by the name its events carry, they are stored.
      const full = await addHost({ ...windows, name: 'PC-07.corp.example' }, 'windows_event');
      expect(full.created.token.hosts).toEqual(['pc-07.corp.example']);
      expect(
        await full.send([
          failedLogon('PC-07.corp.example', 3),
          failedLogon('pc-07.CORP.example', 4),
        ]),
      ).toMatchObject({ accepted: 2, rejected: 0 });
    });

    it('adds a Windows host reading the channels chosen', async () => {
      const res = await request(app)
        .post('/api/hosts')
        .send({
          name: 'ws-0187',
          system: 'windows',
          sources: ['windows_event'],
          channels: ['security', 'sysmon'],
          serverUrl: 'https://siem.example.org/centinela',
        })
        .expect(201);
      const created = hostCreatedSchema.parse(res.body);
      expect(created.token.sources).toEqual(['windows_event']);
      expect(created.config.text).toContain('Security,Microsoft-Windows-Sysmon/Operational');
      expect(created.config.text).toContain(
        '"/centinela/api/ingest?source=windows_event&host=ws-0187&ack=stored"',
      );
    });

    it('adds a Windows host reading every channel offered', async () => {
      const res = await request(app)
        .post('/api/hosts')
        .send({
          name: 'ws-0187',
          system: 'windows',
          sources: ['windows_event'],
          channels: [...WINDOWS_CHANNELS],
          serverUrl: 'https://siem.example.org',
        })
        .expect(201);
      const { text } = hostCreatedSchema.parse(res.body).config;
      for (const channel of [
        'Security',
        'System',
        'Microsoft-Windows-PowerShell/Operational',
        'Microsoft-Windows-Windows Defender/Operational',
        'OpenSSH/Operational',
        'Microsoft-Windows-Sysmon/Operational',
      ]) {
        expect(text).toContain(channel);
      }
    });

    it.each([
      ['a server over plain HTTP', { serverUrl: 'http://siem.example.org' }],
      ['a server address with a line break', { serverUrl: 'https://siem.example.org/\nx: y' }],
      ['a server address with a password', { serverUrl: 'https://a:b@siem.example.org' }],
    ])('refuses %s before storing anything', async (_name, change) => {
      const before = await tokenCount();
      const res = await request(app)
        .post('/api/hosts')
        .send({ ...LINUX_BODY, ...change })
        .expect(400);
      expect(problemSchema.parse(res.body).errors?.[0]?.path).toBe('serverUrl');
      expect(await tokenCount()).toBe(before);
      expect(hostListSchema.parse((await request(app).get('/api/hosts')).body).items).toEqual([]);
      expect(await auditRows('host.create')).toEqual([]);
    });

    it.each(['.', '..'])('refuses the name %s, which no page could open (review)', async (name) => {
      const before = await tokenCount();
      const res = await request(app)
        .post('/api/hosts')
        .send({ ...LINUX_BODY, name })
        .expect(400);
      expect(problemSchema.parse(res.body).errors?.[0]?.path).toBe('name');
      expect(await tokenCount()).toBe(before);
      expect(hostListSchema.parse((await request(app).get('/api/hosts')).body).items).toEqual([]);
    });

    it('refuses a host when the active tokens are used up, and declares and audits nothing', async () => {
      await db.pool.query(
        `INSERT INTO ingest_tokens (id, label, token_hash, prefix, created_by)
         SELECT gen_random_uuid(), 'filler', sha256(gen_random_uuid()::text::bytea), 'cnt_', $2
           FROM generate_series(1, $1 - (SELECT count(*) FROM ingest_tokens WHERE revoked_at IS NULL))`,
        [MAX_ACTIVE_TOKENS, TEST_USERNAME],
      );
      try {
        const res = await request(app)
          .post('/api/hosts')
          .send({ ...LINUX_BODY, name: 'web-09' })
          .expect(409);
        expect(problemSchema.parse(res.body).detail).toMatch(/active tokens/);
        expect(hostListSchema.parse((await request(app).get('/api/hosts')).body).items).toEqual([]);
        expect(await auditRows('host.create')).toEqual([]);
        expect(await auditRows('token.create')).toEqual([]);
      } finally {
        await db.pool.query(`UPDATE ingest_tokens SET revoked_at = now() WHERE label = 'filler'`);
      }
    });

    it.each([
      ['a host name with a space', { name: 'web 01' }],
      ['a host name with a line break', { name: 'web-01\nservice:' }],
      ['a host name with a quote', { name: 'web-01"' }],
      ['a Windows source on Linux', { sources: ['windows_event'] }],
      ['a source twice', { sources: ['linux_auth', 'linux_auth'] }],
      ['no source', { sources: [] }],
      ['channels on Linux', { channels: ['security'] }],
      ['Windows without channels', { system: 'windows', sources: ['windows_event'] }],
      ['an unknown key', { token: 'cnt_mine' }],
    ])('refuses %s', async (_name, change) => {
      const before = await tokenCount();
      await request(app)
        .post('/api/hosts')
        .send({ ...LINUX_BODY, ...change })
        .expect(400);
      expect(await tokenCount()).toBe(before);
    });
  });

  describe('one that was added and has not sent anything (S54)', () => {
    const add = async (body: object = LINUX_BODY) =>
      hostCreatedSchema.parse((await request(app).post('/api/hosts').send(body).expect(201)).body);
    const valid = async () => {
      const { rows } = await db.pool.query<{ id: string }>(
        `SELECT id FROM ingest_tokens WHERE revoked_at IS NULL AND label = 'host Web-01'`,
      );
      return rows.map(({ id }) => id);
    };
    beforeEach(async () => {
      await db.pool.query('UPDATE ingest_tokens SET revoked_at = now() WHERE revoked_at IS NULL');
    });

    it('is prepared again with another key, and the one that nobody used is not valid', async () => {
      const [lost, used] = [await add(), await add()];
      await db.pool.query('UPDATE ingest_tokens SET last_used_at = now() WHERE id = $1', [
        used.token.id,
      ]);
      const again = await add({ ...LINUX_BODY, again: true });
      expect((await valid()).toSorted()).toEqual([used.token.id, again.token.id].toSorted());
      expect(await auditRows('token.revoke')).toEqual([
        {
          actor: TEST_USERNAME,
          target: lost.token.id,
          details: { label: 'host Web-01', prefix: lost.token.prefix },
        },
      ]);
      // Added once more without saying so, as for another file of the same machine, all stay.
      await add();
      expect(await valid()).toHaveLength(3);
    });

    it('is taken out with its key, and one that sent something is not', async () => {
      const { token } = await add();
      await request(app).delete('/api/hosts/Web-01').expect(204);
      expect(await hostNamed('Web-01')).toBeUndefined();
      expect(await valid()).toEqual([]);
      expect(await auditRows('host.delete')).toMatchObject([
        { actor: TEST_USERNAME, target: 'Web-01' },
      ]);
      expect((await auditRows('token.revoke')).map(({ target }) => target)).toEqual([token.id]);
      await request(app).delete('/api/hosts/Web-01').expect(404);

      await add();
      // A file that somebody uploaded is not the machine that sends.
      await seen('Web-01', new Date(), 'upload');
      await request(app).delete('/api/hosts/Web-01').expect(204);
      await add();
      await seen('Web-01', new Date());
      const refused = await request(app).delete('/api/hosts/Web-01').expect(409);
      expect(problemSchema.parse(refused.body).detail).toBe('It has sent something, so it stays');
      expect(await hostNamed('Web-01')).toMatchObject({ status: 'ok' });
      expect(await valid()).toHaveLength(1);
    });
  });

  describe('a web log (S68)', () => {
    const body = { ...LINUX_BODY, sources: ['journald', 'caddy_access', 'nginx_access'] };
    const nginx = (request: string) =>
      JSON.stringify({
        message: `198.51.100.7 - - [30/Nov/2026:09:00:01 -0500] ${request}`,
      });

    beforeEach(async () => {
      await db.pool.query('UPDATE ingest_tokens SET revoked_at = now() WHERE revoked_at IS NULL');
    });

    it('that was chosen and never came is told, whatever else comes', async () => {
      const { created, header, send } = await addHost(body, 'nginx_access');
      expect(created.host).toMatchObject({
        status: 'waiting',
        sources: [],
        awaited: ['caddy_access', 'journald', 'nginx_access'],
      });
      const entry = JSON.stringify({
        date: '2026-11-30T14:00:05.250000Z',
        _HOSTNAME: 'web-01',
        SYSLOG_IDENTIFIER: 'sshd',
        MESSAGE: 'Failed password for root from 203.0.113.45 port 40001 ssh2',
      });
      await request(app)
        .post('/api/ingest?source=journald&host=Web-01')
        .set(...header)
        .set('Content-Type', 'application/x-ndjson')
        .send(entry)
        .expect(200);
      expect(await hostNamed('Web-01')).toMatchObject({
        status: 'ok',
        sources: ['journald'],
        awaited: ['caddy_access', 'nginx_access'],
      });
      // One that nobody can read came too, and is told in another place (S59).
      expect(await send([nginx('something else')])).toMatchObject({ accepted: 0, rejected: 1 });
      expect(await hostNamed('Web-01')).toMatchObject({ awaited: ['caddy_access'] });
      // With no key of its own there is nothing to wait for.
      await request(app).post('/api/hosts/Web-01/retire').expect(200);
      expect(await hostNamed('Web-01')).toMatchObject({ status: 'retired', awaited: [] });
    });

    it('is not waited for when the key is of any log, or of other hosts too', async () => {
      await seen('web-01', new Date());
      for (const scope of [
        { label: 'any log', hosts: ['web-01'] },
        { label: 'two', hosts: ['web-01', 'db-01'], sources: ['nginx_access'] },
        { label: 'all of them', hosts: ['web-*'], sources: ['nginx_access'] },
        { label: 'any host', sources: ['nginx_access'] },
      ]) {
        await request(app).post('/api/tokens').send(scope).expect(201);
      }
      expect(await hostNamed('web-01')).toMatchObject({ status: 'ok', awaited: [] });
    });

    it('is read where it was said to be, which the audit log keeps', async () => {
      const paths = { nginx_access: ['/opt/npm/data/logs/*_access.log', '/srv/tienda/acceso.log'] };
      const { created } = await addHost({ ...body, paths }, 'nginx_access');
      const { inputs } = z
        .object({
          pipeline: z.object({
            inputs: z.array(z.object({ tag: z.string(), path: z.string().optional() })),
          }),
        })
        .parse(parse(created.config.text)).pipeline;
      expect(Object.fromEntries(inputs.map(({ tag, path }) => [tag, path]))).toEqual({
        'ambar.caddy_access': '/var/log/caddy/*access*.log',
        'ambar.journald': undefined,
        'ambar.nginx_access': '/opt/npm/data/logs/*_access.log,/srv/tienda/acceso.log',
      });
      expect((await auditRows('host.create'))[0]?.details).toMatchObject({ paths });
    });

    it('is not taken from a place that is no path, or of a log that was not chosen', async () => {
      const before = await tokenCount();
      for (const [paths, why] of [
        [{ nginx_access: ['/var/log/a.log,/etc/shadow'] }, 'a path begins with'],
        [{ nginx_access: ['/var/log/../../etc/shadow'] }, 'without'],
        [{ nginx_access: [] }, 'nginx_access'],
        [{ apache_access: ['/var/log/a.log'] }, 'apache_access is not among the sources'],
        [{ journald: ['/var/log/journal'] }, 'journald'],
        [
          { nginx_access: ['/var/log/a.log'], caddy_access: ['/var/log/a.log'] },
          'a path is listed twice',
        ],
      ] as const) {
        const res = await request(app)
          .post('/api/hosts')
          .send({ ...body, paths })
          .expect(400);
        expect(JSON.stringify(res.body)).toContain(why);
      }
      await request(app)
        .post('/api/hosts')
        .send({
          name: 'pc-01',
          system: 'windows',
          sources: ['windows_event'],
          channels: ['security'],
          paths: { nginx_access: ['/var/log/a.log'] },
          serverUrl: 'https://siem.example.org',
        })
        .expect(400);
      expect(await tokenCount()).toBe(before);
    });
  });

  describe('one that is not going to send any more (S67)', () => {
    beforeEach(async () => {
      await db.pool.query('UPDATE ingest_tokens SET revoked_at = now() WHERE revoked_at IS NULL');
    });

    const retire = async (name: string) =>
      hostRetiredSchema.parse(
        (await request(app).post(`/api/hosts/${name}/retire`).expect(200)).body,
      );
    const LINE = AUTH_LINES.slice(0, 1).map((line) => JSON.stringify({ message: line }));
    /** As if it had sent for the last time some seconds after it was retired. */
    const sentAfter = (name: string, seconds: number) =>
      db.pool.query(
        `UPDATE ingest_streams s SET last_seen_at = h.retired_at + make_interval(secs => $2)
           FROM hosts h WHERE h.name = $1 AND s.host = $1`,
        [name, seconds],
      );

    it('has no key that is valid, and what it sent stays', async () => {
      const { created, header, send } = await addHost(LINUX_BODY, 'linux_auth');
      expect(await send(LINE)).toMatchObject({ accepted: 1 });
      // Another one, that somebody made by hand for the same machine.
      const byHand = await request(app)
        .post('/api/tokens')
        .send({ label: 'copies of web-01', hosts: ['web-01'] })
        .expect(201);
      const { host, ...done } = await retire('Web-01');
      expect(done).toEqual({ revoked: 2, stillAllowed: [] });
      expect(host).toMatchObject({
        name: 'Web-01',
        status: 'retired',
        retiredBy: TEST_USERNAME,
        silentAfterSeconds: 86_400,
        eventsLast24h: 1,
      });
      expect(Date.now() - Date.parse(host.retiredAt ?? '')).toBeLessThan(60_000);
      await request(app)
        .post('/api/ingest?source=linux_auth&host=Web-01')
        .set(...header)
        .set('Content-Type', 'text/plain')
        .send(AUTH_LINES[0])
        .expect(401);
      expect(await hostNamed('Web-01')).toEqual(host);

      expect(await auditRows('host.retire')).toEqual([
        { actor: TEST_USERNAME, target: 'Web-01', details: { revoked: 2 } },
      ]);
      const { id } = z.object({ token: z.object({ id: z.string() }) }).parse(byHand.body).token;
      expect((await auditRows('token.revoke')).map(({ target }) => target).toSorted()).toEqual(
        [created.token.id, id].toSorted(),
      );
      // Said again, it is still of when it was.
      expect(await retire('Web-01')).toEqual({ host, revoked: 0, stillAllowed: [] });
      expect(await auditRows('host.retire')).toHaveLength(1);
    });

    it('says which keys can still send in its name, and does not touch them', async () => {
      const { rows } = await db.pool.query<{ id: string }>(
        `INSERT INTO ingest_tokens (id, label, token_hash, prefix, created_by, allowed_hosts)
         VALUES (gen_random_uuid(), 'all the web servers', '\\x01', 'cnt_shared', 'admin', '{web-*}'),
                (gen_random_uuid(), 'the one of before', '\\x02', 'cnt_before', 'admin', '{}')
         RETURNING id`,
      );
      const [shared, before] = rows.map(({ id }) => id);
      await db.pool.query('UPDATE ingest_tokens SET revoked_at = now() WHERE id = $1', [before]);
      for (const token of [shared, before, null]) {
        await db.pool.query(
          `INSERT INTO ingest_streams (id, kind, token_id, source, host, last_seen_at)
           VALUES (gen_random_uuid(), 'token', $1, 'linux_auth', 'web-01', now())`,
          [token],
        );
      }
      const { host, ...done } = await retire('web-01');
      expect(host.status).toBe('retired');
      expect(done).toEqual({
        revoked: 0,
        stillAllowed: [
          { by: 'token', label: 'all the web servers' },
          { by: 'environment', label: null },
        ],
      });
      expect(await auditRows('host.retire')).toEqual([
        {
          actor: TEST_USERNAME,
          target: 'web-01',
          details: { revoked: 0, stillAllowed: ['all the web servers', 'environment'] },
        },
      ]);
      expect(await auditRows('token.revoke')).toEqual([]);
    });

    it('says when a connector goes on asking for its log', async () => {
      await db.pool.query(
        `INSERT INTO connectors (id, kind, name, settings, credentials)
         VALUES (gen_random_uuid(), 'm365', 'office', '{}', $1)`,
        [Buffer.alloc(40)],
      );
      try {
        await seen('office', new Date(), 'connector');
        expect((await retire('office')).stillAllowed).toEqual([{ by: 'connector', label: null }]);
      } finally {
        await db.pool.query('DELETE FROM connectors');
      }
    });

    it('is a host again when it sends again', async () => {
      await seen('web-01', new Date(Date.now() - 5_000));
      const { host } = await retire('web-01');
      // What was on its way.
      await sentAfter('web-01', 50);
      expect(await hostNamed('web-01')).toMatchObject({ status: 'retired' });
      await sentAfter('web-01', 70);
      expect(await hostNamed('web-01')).toMatchObject({ status: 'ok', retiredAt: host.retiredAt });
      // And it can be retired again, from now.
      await db.pool.query(`UPDATE hosts SET retired_at = retired_at - interval '1 hour'`);
      await sentAfter('web-01', 3_000);
      const { host: again } = await retire('web-01');
      expect(again.status).toBe('retired');
      expect(Date.parse(again.retiredAt ?? '')).toBeGreaterThan(Date.parse(host.retiredAt ?? ''));
      expect(await auditRows('host.retire')).toHaveLength(2);
    });

    it('is waited for when it is added again, whatever it had sent before', async () => {
      await seen('Web-01', new Date(Date.now() - 10 * 86_400_000));
      expect(await hostNamed('Web-01')).toMatchObject({ status: 'silent' });
      await retire('Web-01');
      const { created, send } = await addHost(LINUX_BODY, 'linux_auth');
      expect(created.host).toMatchObject({
        status: 'waiting',
        retiredAt: null,
        retiredBy: null,
      });
      expect(created.host.lastSeenAt).not.toBeNull();
      // It has sent something, so it is not one that can be taken out as if it had never been.
      await request(app).delete('/api/hosts/Web-01').expect(409);
      await send(LINE);
      expect(await hostNamed('Web-01')).toMatchObject({ status: 'ok' });
    });

    it('is not one that nobody knows, nor one that never sent anything', async () => {
      await request(app).post('/api/hosts/nobody/retire').expect(404);
      await addHost(LINUX_BODY, 'linux_auth');
      const refused = await request(app).post('/api/hosts/Web-01/retire').expect(409);
      expect(problemSchema.parse(refused.body).detail).toBe(
        'It has never sent anything, so it can be taken out',
      );
      await request(app).post('/api/hosts/a%20b/retire').expect(400);
      expect(await auditRows('host.retire')).toEqual([]);
    });
  });

  it('names and scopes a host token', () => {
    expect(hostTokenLabel('web-01')).toBe('host web-01');
    const long = hostTokenLabel('x'.repeat(255));
    expect(long).toHaveLength(100);
    expect(long.endsWith('…')).toBe(true);
    // Its own name and no other: no `pc-07.*` (S14-R08).
    expect(hostTokenScope('PC-07')).toEqual(['pc-07']);
    expect(hostTokenScope('PC-07.Corp.Example')).toEqual(['pc-07.corp.example']);
  });
});
