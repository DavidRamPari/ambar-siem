import { randomUUID } from 'node:crypto';
import type { FieldValue, NormalizedEvent } from '@centinela/shared';
import { PG_MIGRATE_LOCK_ID, runner } from 'node-pg-migrate';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { ArchiveFile } from '../../src/archive/files.js';
import { recordAudit } from '../../src/auth/audit.js';
import { createPgAlertSink } from '../../src/db/alert-sink.js';
import { recentSenders } from '../../src/db/arrivals.js';
import { getCase, openCase } from '../../src/db/cases.js';
import { noteFiles, readArchivedDays, readDayFiles } from '../../src/db/event-archives.js';
import { NAMES, storedName } from '../../src/db/event-fields.js';
import { getEvent, listEvents } from '../../src/db/events-read.js';
import { createEventStore } from '../../src/db/events-write.js';
import { createException, exceptionsInForce } from '../../src/db/exceptions.js';
import { readHunt, writeNewHunt } from '../../src/db/hunts.js';
import {
  MIGRATIONS_TABLE,
  migrationsDir,
  NewerDatabaseError,
  newerMigrations,
  runMigrations,
} from '../../src/db/migrate.js';
import { ownRules, versionsOf, writeVersion } from '../../src/db/own-rules.js';
import { loadRuleState, saveRuleState } from '../../src/db/rule-state.js';
import { withTransaction } from '../../src/db/sql.js';
import { createStreamRegistry } from '../../src/db/streams.js';
import { createRecords } from '../../src/records/index.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { testCandidate, testEvent } from '../helpers/seed.js';
import { confusingEvents, corpus } from './event-corpus.js';

describe('migrations', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  async function columns(table: string): Promise<Record<string, string>> {
    const { rows } = await db.pool.query<{ column_name: string; data_type: string }>(
      `SELECT column_name, data_type FROM information_schema.columns
        WHERE table_schema = $1 AND table_name = $2`,
      [db.schema, table],
    );
    return Object.fromEntries(rows.map((r) => [r.column_name, r.data_type]));
  }

  it('knows a database that a newer version left (S58)', async () => {
    const { databaseUrl, schema } = db;
    expect(await newerMigrations({ databaseUrl, schema })).toEqual([]);
    // One where Ámbar never was has nothing newer.
    expect(await newerMigrations({ databaseUrl, schema: 'nobody_made_it' })).toEqual([]);
    const next = '999_what-comes-later';
    await db.pool.query(`INSERT INTO ${MIGRATIONS_TABLE} (name, run_on) VALUES ($1, now())`, [
      next,
    ]);
    try {
      expect(await newerMigrations({ databaseUrl, schema })).toEqual([next]);
      expect(new NewerDatabaseError([next]).message).toContain(`does not know: ${next}. Start`);
      // What there was before: it goes on as if nothing had happened.
      expect(await runMigrations({ databaseUrl, schema })).toEqual([]);
    } finally {
      await db.pool.query(`DELETE FROM ${MIGRATIONS_TABLE} WHERE name = $1`, [next]);
    }
  });

  it('creates every table from ARCHITECTURE §8 (and S6) in the target schema', async () => {
    const { rows } = await db.pool.query<{ table_name: string }>(
      `SELECT table_name FROM information_schema.tables WHERE table_schema = $1 ORDER BY table_name`,
      [db.schema],
    );
    expect(rows.map((r) => r.table_name)).toEqual([
      'account_identities',
      'account_recovery_codes',
      'accounts',
      'action_runs',
      'actions',
      'alert_events',
      'alerts',
      'api_keys',
      'audit_log',
      'backups',
      'case_alerts',
      'case_entries',
      'case_tasks',
      'cases',
      'connector_records',
      'connectors',
      'destinations',
      'detector_checkpoints',
      'devices',
      'entities',
      'event_archives',
      'event_day_addresses',
      'event_day_counts',
      'event_day_users',
      'event_restores',
      'events',
      'events_other',
      'health_samples',
      'hosts',
      'hunts',
      'indicator_lists',
      'indicators',
      'ingest_streams',
      'ingest_tokens',
      'messages',
      'notices',
      'own_rules',
      'passkeys',
      'pgmigrations',
      'record_links',
      'rule_exceptions',
      'rule_state',
      'saved_searches',
      'sessions',
      'set_aside',
      'spent_challenges',
      'tenants',
      'unread_lines',
    ]);
  });

  it('creates the expected columns and types', async () => {
    expect(await columns('events')).toEqual({
      id: 'uuid',
      ts: 'timestamp with time zone',
      ingested_at: 'timestamp with time zone',
      source: 'text',
      host: 'text',
      category: 'text',
      action: 'text',
      outcome: 'text',
      user_name: 'text',
      src_ip: 'inet',
      src_port: 'integer',
      message: 'text',
      fields: 'jsonb',
      stream_id: 'uuid',
      tenant_id: 'uuid',
      fields_version: 'smallint',
      fields_absent: 'ARRAY',
    });
    expect(Object.keys(await columns('alerts')).sort()).toEqual(
      [
        'id',
        'rule_id',
        'rule_title',
        'rule_type',
        'level',
        'status',
        'resolution',
        'note',
        'dedup_key',
        'group_key',
        'host',
        'techniques',
        'tactics',
        'entities',
        'first_seen',
        'last_seen',
        'matched_at',
        'count',
        'author',
        'rule_url',
        'license',
        'created_at',
        'untold',
        'updated_at',
        'tenant_id',
      ].sort(),
    );
    expect(await columns('alert_events')).toEqual({
      alert_id: 'uuid',
      event_id: 'uuid',
      tenant_id: 'uuid',
    });
    expect(await columns('rule_state')).toEqual({
      rule_id: 'text',
      enabled: 'boolean',
      level: 'text',
      updated_at: 'timestamp with time zone',
      tenant_id: 'uuid',
    });
  });

  it('creates the tables of live detection with one default organization (S12)', async () => {
    expect(await columns('tenants')).toEqual({
      id: 'uuid',
      slug: 'text',
      name: 'text',
      created_at: 'timestamp with time zone',
    });
    const { rows } = await db.pool.query<{ id: string; slug: string }>(
      'SELECT id, slug FROM tenants',
    );
    expect(rows).toEqual([{ id: '00000000-0000-7000-8000-000000000001', slug: 'default' }]);
    expect(await columns('ingest_streams')).toEqual({
      id: 'uuid',
      tenant_id: 'uuid',
      kind: 'text',
      token_id: 'uuid',
      source: 'text',
      host: 'text',
      first_seen_at: 'timestamp with time zone',
      last_seen_at: 'timestamp with time zone',
      last_event_ts: 'timestamp with time zone',
      accepted: 'bigint',
      rejected: 'bigint',
      late: 'bigint',
      // Migration 018 (S29): what it sends.
      arrivals: 'jsonb',
    });
    expect(await columns('detector_checkpoints')).toEqual({
      tenant_id: 'uuid',
      name: 'text',
      position: 'uuid',
      state: 'bytea',
      state_version: 'integer',
      updated_at: 'timestamp with time zone',
    });
    // Migration 005 (S11): the scope of a token.
    expect(await columns('ingest_tokens')).toMatchObject({
      allowed_sources: 'ARRAY',
      allowed_hosts: 'ARRAY',
    });
  });

  it('gives tokens created before migration 005 an empty scope, which allows everything', async () => {
    await db.pool.query(
      `INSERT INTO ingest_tokens (id, label, token_hash, prefix, created_by)
       VALUES ('01930f6e-8a4b-7c2d-9e1f-0000000000a1', 'old', '\\x00', 'cnt_old', 'admin')`,
    );
    const { rows } = await db.pool.query<{ allowed_sources: string[]; allowed_hosts: string[] }>(
      `SELECT allowed_sources, allowed_hosts FROM ingest_tokens WHERE label = 'old'`,
    );
    expect(rows).toEqual([{ allowed_sources: [], allowed_hosts: [] }]);
    await db.pool.query(`DELETE FROM ingest_tokens WHERE label = 'old'`);
  });

  it('keeps one stream per delivery path, also without a token', async () => {
    const insert = (id: string, kind: string) =>
      db.pool.query(
        `INSERT INTO ingest_streams (id, kind, source, host) VALUES ($1, $2, 'linux_auth', 'web-01')`,
        [id, kind],
      );
    await insert('01930f6e-8a4b-7c2d-9e1f-000000000001', 'token');
    // token_id is null in both rows: NULLS NOT DISTINCT makes them the same path.
    await expect(insert('01930f6e-8a4b-7c2d-9e1f-000000000002', 'token')).rejects.toThrow(
      /ingest_streams_path_idx/,
    );
    await insert('01930f6e-8a4b-7c2d-9e1f-000000000003', 'upload');
    await expect(insert('01930f6e-8a4b-7c2d-9e1f-000000000004', 'agent')).rejects.toThrow(
      /check constraint/,
    );
    await db.pool.query('DELETE FROM ingest_streams');
  });

  it('creates the connectors table with its checks (S17)', async () => {
    expect(await columns('connectors')).toEqual({
      tenant_id: 'uuid',
      id: 'uuid',
      kind: 'text',
      name: 'text',
      settings: 'jsonb',
      credentials: 'bytea',
      enabled: 'boolean',
      position: 'jsonb',
      last_run_at: 'timestamp with time zone',
      last_success_at: 'timestamp with time zone',
      last_error_code: 'text',
      last_error: 'text',
      last_error_at: 'timestamp with time zone',
      failures: 'integer',
      next_run_at: 'timestamp with time zone',
      created_at: 'timestamp with time zone',
      updated_at: 'timestamp with time zone',
    });
    const insert = (id: string, kind: string, name: string, credentials = Buffer.alloc(40, 1)) =>
      db.pool.query(
        `INSERT INTO connectors (id, kind, name, settings, credentials) VALUES ($1, $2, $3, '{}', $4)`,
        [id, kind, name, credentials],
      );
    await insert('01930f6e-8a4b-7c2d-9e1f-0000000000c1', 'm365', 'm365-andes');
    await expect(
      insert('01930f6e-8a4b-7c2d-9e1f-0000000000c2', 'm365', 'm365-andes'),
    ).rejects.toThrow(/connectors_tenant_id_name_key/);
    for (const [kind, name, size] of [
      ['gws', 'x', 40],
      ['m365', 'Upper', 40],
      ['m365', '-x', 40],
      ['m365', 'x', 10],
    ] as const) {
      await expect(
        insert('01930f6e-8a4b-7c2d-9e1f-0000000000c3', kind, name, Buffer.alloc(size, 1)),
      ).rejects.toThrow(/check constraint/);
    }
    await db.pool.query('DELETE FROM connectors');
  });

  it('creates the table of the records a connector stored (S17-R15)', async () => {
    expect(await columns('connector_records')).toEqual({
      tenant_id: 'uuid',
      connector_id: 'uuid',
      record_id: 'uuid',
      stored_at: 'timestamp with time zone',
    });
    const connector = '01930f6e-8a4b-7c2d-9e1f-0000000000e1';
    const record = '0f1e2d3c-4b5a-4687-9a0b-000000000001';
    const remember = (connectorId: string, recordId: string) =>
      db.pool.query(
        'INSERT INTO connector_records (connector_id, record_id, stored_at) VALUES ($1, $2, now())',
        [connectorId, recordId],
      );
    // A row belongs to a connector that exists.
    await expect(remember(connector, record)).rejects.toThrow(/foreign key/);
    await db.pool.query(
      `INSERT INTO connectors (id, kind, name, settings, credentials) VALUES ($1, 'm365', 'm365-andes', '{}', $2)`,
      [connector, Buffer.alloc(40, 1)],
    );
    await remember(connector, record);
    // Once for each record of a connector, and only a GUID.
    await expect(remember(connector, record)).rejects.toThrow(/connector_records_pkey/);
    await expect(remember(connector, 'not-a-guid')).rejects.toThrow(/invalid input syntax/);
    // The rows go with their connector.
    await db.pool.query('DELETE FROM connectors');
    expect((await db.pool.query('SELECT 1 FROM connector_records')).rowCount).toBe(0);
  });

  it('creates the hosts an analyst states, and accepts system alerts (S14)', async () => {
    expect(await columns('hosts')).toEqual({
      tenant_id: 'uuid',
      name: 'text',
      silent_after_seconds: 'integer',
      note: 'text',
      created_at: 'timestamp with time zone',
      updated_at: 'timestamp with time zone',
      // S67
      retired_at: 'timestamp with time zone',
      retired_by: 'text',
      expected_since: 'timestamp with time zone',
    });
    await db.pool.query(`INSERT INTO hosts (name) VALUES ('web-01')`);
    const { rows } = await db.pool.query<{ silent_after_seconds: number; tenant_id: string }>(
      `SELECT silent_after_seconds, tenant_id FROM hosts WHERE name = 'web-01'`,
    );
    expect(rows).toEqual([
      { silent_after_seconds: 86_400, tenant_id: '00000000-0000-7000-8000-000000000001' },
    ]);
    await expect(db.pool.query(`INSERT INTO hosts (name) VALUES ('web-01')`)).rejects.toThrow(
      /hosts_pkey/,
    );
    for (const seconds of [59, 31_536_001]) {
      await expect(
        db.pool.query(`INSERT INTO hosts (name, silent_after_seconds) VALUES ('x', $1)`, [seconds]),
      ).rejects.toThrow(/check constraint/);
    }
    await db.pool.query(`INSERT INTO hosts (name, silent_after_seconds) VALUES ('laptop', NULL)`);
    await expect(
      db.pool.query(`INSERT INTO hosts (name, note) VALUES ('y', $1)`, ['n'.repeat(1001)]),
    ).rejects.toThrow(/check constraint/);
    await db.pool.query('DELETE FROM hosts');

    const alert = (id: string, type: string) =>
      db.pool.query(
        `INSERT INTO alerts (id, rule_id, rule_title, rule_type, level, dedup_key, first_seen, last_seen)
         VALUES ($1, 'centinela-host-silent', 't', $2, 'medium', 'k', now(), now())`,
        [id, type],
      );
    await alert('01930f6e-8a4b-7c2d-9e1f-0000000000b1', 'system');
    await expect(alert('01930f6e-8a4b-7c2d-9e1f-0000000000b2', 'monitor')).rejects.toThrow(
      /check constraint/,
    );
    await db.pool.query('DELETE FROM alerts');
  });

  it('creates the indexes', async () => {
    const { rows } = await db.pool.query<{ indexname: string }>(
      `SELECT indexname FROM pg_indexes WHERE schemaname = $1`,
      [db.schema],
    );
    const names = rows.map((r) => r.indexname);
    expect(names).toEqual(
      expect.arrayContaining([
        'events_pkey',
        'events_id_idx',
        'events_src_ip_ts_idx',
        'events_user_ts_idx',
        'events_words',
        'alerts_last_seen_idx',
        'alerts_status_level_idx',
        'alerts_rule_idx',
        'alerts_dedup_open_idx',
        'alerts_techniques_idx',
      ]),
    );
  });

  it('enforces the CHECK constraints', async () => {
    await expect(
      db.pool.query(
        `INSERT INTO alerts (id, rule_id, rule_title, rule_type, level, dedup_key, first_seen, last_seen)
         VALUES ($1, 'r', 't', 'sigma', 'severe', 'k', now(), now())`,
        ['01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f'],
      ),
    ).rejects.toThrow(/check constraint/);
  });

  it('is a no-op when run again', async () => {
    expect(await runMigrations({ databaseUrl: db.databaseUrl, schema: db.schema })).toEqual([]);
  });
});

describe('migrations 006 (S14) and 007 (S17)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
    // These tests go up and down between 006 and 008; what came later goes down first.
    await downPast(db, '009_event-host-index');
  });
  afterAll(() => db.cleanup());

  const migrate = (direction: 'up' | 'down') =>
    runner({
      databaseUrl: db.databaseUrl,
      dir: migrationsDir,
      direction,
      count: 1,
      migrationsTable: MIGRATIONS_TABLE,
      schema: db.schema,
      checkOrder: true,
      singleTransaction: true,
      // node-pg-migrate takes one advisory lock per database, not per schema, and every
      // database test file migrates its own schema while this one runs. Wait for the lock,
      // as runMigrations does: the default fails when another file holds it.
      advisoryLockMode: 'wait',
      log: () => undefined,
    });

  it('waits when another migration holds the lock of the database', async () => {
    const other = new pg.Client({ connectionString: db.databaseUrl });
    await other.connect();
    try {
      await other.query('SELECT pg_advisory_lock($1)', [PG_MIGRATE_LOCK_ID]);
      const down = migrate('down').then(
        (ran) => ({ ran: ran.map((m) => m.name) }),
        (error: unknown) => ({ error }),
      );
      const waiting = new Promise<'waiting'>((resolve) => {
        setTimeout(() => resolve('waiting'), 200);
      });
      expect(await Promise.race([down, waiting])).toBe('waiting');
      await other.query('SELECT pg_advisory_unlock($1)', [PG_MIGRATE_LOCK_ID]);
      expect(await down).toEqual({ ran: ['008_connector-records'] });
    } finally {
      // Ending the session releases the lock if the test stopped before it did.
      await other.end();
    }
    expect((await migrate('up')).map((m) => m.name)).toEqual(['008_connector-records']);
  });

  it('goes down, removing hosts and system alerts, and up again', async () => {
    await db.pool.query(`INSERT INTO hosts (name) VALUES ('web-01')`);
    await db.pool.query(
      `INSERT INTO alerts (id, rule_id, rule_title, rule_type, level, dedup_key, first_seen, last_seen)
       VALUES ('01930f6e-8a4b-7c2d-9e1f-0000000000c1', 'centinela-host-silent', 't', 'system',
               'medium', 'k', now(), now()),
              ('01930f6e-8a4b-7c2d-9e1f-0000000000c2', 'r', 't', 'sigma', 'medium', 'k', now(), now())`,
    );
    // Migrations 007 (S17) and 008 (S17-R15) came after it and go down first.
    expect((await migrate('down')).map((m) => m.name)).toEqual(['008_connector-records']);
    expect((await migrate('down')).map((m) => m.name)).toEqual(['007_connectors']);
    expect((await migrate('down')).map((m) => m.name)).toEqual(['006_hosts']);
    const { rows } = await db.pool.query<{ rule_type: string }>('SELECT rule_type FROM alerts');
    expect(rows).toEqual([{ rule_type: 'sigma' }]);
    await expect(db.pool.query('SELECT 1 FROM hosts')).rejects.toThrow(/does not exist/);
    expect((await migrate('up')).map((m) => m.name)).toEqual(['006_hosts']);
    expect((await migrate('up')).map((m) => m.name)).toEqual(['007_connectors']);
    expect((await migrate('up')).map((m) => m.name)).toEqual(['008_connector-records']);
    await db.pool.query(`INSERT INTO hosts (name) VALUES ('web-01')`);
  });

  it('008 (S17-R15) goes down keeping the connector and what it stored, and up again', async () => {
    const connector = '01930f6e-8a4b-7c2d-9e1f-0000000000f1';
    await db.pool.query(
      `INSERT INTO connectors (id, kind, name, settings, credentials, position)
       VALUES ($1, 'm365', 'm365-andes', '{}', $2, '{"version": 1}')`,
      [connector, Buffer.alloc(40, 1)],
    );
    await db.pool.query(
      `INSERT INTO connector_records (connector_id, record_id, stored_at)
       VALUES ($1, '0f1e2d3c-4b5a-4687-9a0b-000000000001', now())`,
      [connector],
    );
    await db.pool.query(
      `INSERT INTO events (id, ts, source, host, category, action, outcome, message, fields)
       VALUES ('01930f6e-8a4b-7c2d-9e1f-0000000000f2', now(), 'm365_audit', 'm365-andes',
               'authentication', 'm365_signin', 'failure', 'm',
               '{"Id": "0f1e2d3c-4b5a-4687-9a0b-000000000001"}')`,
    );
    expect((await migrate('down')).map((m) => m.name)).toEqual(['008_connector-records']);
    await expect(db.pool.query('SELECT 1 FROM connector_records')).rejects.toThrow(
      /does not exist/,
    );
    const kept = await db.pool.query<{ position: unknown }>('SELECT position FROM connectors');
    expect(kept.rows).toEqual([{ position: { version: 1 } }]);
    expect((await db.pool.query(`SELECT 1 FROM events WHERE source = 'm365_audit'`)).rowCount).toBe(
      1,
    );
    expect((await migrate('up')).map((m) => m.name)).toEqual(['008_connector-records']);
    expect((await db.pool.query('SELECT 1 FROM connector_records')).rowCount).toBe(0);
    await db.pool.query(`DELETE FROM events WHERE source = 'm365_audit'`);
    await db.pool.query('DELETE FROM connectors');
  });

  it('007 (S17) goes down keeping what connectors stored and the audit log, and up again', async () => {
    await db.pool.query(
      `INSERT INTO connectors (id, kind, name, settings, credentials)
       VALUES ('01930f6e-8a4b-7c2d-9e1f-0000000000d1', 'm365', 'm365-andes', '{}', $1)`,
      [Buffer.alloc(40, 1)],
    );
    await db.pool.query(
      `INSERT INTO ingest_streams (id, kind, source, host)
       VALUES ('01930f6e-8a4b-7c2d-9e1f-0000000000d2', 'connector', 'm365_audit', 'm365-andes')`,
    );
    await db.pool.query(
      `INSERT INTO audit_log (id, at, actor, action, target, details)
       VALUES ('01930f6e-8a4b-7c2d-9e1f-0000000000d3', now(), 'analyst', 'connector.create', 'x', '{}')`,
    );
    expect((await migrate('down')).map((m) => m.name)).toEqual(['008_connector-records']);
    expect((await migrate('down')).map((m) => m.name)).toEqual(['007_connectors']);
    await expect(db.pool.query('SELECT 1 FROM connectors')).rejects.toThrow(/does not exist/);
    const streams = await db.pool.query(`SELECT 1 FROM ingest_streams WHERE kind = 'connector'`);
    const audit = await db.pool.query(`SELECT 1 FROM audit_log WHERE action = 'connector.create'`);
    expect([streams.rowCount, audit.rowCount]).toEqual([1, 1]);
    expect((await migrate('up')).map((m) => m.name)).toEqual(['007_connectors']);
    expect((await migrate('up')).map((m) => m.name)).toEqual(['008_connector-records']);
    expect((await db.pool.query('SELECT 1 FROM connectors')).rowCount).toBe(0);
  });
});

/** One migration up or down. */
const migrateOnce = (db: TestDatabase, direction: 'up' | 'down') =>
  runner({
    databaseUrl: db.databaseUrl,
    dir: migrationsDir,
    direction,
    count: 1,
    migrationsTable: MIGRATIONS_TABLE,
    schema: db.schema,
    checkOrder: true,
    singleTransaction: true,
    advisoryLockMode: 'wait',
    log: () => undefined,
  });

/** Goes down to before a migration, through whatever came after it. */
async function downPast(db: TestDatabase, name: string): Promise<void> {
  for (;;) {
    const [gone] = await migrateOnce(db, 'down');
    if (!gone) throw new Error(`${name} is not applied`);
    if (gone.name === name) return;
  }
}

describe('migration 010 (S19): events by day', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  const migrate = (direction: 'up' | 'down') => migrateOnce(db, direction);

  /** Every column of every event as the version before the migration knows them. */
  const everyEvent = async () =>
    (
      await db.pool.query<{ event: string }>(
        `SELECT concat_ws('|', id, ts, ingested_at, source, host, category, action, outcome,
                          user_name, src_ip, src_port, message, fields, stream_id) AS event
           FROM events ORDER BY 1`,
      )
    ).rows.map((row) => row.event);

  it('puts every event of a database with data in its day, and going down brings it back', async () => {
    await downPast(db, '010_events-by-day');
    // Six hours apart over ten days up to tomorrow, and three that no day is made for.
    await db.pool.query(
      `INSERT INTO events (id, ts, source, host, category, action, outcome, user_name, src_ip,
                           src_port, message, fields, stream_id)
       SELECT gen_random_uuid(), ts, 'linux_auth', 'bastion-01', 'authentication', 'ssh_login',
              'failure', 'deploy', '203.0.113.77'::inet, 41448, 'Failed password ' || n,
              jsonb_build_object('n', n, 'process.name', 'sshd'), gen_random_uuid()
         FROM generate_series(0, 39) AS n,
              LATERAL (SELECT date_trunc('day', now(), 'UTC') + interval '42 hours'
                              - n * interval '6 hours' AS ts) AS t
       UNION ALL
       SELECT gen_random_uuid(), ts, 'nginx_access', 'web-01', 'web', 'http_request', 'success',
              NULL, NULL, NULL, 'GET /', '{}'::jsonb, NULL
         FROM unnest(ARRAY['0001-01-01T00:00:00Z', '2019-03-01T10:00:00Z']::timestamptz[]
                     || (now() + interval '6 days')) AS ts`,
    );
    await db.pool.query(`INSERT INTO rule_state (rule_id, enabled) VALUES ('r-1', false)`);
    await db.pool.query(
      `INSERT INTO audit_log (id, at, actor, action, target)
       VALUES ('01930f6e-8a4b-7c2d-9e1f-0000000000e1', now(), 'analyst', 'rule.update', 'r-1')`,
    );
    const before = await everyEvent();
    expect(before).toHaveLength(43);

    expect((await migrate('up')).map((m) => m.name)).toEqual(['010_events-by-day']);
    expect(await everyEvent()).toEqual(before);
    const { rows: tables } = await db.pool.query<{ name: string; n: number; belong: boolean }>(
      `SELECT c.relname AS name, count(*)::int AS n,
              bool_and(c.relname = 'events_other'
                       OR c.relname = 'events_' || to_char(e.ts AT TIME ZONE 'UTC', 'YYYYMMDD')) AS belong
         FROM events e JOIN pg_class c ON c.oid = e.tableoid GROUP BY 1 ORDER BY 1`,
    );
    expect(tables).toHaveLength(11);
    expect(tables.every((table) => table.belong)).toBe(true);
    expect(tables.at(-1)).toEqual({ name: 'events_other', n: 3, belong: true });
    expect(tables.slice(1, -1).every((table) => table.n === 4)).toBe(true);
    const { rows: tenants } = await db.pool.query<{ tenants: string }>(
      `SELECT count(DISTINCT tenant_id) AS tenants FROM (
         SELECT tenant_id FROM events UNION ALL SELECT tenant_id FROM rule_state
         UNION ALL SELECT tenant_id FROM audit_log) AS t`,
    );
    expect(tenants[0]?.tenants).toBe('1');

    expect((await migrate('down')).map((m) => m.name)).toEqual(['010_events-by-day']);
    expect(await everyEvent()).toEqual(before);
    const { rows: rest } = await db.pool.query<{ enabled: boolean; actions: string }>(
      `SELECT enabled, (SELECT count(*) FROM audit_log) AS actions FROM rule_state`,
    );
    expect(rest).toEqual([{ enabled: false, actions: '1' }]);
    // Nothing of the days is left behind, and the indexes of 009 are back.
    const { rows: names } = await db.pool.query<{ name: string }>(
      `SELECT c.relname AS name FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1 AND c.relname LIKE 'events%' ORDER BY 1`,
      [db.schema],
    );
    expect(names.map((row) => row.name)).toEqual([
      'events',
      'events_action_ts_idx',
      'events_host_lower_ts_idx',
      'events_message_fts',
      'events_pkey',
      'events_source_ts_idx',
      'events_src_ip_ts_idx',
      'events_ts_idx',
      'events_user_ts_idx',
    ]);
  });
});

describe('migration 011 (S19b): each value once', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('goes down giving every event back the fields it was parsed with, and up again', async () => {
    const events = [...corpus().values()].flat().filter((_, i) => i % 7 === 0);
    events.push(...confusingEvents(4000));
    expect(await createEventStore(db.pool).insertMany(events)).toBeUndefined();
    const { rows: packed } = await db.pool.query<{ smaller: string }>(
      `SELECT count(*) AS smaller FROM events WHERE fields_version > 0 AND NOT fields ? 'host.name'`,
    );
    expect(Number(packed[0]?.smaller)).toBeGreaterThan(events.length / 2);

    await downPast(db, '011_fields-once');
    const { rows } = await db.pool.query<{ id: string; fields: Record<string, FieldValue> }>(
      'SELECT id, fields FROM events',
    );
    const stored = new Map(rows.map((row) => [row.id, row.fields]));
    expect(stored.size).toBe(events.length);
    for (const event of events) {
      const back = stored.get(event.id) ?? {};
      expect(Object.entries(back).sort()).toEqual(Object.entries(event.fields).sort());
    }

    // An event stored whole reads the same after going up: it has no version.
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['011_fields-once']);
    const [whole] = events;
    if (!whole) throw new Error('no events');
    expect(await getEvent(db.pool, whole.id)).toEqual(whole);
  });
});

/** With the store of this version, which takes away counts that only migration 032 brings. */
async function storeBefore({ pool }: TestDatabase, events: NormalizedEvent[]) {
  await pool.query('CREATE TABLE event_day_counts (day date)');
  await createEventStore(pool).insertMany(events);
  await pool.query('DROP TABLE event_day_counts');
}

describe('migration 012 (S20): what a search looks things up in', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  const indexes = async () =>
    (
      await db.pool.query<{ name: string }>(
        `SELECT indexname AS name FROM pg_indexes
          WHERE schemaname = $1 AND tablename = 'events' ORDER BY 1`,
        [db.schema],
      )
    ).rows.map(({ name }) => name);

  it('indexes the events that were stored before it, and gives the old index back', async () => {
    const events = [...corpus().values()].flat().filter((_, i) => i % 11 === 0);
    await downPast(db, '012_search-indexes');
    expect(await indexes()).toContain('events_message_fts');
    expect(await indexes()).not.toContain('events_words');
    await storeBefore(db, events);

    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['012_search-indexes']);
    expect(await indexes()).toContain('events_words');
    expect(await indexes()).not.toContain('events_message_fts');
    const client = await db.pool.connect();
    try {
      // With no other way to read the table, what is found comes from the index.
      await client.query('BEGIN');
      await client.query('SET LOCAL enable_seqscan = off');
      await client.query('SET LOCAL enable_indexscan = off');
      const query = `SELECT count(*) AS n FROM events e
        WHERE event_words(e.source, e.host, e.category, e.action, e.outcome, e.user_name,
                          e.src_ip, e.src_port, e.message, e.fields) @@ to_tsquery('simple', $1)`;
      const { rows: plan } = await client.query<Record<string, string>>(`EXPLAIN ${query}`, [
        'failed',
      ]);
      expect(plan.map((row) => row['QUERY PLAN']).join('\n')).toMatch(
        /Bitmap Index Scan on events_/,
      );
      const { rows } = await client.query<{ n: string }>(query, ['failed']);
      const said = events.filter((e) => /(?<![a-z0-9])failed(?![a-z0-9])/i.test(e.message));
      expect(said.length).toBeGreaterThan(0);
      expect(Number(rows[0]?.n)).toBeGreaterThanOrEqual(said.length);
      await client.query('ROLLBACK');
    } finally {
      client.release();
    }
  });

  it('gives the words of an event, and none of the letters of an escape', async () => {
    const words = async (
      message: string,
      fields: Record<string, FieldValue>,
      source = 'syslog',
    ) => {
      const { rows } = await db.pool.query<{ words: string[] }>(
        `SELECT tsvector_to_array(event_words($1, 'web-01', 'other', 'a', 'unknown', 'Ana',
           '10.20.0.5', 22, $2, $3)) AS words`,
        [source, message, JSON.stringify(fields)],
      );
      const own = ['01', '10', '20', '0', '5', '22', 'a', 'ana', 'other', 'unknown', 'web', source];
      return (rows[0]?.words ?? []).filter((word) => !own.includes(word)).sort();
    };
    expect(await words('GET /a.b?x=<Tag>&c', { path: 'C:\\new\\t.exe', note: 'one\ntwo' })).toEqual(
      ['b', 'c', 'exe', 'get', 'new', 'one', 't', 'tag', 'two', 'x'],
    );
    // Of a word longer than PostgreSQL keeps, there is how it begins.
    expect(await words('z'.repeat(5000), {})).toEqual(['z'.repeat(200)]);
    // A value with no letter and no long number is there with its name too.
    const short = { LogonType: 7, "it's": '10.0.0.9', Empty: '', EventID: 4625, Image: 'a.7' };
    expect(await words('line', short)).toEqual([
      '4625',
      '7',
      '9',
      'Empty=',
      'LogonType=7',
      "it's=10.0.0.9",
      'line',
    ]);
    const longest = { ['n'.repeat(200)]: `7${' '.repeat(44)}`, ['n'.repeat(201)]: '7' };
    expect(await words('line', { ...longest, m: `7${' '.repeat(45)}` })).toEqual([
      '7',
      'line',
      `${'n'.repeat(200)}=7${' '.repeat(44)}`,
    ]);
    // Not in a web log, unless it has a field that web logs do not have.
    const web = { 'cs-uri-stem': '/', 'sc-status': 404 };
    expect(await words('GET / 404', web, 'nginx_access')).toEqual([
      '404',
      'access',
      'get',
      'nginx',
    ]);
    expect(await words('GET / 404', { ...web, x: 7 }, 'nginx_access')).toEqual([
      '404',
      '7',
      'access',
      'cs-uri-stem=/',
      'get',
      'nginx',
      'sc-status=404',
      'x=7',
    ]);
    // The parser parts a number with an e from its letters; ASCII is not given to it.
    expect(await words('1e5abc', {})).toEqual(['1e5abc']);
    expect(await words('1e5abc ñ', {})).toEqual(['1e5', 'abc', 'ñ']);
    // The long values of a web log are read in its line, unless the line was cut.
    const fields = { 'cs-user-agent': 'sqlmap' };
    expect(await words('line', fields, 'nginx_access')).toEqual(['access', 'line', 'nginx']);
    expect(await words('l '.repeat(4096), fields, 'nginx_access')).toContain('sqlmap');
  });
});

describe('migration 014 (S20b): smaller events', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('knows in SQL the same codes as the server', async () => {
    const named = Object.fromEntries(NAMES.map((name, place) => [name, place]));
    const coded = Object.fromEntries(NAMES.map((name, i) => [storedName(name, 2) ?? '', i]));
    const own = { 'a field of its own': null, '~': 'x' };
    const { rows } = await db.pool.query(
      `SELECT named_fields($1, 2::smallint) AS named, named_fields($1, 1::smallint) AS first,
              named_fields($1, NULL) AS whole, named_fields('{}', 2::smallint) AS empty`,
      [JSON.stringify({ ...coded, ...own })],
    );
    const same = { ...coded, ...own };
    expect(rows).toEqual([{ named: { ...named, ...own }, first: same, whole: same, empty: {} }]);
  });

  it('goes down giving every event its names, and up again', async () => {
    const events = [...corpus().values()].flat().filter((_, i) => i % 7 === 0);
    // A list of events has none without a host, an action or the name of its user.
    const named = ({ host, action, user }: NormalizedEvent) => host && action && user !== '';
    events.push(...[...confusingEvents(2000)].filter(named));
    await createEventStore(db.pool).insertMany(events);
    const everything = { from: new Date(0), to: new Date('2030-01-01'), limit: events.length };
    const stored = async () => (await listEvents(db.pool, everything)).items;
    const before = await stored();
    expect(before).toHaveLength(events.length);
    const versions = async () =>
      (
        await db.pool.query<{ version: number; coded: number }>(
          `SELECT fields_version AS version,
                  count(*) FILTER (WHERE jsonb_path_exists(fields, '$.keyvalue() ? (@.key starts with "~")'))::int
                    AS coded
             FROM events GROUP BY 1 ORDER BY 1`,
        )
      ).rows;
    const [odd, coded] = await versions();
    expect([odd?.version, coded?.version]).toEqual([1, 2]);
    expect(coded?.coded).toBeGreaterThan(events.length / 2);

    await downPast(db, '014_smaller-events');
    // The ones left have a name of their own that looks like a code.
    expect(await versions()).toEqual([odd]);
    expect(await stored()).toEqual(before);
    const indexes = async () =>
      (
        await db.pool.query<{ name: string }>(
          `SELECT indexname AS name FROM pg_indexes WHERE schemaname = $1 AND tablename = 'events'`,
          [db.schema],
        )
      ).rows.map(({ name }) => name);
    const gone = ['events_action_ts_idx', 'events_host_lower_ts_idx', 'events_source_ts_idx'];
    expect(await indexes()).toEqual(expect.arrayContaining(gone));

    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['014_smaller-events']);
    expect((await indexes()).filter((name) => gone.includes(name))).toEqual([]);
    expect(await stored()).toEqual(before);
  });
});

describe('migration 015: hunts (S21)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('goes down with the hunts, but not with what the audit log says of them', async () => {
    const tables = async () =>
      (
        await db.pool.query<{ hunts: string | null; said: number }>(
          `SELECT to_regclass('hunts') AS hunts, count(*)::int AS said
             FROM audit_log WHERE action = 'hunt.start'`,
        )
      ).rows[0];
    await withTransaction(db.pool, async (client) => {
      const period = { from: new Date(0), to: new Date(1) };
      const steps = { bucket: '1h', utcOffset: 0 } as const;
      await writeNewHunt(client, { ruleId: 'r', ...period, steps, startedBy: 'ana' });
      await recordAudit(client, { actor: 'ana', origin: null, action: 'hunt.start', target: 'r' });
    });
    await downPast(db, '015_hunts');
    expect(await tables()).toEqual({ hunts: null, said: 1 });
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['015_hunts']);
    expect(await tables()).toEqual({ hunts: 'hunts', said: 1 });
    expect(await readHunt(db.pool, 'r')).toBeNull();
  });
});

describe('migration 016: the archive of events (S22)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('goes down with what it knew of the files, and up again knowing nothing', async () => {
    const file: ArchiveFile = {
      day: '2026-09-23',
      part: 1,
      events: 5,
      bytes: 100,
      sha256: 'a'.repeat(64),
      storedBytes: 5000,
      archivedAt: '2026-12-22T00:10:00.000Z',
    };
    expect(await noteFiles(db.pool, [file])).toBe(1);
    // Noted twice, it is the one that was noted first.
    expect(await noteFiles(db.pool, [{ ...file, events: 7 }])).toBe(0);
    expect(await readDayFiles(db.pool, file.day)).toEqual([file]);
    await downPast(db, '016_event-archive');
    const { rows } = await db.pool.query(
      `SELECT to_regclass('event_archives') AS files, to_regclass('event_restores') AS days`,
    );
    expect(rows).toEqual([{ files: null, days: null }]);
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['016_event-archive']);
    expect(await readArchivedDays(db.pool)).toEqual([]);
  });
});

describe('migration 017: exceptions and the level of a rule (S26)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('goes down without them, and a rule that was off stays off', async () => {
    const createdAt = new Date('2026-12-23T10:00:00Z');
    await withTransaction(db.pool, async (client) => {
      await createException(client, {
        ruleId: 'r',
        conditions: [{ field: 'user.name', kind: 'is', values: ['backup'] }],
        reason: 'The backup',
        createdBy: 'ana',
        createdAt,
        until: new Date('2027-12-23T10:00:00Z'),
      });
      await recordAudit(client, {
        actor: 'ana',
        origin: null,
        action: 'exception.create',
        target: 'r',
      });
    });
    await saveRuleState(db.pool, 'r', { enabled: false, level: 'critical' });
    expect((await exceptionsInForce(db.pool)).exceptions).toHaveLength(1);

    await downPast(db, '017_rule-exceptions');
    const { rows } = await db.pool.query(
      `SELECT to_regclass('rule_exceptions') AS exceptions, s.*,
              (SELECT count(*)::int FROM audit_log WHERE action = 'exception.create') AS said
         FROM rule_state s`,
    );
    expect(rows).toEqual([
      expect.objectContaining({ exceptions: null, rule_id: 'r', enabled: false, said: 1 }),
    ]);
    expect(rows[0]).not.toHaveProperty('level');

    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['017_rule-exceptions']);
    expect(await exceptionsInForce(db.pool)).toEqual({ exceptions: [], unreadable: [] });
    expect(await loadRuleState(db.pool)).toEqual(new Map([['r', { enabled: false, level: null }]]));
  });

  it('takes only the levels there are', async () => {
    await expect(
      db.pool.query(`UPDATE rule_state SET level = 'urgent' WHERE rule_id = 'r'`),
    ).rejects.toThrow(/level/);
  });
});

describe('migration 018: what each stream sends (S29)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('knows nothing of who was there before until it sends something', async () => {
    const registry = createStreamRegistry(db.pool);
    const key = { kind: 'token', tokenId: null, source: 'linux_auth', host: 'srv-1' } as const;
    const id = await registry.resolve(key);
    const counts = { accepted: 1, rejected: 0, late: 0, lastEventTs: null, at: new Date() };
    const sent = { ...counts, arrivals: new Set(['linux_logs linux|sshd|']) };
    await registry.record(id, sent);

    await downPast(db, '018_arrivals');
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['018_arrivals']);
    const before = { host: 'srv-1', byHand: false, arrivals: null };
    expect(await recentSenders(db.pool, new Date())).toEqual([before]);

    // The server starts again after a migration, so what it had in memory is not there.
    await createStreamRegistry(db.pool).record(id, sent);
    expect(await recentSenders(db.pool, new Date())).toEqual([
      { ...before, arrivals: ['linux_logs linux|sshd|'] },
    ]);
  });
});

describe('migration 019: rules written in the dashboard (S30)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  const id = 'b3a1f0c2-0000-4000-8000-000000000001';
  const version = (version: number, source: string | null) =>
    withTransaction(db.pool, (client) =>
      writeVersion(client, { id, version, source, writtenBy: 'ana', writtenAt: new Date(version) }),
    );

  it('keeps every text of a rule, and one of two that ask for the same version', async () => {
    expect(await version(1, 'one')).toBe(true);
    expect(await version(2, 'two')).toBe(true);
    expect(await version(2, 'another')).toBe(false);
    expect(await ownRules(db.pool)).toMatchObject([{ id, version: 2, source: 'two' }]);
    expect(await version(3, null)).toBe(true);
    expect(await ownRules(db.pool)).toEqual([]);
    expect((await versionsOf(db.pool, id.toUpperCase())).map((v) => v.source)).toEqual([
      null,
      'two',
      'one',
    ]);
  });

  it('goes down with them, but not with what the audit log says of them', async () => {
    await withTransaction(db.pool, (client) =>
      recordAudit(client, { actor: 'ana', origin: null, action: 'rule.create', target: id }),
    );
    await downPast(db, '019_own-rules');
    const { rows } = await db.pool.query(
      `SELECT to_regclass('own_rules') AS rules, count(*)::int AS said
         FROM audit_log WHERE action = 'rule.create'`,
    );
    expect(rows).toEqual([{ rules: null, said: 1 }]);
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['019_own-rules']);
    expect(await versionsOf(db.pool, id)).toEqual([]);
  });
});

describe('migration 023: cases (S33)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  const at = new Date('2026-12-24T10:00:00.000Z');
  const newCase = (title: string) =>
    withTransaction(db.pool, async (client) => {
      const { id } = await openCase(client, { title, ownerId: null, by: 'ana', now: at });
      return id;
    });
  async function newAlert(): Promise<string> {
    const { rows } = await db.pool.query<{ id: string }>(
      `INSERT INTO alerts (id, rule_id, rule_title, rule_type, level, dedup_key, first_seen, last_seen)
       VALUES (gen_random_uuid(), 'r', 'A rule', 'sigma', 'low', gen_random_uuid()::text, $1, $1)
       RETURNING id`,
      [at],
    );
    return rows[0]?.id ?? '';
  }
  const put = (alertId: string, caseId: string) =>
    db.pool.query(
      `INSERT INTO case_alerts (tenant_id, alert_id, case_id, added_at, added_by)
       SELECT tenant_id, $1, id, $3, 'ana' FROM cases WHERE id = $2`,
      [alertId, caseId, at],
    );

  it('takes an alert in one case, and a case that is open or closed, but not half', async () => {
    const [one, two] = [await newCase('One'), await newCase('Two')];
    const alert = await newAlert();
    await put(alert, one);
    await expect(put(alert, two)).rejects.toMatchObject({ code: '23505' });
    await expect(
      db.pool.query('UPDATE cases SET closed_at = $2 WHERE id = $1', [one, at]),
    ).rejects.toMatchObject({ code: '23514' });
    await expect(
      db.pool.query('UPDATE cases SET number = 1 WHERE id = $1', [two]),
    ).rejects.toMatchObject({ code: '23505' });
  });

  it('goes down with them, but not with their alerts nor what the audit log says', async () => {
    const id = await newCase('Three');
    const alert = await newAlert();
    await put(alert, id);
    await withTransaction(db.pool, (client) =>
      recordAudit(client, { actor: 'ana', origin: null, action: 'case.open', target: id }),
    );
    await downPast(db, '023_cases');
    const { rows } = await db.pool.query(
      `SELECT to_regclass('cases') AS cases,
              (SELECT count(*)::int FROM alerts WHERE id = $1) AS alerts,
              (SELECT count(*)::int FROM audit_log WHERE action = 'case.open') AS said`,
      [alert],
    );
    expect(rows).toEqual([{ cases: null, alerts: 1, said: 1 }]);
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['023_cases']);
    const again = await db.pool.query('SELECT number FROM cases WHERE id = $1', [
      await newCase('Again'),
    ]);
    expect(again.rows).toEqual([{ number: 1 }]);
  });
});

describe('migration 024: notifications (S34)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  const at = new Date('2026-12-24T10:00:00.000Z');
  async function newDestination(name: string): Promise<string> {
    const { rows } = await db.pool.query<{ id: string }>(
      `INSERT INTO destinations (id, kind, name, settings, credentials, host, language, rules,
                                 created_at, updated_at)
       VALUES (gen_random_uuid(), 'slack', $1, '{}', $2, 'hooks.slack.com', 'es', '{}', $3, $3)
       RETURNING id`,
      [name, Buffer.alloc(40), at],
    );
    return rows[0]?.id ?? '';
  }
  const tell = (destination: string, subject: string) =>
    db.pool.query(
      `INSERT INTO notices (tenant_id, destination_id, subject_id, subject, created_at)
       SELECT tenant_id, id, $2, 'alert', $3 FROM destinations WHERE id = $1`,
      [destination, subject, at],
    );

  it('tells each thing once to each destination, and forgets it with the destination', async () => {
    const one = await newDestination('Guardia');
    await expect(newDestination('GUARDIA')).rejects.toMatchObject({ code: '23505' });
    const alert = crypto.randomUUID();
    await tell(one, alert);
    await expect(tell(one, alert)).rejects.toMatchObject({ code: '23505' });
    await tell(await newDestination('Canal'), alert);
    // Since when it fails is there with why, or neither is.
    await expect(
      db.pool.query('UPDATE destinations SET failing_since = $2 WHERE id = $1', [one, at]),
    ).rejects.toMatchObject({ code: '23514' });
    await db.pool.query('DELETE FROM destinations WHERE id = $1', [one]);
    const { rows } = await db.pool.query('SELECT count(*)::int AS left FROM notices');
    expect(rows).toEqual([{ left: 1 }]);
  });

  it('goes down with them, and not with what the audit log says', async () => {
    await withTransaction(db.pool, (client) =>
      recordAudit(client, {
        actor: 'ana',
        origin: null,
        action: 'destination.create',
        target: 'x',
      }),
    );
    await downPast(db, '024_notifications');
    const { rows } = await db.pool.query(
      `SELECT to_regclass('destinations') AS destinations, to_regclass('messages') AS messages,
              (SELECT count(*)::int FROM audit_log WHERE action = 'destination.create') AS said`,
    );
    expect(rows).toEqual([{ destinations: null, messages: null, said: 1 }]);
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['024_notifications']);
    await newDestination('Again');
  });
});

describe('migration 025: tasks and actions (S36)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  const at = new Date('2026-12-24T10:00:00.000Z');
  const newCase = (title: string) =>
    withTransaction(db.pool, async (client) => {
      const { id } = await openCase(client, { title, ownerId: null, by: 'ana', now: at });
      return id;
    });
  async function newAction(name: string): Promise<string> {
    const { rows } = await db.pool.query<{ id: string }>(
      `INSERT INTO actions (id, name, description, target, approvers, credentials, host,
                            created_at, updated_at)
       VALUES (gen_random_uuid(), $1, '', 'address', 'other', $2, 'example.org', $3, $3)
       RETURNING id`,
      [name, Buffer.alloc(40), at],
    );
    return rows[0]?.id ?? '';
  }
  async function newRun(caseId: string, actionId: string): Promise<string> {
    const { rows } = await db.pool.query<{ id: string }>(
      `INSERT INTO action_runs (tenant_id, id, case_id, action_id, action_version, action,
                                target_kind, target, reason, asked_at, asked_by, asked_by_id,
                                expires_at)
       SELECT tenant_id, gen_random_uuid(), id, $2, 1, '{}', 'address', '203.0.113.7', 'x', $3,
              'ana', gen_random_uuid(), $3
         FROM cases WHERE id = $1
       RETURNING id`,
      [caseId, actionId, at],
    );
    return rows[0]?.id ?? '';
  }
  const step = (caseId: string, index: number | null, state = 'open') =>
    db.pool.query(
      `INSERT INTO case_tasks (tenant_id, id, case_id, text, guide_rule, guide_title, guide_part,
                               guide_index, state, added_at, added_by)
       SELECT tenant_id, gen_random_uuid(), id, 'Look', 'r', 'A rule', 'triage', $2, $3, $4, 'ana'
         FROM cases WHERE id = $1`,
      [caseId, index, state, at],
    );

  it.each(['sending', 'done', 'failed'])(
    'has nothing %s that nobody approved, whatever the code says',
    async (state) => {
      const run = await newRun(await newCase('One'), await newAction(`Block ${state}`));
      const become = (sets: string, values: unknown[]) =>
        db.pool.query(`UPDATE action_runs SET state = $2${sets} WHERE id = $1`, [
          run,
          state,
          ...values,
        ]);
      await expect(become('', [])).rejects.toMatchObject({ code: '23514' });
      await expect(become(', decided_at = $3', [at])).rejects.toMatchObject({ code: '23514' });
      await expect(become(", decided_at = $3, decided_by = 'luis'", [at])).rejects.toMatchObject({
        code: '23514',
      });
      await become(", decided_at = $3, decided_by = 'luis', body = '{}'", [at]);
    },
  );

  it('has a step of a guide once in each case, and whole', async () => {
    const [one, two] = [await newCase('Two'), await newCase('Three')];
    await step(one, 0);
    await expect(step(one, 0)).rejects.toMatchObject({ code: '23505' });
    await step(one, 1);
    await step(two, 0);
    await expect(step(two, null)).rejects.toMatchObject({ code: '23514' });
    // Who did it goes with that it is done.
    await expect(step(two, 1, 'done')).rejects.toMatchObject({ code: '23514' });
  });

  it('keeps what was asked for when its action is deleted', async () => {
    const action = await newAction('Block for a while');
    const run = await newRun(await newCase('Four'), action);
    await db.pool.query('DELETE FROM actions WHERE id = $1', [action]);
    const { rows } = await db.pool.query(
      'SELECT action_id, tenant_id IS NOT NULL AS whose FROM action_runs WHERE id = $1',
      [run],
    );
    expect(rows).toEqual([{ action_id: null, whose: true }]);
  });

  it('goes down with them, and not with the cases nor what the audit log says', async () => {
    const id = await newCase('Five');
    await withTransaction(db.pool, (client) =>
      recordAudit(client, { actor: 'ana', origin: null, action: 'action.approve', target: id }),
    );
    await downPast(db, '025_response');
    const { rows } = await db.pool.query(
      `SELECT to_regclass('actions') AS actions, to_regclass('action_runs') AS runs,
              to_regclass('case_tasks') AS tasks,
              (SELECT count(*)::int FROM cases WHERE id = $1) AS cases,
              (SELECT count(*)::int FROM audit_log WHERE action = 'action.approve') AS said`,
      [id],
    );
    expect(rows).toEqual([{ actions: null, runs: null, tasks: null, cases: 1, said: 1 }]);
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['025_response']);
    await expect(getCase(db.pool, id)).resolves.toMatchObject({ waitingActions: 0 });
  });
});

describe('migration 026: how the server itself is (S46)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('has one sample for each moment, and a disk whole or not at all', async () => {
    const add = (at: string, free: number | null, total: number | null) =>
      db.pool.query(
        `INSERT INTO health_samples (at, events, rejected, refused, busy_ms, evaluated, rules_ms,
                                     waiting, held_alerts, database_bytes, disk_free, disk_total,
                                     memory_bytes)
         VALUES ($1, 0, 0, 0, 0, 0, 0, 0, 0, 1, $2, $3, 1)`,
        [at, free, total],
      );
    await add('2026-12-25T10:00:00Z', 1, 2);
    await add('2026-12-25T10:01:00Z', null, null);
    await expect(add('2026-12-25T10:01:00Z', 1, 2)).rejects.toMatchObject({ code: '23505' });
    await expect(add('2026-12-25T10:02:00Z', 1, null)).rejects.toMatchObject({ code: '23514' });
  });

  it('goes down and up again, and takes nothing else with it', async () => {
    await downPast(db, '026_health');
    const { rows } = await db.pool.query(
      `SELECT to_regclass('health_samples') AS samples, to_regclass('case_tasks')::text AS tasks`,
    );
    expect(rows).toEqual([{ samples: null, tasks: 'case_tasks' }]);
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['026_health']);
  });
});

describe('migration 027: the copies of the database (S45)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('has one row for each copy, with a name that is a moment and a reason that is known', async () => {
    const add = (name: string, problem: string | null) =>
      db.pool.query(
        `INSERT INTO backups (name, folder, started_at, finished_at, problem, bytes, events, days, tried_days)
         VALUES ($1, '/copies', now(), now(), $2, 1, 0, 0, 0)`,
        [name, problem],
      );
    await add('20261225T080000Z', null);
    await add('20261226T080000Z', 'trial');
    await expect(add('20261225T080000Z', null)).rejects.toMatchObject({ code: '23505' });
    await expect(add('../elsewhere', null)).rejects.toMatchObject({ code: '23514' });
    await expect(add('20261227T080000Z', 'who knows')).rejects.toMatchObject({ code: '23514' });
  });

  it('goes down and up again, and takes nothing else with it', async () => {
    await downPast(db, '027_backups');
    const { rows } = await db.pool.query(
      `SELECT to_regclass('backups') AS copies, to_regclass('health_samples')::text AS samples`,
    );
    expect(rows).toEqual([{ copies: null, samples: 'health_samples' }]);
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['027_backups']);
  });
});

describe('migration 028: the chain of what was done (S41)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('has one link for each row, with a seal of 32 bytes', async () => {
    const add = (link: number, kind: string, row: string, bytes = 32) =>
      db.pool.query(
        `INSERT INTO record_links (link, kind, row_id, linked_at, seal)
         VALUES ($1, $2, $3, now(), $4)`,
        [link, kind, row, Buffer.alloc(bytes)],
      );
    const [one, two] = [randomUUID(), randomUUID()];
    await add(1, 'audit', one);
    await add(2, 'case', one);
    await expect(add(2, 'audit', two)).rejects.toMatchObject({ code: '23505' });
    await expect(add(3, 'audit', one)).rejects.toMatchObject({ code: '23505' });
    await expect(add(0, 'audit', two)).rejects.toMatchObject({ code: '23514' });
    await expect(add(3, 'other', two)).rejects.toMatchObject({ code: '23514' });
    await expect(add(3, 'audit', two, 31)).rejects.toMatchObject({ code: '23514' });
  });

  it('goes down and up again, and the rows stay', async () => {
    await withTransaction(db.pool, (client) =>
      recordAudit(client, { actor: 'ana', origin: null, action: 'auth.login' }),
    );
    await downPast(db, '028_record-links');
    expect((await db.pool.query('SELECT actor FROM audit_log')).rows).toEqual([{ actor: 'ana' }]);
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['028_record-links']);
    // Going on from there, it gets its link again.
    const records = createRecords({
      pool: db.pool,
      log: { error: vi.fn(), info: vi.fn(), warn: vi.fn() },
    });
    await records.watchOnce();
    expect(records.last()).toMatchObject({ entries: 1, total: 0 });
  });
});

describe('migration 033: what the first use asked for (S54)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('knows which destinations worked, and lets a case end as opened by mistake', async () => {
    await downPast(db, '033_first-use');
    const at = '2026-12-24T10:00:00.000Z';
    const add = (name: string, sent: string | null, failing: string | null) =>
      db.pool.query(
        `INSERT INTO destinations (id, kind, name, settings, credentials, host, language, rules,
                                   last_sent_at, failing_since, error_code, error_at, created_at,
                                   updated_at)
         VALUES ($1, 'slack', $2, '{}', $3, 'hooks.slack.com', 'en', '{}', $4, $5::timestamptz,
                 CASE WHEN $5 IS NOT NULL THEN 'gone' END, $5, now(), now())`,
        [randomUUID(), name, Buffer.alloc(40), sent, failing],
      );
    await add('works', at, null);
    await add('fails', at, at);
    await add('new', null, null);
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['033_first-use']);
    const { rows } = await db.pool.query(
      `SELECT name FROM destinations WHERE worked_at IS NOT NULL`,
    );
    expect(rows).toEqual([{ name: 'works' }]);

    const end = (resolution: string) =>
      db.pool.query(
        `INSERT INTO cases (id, number, title, opened_at, opened_by, updated_at, closed_at,
                            closed_by, resolution, summary)
         VALUES ($1, 1, 'Twice', now(), 'ana', now(), now(), 'ana', $2, 'It was opened twice')`,
        [randomUUID(), resolution],
      );
    await expect(end('who knows')).rejects.toMatchObject({ code: '23514' });
    await end('mistake');
    await downPast(db, '033_first-use');
    const before = await db.pool.query('SELECT resolution FROM cases');
    expect(before.rows).toEqual([{ resolution: 'benign' }]);
  });
});

describe('migration 034: the streams of the demo', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('gives the events back to the stream of the command line when it is undone', async () => {
    const [cli, demo, other] = [randomUUID(), randomUUID(), randomUUID()];
    const add = (id: string, kind: string, host: string) =>
      db.pool.query(
        `INSERT INTO ingest_streams (id, kind, source, host) VALUES ($1, $2, 'linux_auth', $3)`,
        [id, kind, host],
      );
    await add(cli, 'cli', 'web-01');
    await add(demo, 'demo', 'web-01');
    await add(other, 'token', 'db-01');
    const store = createEventStore(db.pool);
    for (const streamId of [cli, demo, other]) {
      await store.insertMany([testEvent()], { streamId });
    }
    await downPast(db, '034_demo-streams');
    const { rows } = await db.pool.query<{ kind: string; events: number }>(
      `SELECT s.kind, count(*)::int AS events
         FROM events e JOIN ingest_streams s ON s.id = e.stream_id GROUP BY s.kind ORDER BY 1`,
    );
    expect(rows).toEqual([
      { kind: 'cli', events: 2 },
      { kind: 'token', events: 1 },
    ]);
    await expect(add(randomUUID(), 'demo', 'web-01')).rejects.toMatchObject({ code: '23514' });
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['034_demo-streams']);
  });
});

describe('migration 035: when an alert was matched (S55)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('leaves the alerts that there are where they were', async () => {
    const at = async () => {
      const { rows } = await db.pool.query<{ last_seen: Date; matched_at: Date }>(
        'SELECT last_seen, matched_at FROM alerts',
      );
      return rows.map((row) => [row.last_seen.toISOString(), row.matched_at.toISOString()]);
    };
    await createPgAlertSink(db.pool).upsert([testCandidate({ firstSeen: '2026-10-21T03:00:00Z' })]);
    expect(await at()).not.toEqual([['2026-10-21T03:00:00.000Z', '2026-10-21T03:00:00.000Z']]);
    await downPast(db, '035_matched-at');
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['035_matched-at']);
    expect(await at()).toEqual([['2026-10-21T03:00:00.000Z', '2026-10-21T03:00:00.000Z']]);
  });
});

describe('migration 038: a device can be a MikroTik (S66)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('leaves it as any other device for the version before', async () => {
    const add = (name: string, address: string, kind: string) =>
      db.pool.query(
        `INSERT INTO devices (name, address, kind, timezone, created_by)
         VALUES ($1, $2, $3, 'UTC', 'ana')`,
        [name, address, kind],
      );
    await add('fw-01', '10.20.0.1', 'fortigate');
    await add('rb-01', '10.20.0.2', 'mikrotik');
    await downPast(db, '038_mikrotik');
    const { rows } = await db.pool.query('SELECT name, kind FROM devices ORDER BY name');
    expect(rows).toEqual([
      { name: 'fw-01', kind: 'fortigate' },
      { name: 'rb-01', kind: 'other' },
    ]);
    await expect(add('rb-02', '10.20.0.3', 'mikrotik')).rejects.toMatchObject({ code: '23514' });
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['038_mikrotik']);
    await add('rb-02', '10.20.0.3', 'mikrotik');
  });
});

describe('migration 039: a host that is not going to send any more (S67)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('has no limit for the version before, which would say that it went silent', async () => {
    const add = (name: string, by: string | null) =>
      db.pool.query('INSERT INTO hosts (name, retired_at, retired_by) VALUES ($1, now(), $2)', [
        name,
        by,
      ]);
    await add('web-01', 'ana');
    await expect(add('web-02', null)).rejects.toMatchObject({ code: '23514' });
    await db.pool.query(`INSERT INTO hosts (name) VALUES ('web-02')`);
    await downPast(db, '039_retired-hosts');
    const { rows } = await db.pool.query(
      'SELECT name, silent_after_seconds FROM hosts ORDER BY name',
    );
    expect(rows).toEqual([
      { name: 'web-01', silent_after_seconds: null },
      { name: 'web-02', silent_after_seconds: 86_400 },
    ]);
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['039_retired-hosts']);
  });
});

describe('migration 040: the words of a long text (S69)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  /** The words of every event, in order, with where each one is. */
  const wordsOfAll = async () =>
    new Map(
      (
        await db.pool.query<{ message: string; words: string }>(
          `SELECT e.message, event_words(e.source, e.host, e.category, e.action, e.outcome,
                    e.user_name, e.src_ip, e.src_port, e.message, e.fields)::text AS words
             FROM events e ORDER BY e.ts, e.id`,
        )
      ).rows.map(({ message, words }) => [message, words]),
    );

  it('are the same as before, but for a long word, of which there is how it begins', async () => {
    const letters = (n: number) => 'abcdefghij'.repeat(Math.ceil(n / 10)).slice(0, n);
    const filler = 'word '.repeat(600);
    const signs = [
      'C:\\new\\table\\\\u0041.exe "quoted\\" \\"twice\\\\" \\',
      'one\ntwo\rthree\tfour\bfive\fsix\u0001seven\u001beight\u007fnine',
      '\\n \\\n \\\\n \\\\\n \\u0001 \\\u0001',
      '1e5abc 1.5e-3x a/b/c a@b.c ñandú straße İstanbul ΣΊΣΥΦΟΣ 漢字かな ไทยไม่มีช่องว่าง e\u0301te\u0301',
      '«a»…—‹b›\u00a0c\u2028d\u200be\ufefff',
      `<script>alert('x')</script>&amp;%41%20+plus=~#!*$^\`|{}[]();,`,
    ];
    const short = signs.flatMap((text) => [text, `${text} ${filler}`, `${text} ${filler} ñ`]);
    const exact = [`${letters(200)} ${filler}`, `${letters(200)} ${filler} ñ`];
    const events = [
      ...[...corpus().values()].flat().filter((_, i) => i % 13 === 0),
      ...[...short, ...exact].map((text, i) =>
        testEvent({ message: `case ${i} ${text}`.slice(0, 8192), fields: { a: text, b: i } }),
      ),
    ];
    const long = [
      `long 1 ${letters(201)} ${filler}`,
      `long 2 (${letters(5000)}) ${filler} ñ`,
      `long 3 «${letters(5000)}»${letters(300)} ${filler}`,
    ];
    await createEventStore(db.pool).insertMany([
      ...events,
      ...long.map((message) => testEvent({ message, fields: {} })),
    ]);
    const now = await wordsOfAll();
    await downPast(db, '040_long-words');
    const before = await wordsOfAll();
    for (const message of long) {
      const words = now.get(message) ?? '';
      expect(words).toContain(`'${letters(200)}'`);
      expect(before.get(message)).toContain(`'${letters(200)}'`);
      expect(Math.max(...[...words.matchAll(/'(\w+)'/g)].map(([, w = '']) => w.length))).toBe(200);
      now.delete(message);
      before.delete(message);
    }
    expect(now.size).toBeGreaterThan(500);
    expect(now).toEqual(before);
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['040_long-words']);
  });
});

describe('migration 042: the accounts of one session (S82)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('forgets the ones that a Windows brought, and nobody else', async () => {
    await downPast(db, '042_session-accounts');
    const note = (kind: string, name: string, stated = false, by: string | null = 'win-01') =>
      db.pool.query(
        `INSERT INTO entities (tenant_id, kind, key, name, known_since, last_seen, seen_by,
                               stated_by, stated_at)
         SELECT t.id, $1, lower($2), $2, now(), now(), $4,
                CASE WHEN $3 THEN 'ana' END, CASE WHEN $3 THEN now() END
           FROM tenants t`,
        [kind, name, stated, by],
      );
    const sends = (host: string, source: string) =>
      db.pool.query(
        `INSERT INTO ingest_streams (id, kind, source, host) VALUES (gen_random_uuid(), 'token', $1, $2)`,
        [source, host],
      );
    await sends('WIN-01', 'windows_event');
    await sends('win-02', 'sysmon');
    await sends('web-01', 'linux_auth');
    await note('user', 'sshd_4148');
    await note('user', 'SSHD_12');
    await note('user', 'WinRM VA_3_ANDES_maria');
    await note('user', 'sshd_77', false, 'win-02');
    await note('user', 'sshd_4264', true);
    // On a Linux it is an account that somebody made, and of this one nobody says where it was.
    await note('user', 'sshd_1', false, 'web-01');
    await note('user', 'sshd_2', false, null);
    await note('user', 'sshd');
    await note('user', 'sshd_admin');
    await note('user', 'maria');
    await note('host', 'sshd_4148');
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['042_session-accounts']);
    const { rows } = await db.pool.query<{ said: string }>(
      `SELECT kind || ' ' || name AS said FROM entities`,
    );
    expect(rows.map(({ said }) => said).sort()).toEqual([
      'host sshd_4148',
      'user maria',
      'user sshd',
      'user sshd_1',
      'user sshd_2',
      'user sshd_4264',
      'user sshd_admin',
    ]);
  });
});

describe('migration 043: an alert that nobody was told of (S90)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('says that somebody was told of the ones that there are', async () => {
    await downPast(db, '043_untold-alerts');
    await db.pool.query(
      `INSERT INTO alerts (id, rule_id, rule_title, rule_type, level, dedup_key, first_seen, last_seen)
       VALUES ('01930f6e-8a4b-7c2d-9e1f-000000000043', 'r', 'r', 'sigma', 'high', 'k', now(), now())`,
    );
    expect((await migrateOnce(db, 'up')).map((m) => m.name)).toEqual(['043_untold-alerts']);
    const { rows } = await db.pool.query<{ untold: boolean }>('SELECT untold FROM alerts');
    expect(rows).toEqual([{ untold: false }]);
  });
});
