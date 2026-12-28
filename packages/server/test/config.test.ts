import { readFileSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parse as parseYaml } from 'yaml';
import {
  ConfigError,
  DEV_ADMIN_PASSWORD_HASH,
  DEV_ADMIN_USERNAME,
  DEV_DATABASE_URL,
  DEV_INGEST_TOKEN,
  DEV_SESSION_SECRET,
  countryDatabasePath,
  loadConfig,
  parseConnectorKey,
} from '../src/config.js';
import { repoRoot } from '../src/paths.js';

const strongToken = 'a'.repeat(64);
const productionDb = 'postgres://centinela:s3cret-pw@db.internal:5432/centinela';
/** argon2id with the production minimum cost (19 MiB, 2 iterations). */
const strongHash =
  '$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g';
const productionAuth = {
  ADMIN_USERNAME: 'soc-admin',
  ADMIN_PASSWORD_HASH: strongHash,
  SESSION_SECRET: 's'.repeat(48),
};

/** The folders that the image makes for the user that runs the server. */
function foldersOfTheImage(): string[] {
  const image = readFileSync(join(repoRoot, 'packages/server/Dockerfile'), 'utf8');
  const [, made, owned] = /^RUN mkdir -p ([^&]+)&& chown node:node (.+)$/m.exec(image) ?? [];
  const folders = (text = '') =>
    text
      .split('\n', 1)[0]
      ?.split(/[\s\\]+/)
      .filter(Boolean) ?? [];
  expect(folders(made)).toEqual(folders(owned));
  return folders(made);
}

describe('loadConfig', () => {
  it('uses development defaults for an empty environment', () => {
    const config = loadConfig({});
    expect(config).toMatchObject({
      nodeEnv: 'development',
      isProduction: false,
      port: 3000,
      databaseUrl: DEV_DATABASE_URL,
      logLevel: 'info',
      ingestToken: DEV_INGEST_TOKEN,
      trustProxy: false,
    });
    expect(config.rulesDir).toBe(join(repoRoot, 'rules'));
    expect(config.contentDir).toBe(join(repoRoot, 'content'));
  });

  it('treats empty strings as unset', () => {
    expect(loadConfig({ PORT: '', LOG_LEVEL: ' ' })).toMatchObject({
      port: 3000,
      logLevel: 'info',
    });
  });

  it('parses explicit values', () => {
    const config = loadConfig({
      PORT: '8080',
      LOG_LEVEL: 'debug',
      RULES_DIR: '/srv/rules',
      TRUST_PROXY: '1',
    });
    expect(config).toMatchObject({
      port: 8080,
      logLevel: 'debug',
      rulesDir: '/srv/rules',
      trustProxy: 1,
    });
    expect(isAbsolute(config.contentDir)).toBe(true);
  });

  it.each([
    ['false', false],
    ['0', false],
    ['2', 2],
    ['loopback', ['loopback']],
    [
      '10.0.0.5, 172.16.0.0/12,fd00::/8, uniquelocal',
      ['10.0.0.5', '172.16.0.0/12', 'fd00::/8', 'uniquelocal'],
    ],
  ])('reads TRUST_PROXY=%s', (value, expected) => {
    expect(loadConfig({ TRUST_PROXY: value }).trustProxy).toEqual(expected);
  });

  it.each([
    // Trusting every hop lets any client pick its IP (ERR_ERL_PERMISSIVE_TRUST_PROXY).
    'true',
    'yes',
    '-1',
    '33',
    '10.0.0.300',
    '10.1',
    '10.0.0.0/33',
    'loopback,',
    'proxy.internal',
  ])('rejects TRUST_PROXY=%s', (value) => {
    expect(() => loadConfig({ TRUST_PROXY: value })).toThrow('TRUST_PROXY');
  });

  it.each([
    ['a non-numeric port', { PORT: 'http' }],
    ['an out-of-range port', { PORT: '70000' }],
    ['a non-PostgreSQL URL', { DATABASE_URL: 'mysql://user@localhost/db' }],
    ['an unknown log level', { LOG_LEVEL: 'verbose' }],
    ['an unknown NODE_ENV', { NODE_ENV: 'staging' }],
  ])('rejects %s', (_label, env) => {
    expect(() => loadConfig(env)).toThrow(ConfigError);
  });

  it('accepts production with strong secrets', () => {
    const config = loadConfig({
      NODE_ENV: 'production',
      INGEST_TOKEN: strongToken,
      DATABASE_URL: productionDb,
      ...productionAuth,
    });
    expect(config.isProduction).toBe(true);
    expect(config.admin).toEqual({
      username: 'soc-admin',
      passwordHash: strongHash,
      usingDevPassword: false,
    });
  });

  it('takes a setup code in the place of an account, for whoever sets it up in the dashboard', () => {
    const production = {
      NODE_ENV: 'production',
      INGEST_TOKEN: strongToken,
      DATABASE_URL: productionDb,
      SESSION_SECRET: productionAuth.SESSION_SECRET,
    };
    const code = '0123456789abcdef0123';
    const config = loadConfig({ ...production, SETUP_CODE: code });
    expect(config).toMatchObject({ admin: null, setupCode: code });
    expect(() => loadConfig({ ...production, SETUP_CODE: 'too-short' })).toThrow(
      /SETUP_CODE: must be at least 20 characters/,
    );
    // Half an account is a mistake, and not a reason to let somebody else create one.
    expect(() =>
      loadConfig({ ...production, SETUP_CODE: code, ADMIN_USERNAME: 'soc-admin' }),
    ).toThrow('ADMIN_PASSWORD_HASH');
    const both = loadConfig({ ...production, ...productionAuth, SETUP_CODE: 'x' });
    expect(both.admin?.username).toBe('soc-admin');
    expect(both.setupCode).toBeNull();
    // To try it: a development server without a code has the development sign-in.
    expect(loadConfig({ SETUP_CODE: 'x' })).toMatchObject({ admin: null, setupCode: 'x' });
    expect(loadConfig({}).setupCode).toBeNull();
  });

  it('uses the development sign-in and secret outside production', () => {
    const config = loadConfig({});
    expect(config.admin).toEqual({
      username: DEV_ADMIN_USERNAME,
      passwordHash: DEV_ADMIN_PASSWORD_HASH,
      usingDevPassword: true,
    });
    expect(config.sessionSecret).toBe(DEV_SESSION_SECRET);
  });

  it('reads rate limits, lockout and session lifetimes (S1 constants moved here)', () => {
    expect(loadConfig({})).toMatchObject({
      rateLimits: {
        ingest: { windowMs: 60_000, limit: 120 },
        upload: { windowMs: 60_000, limit: 120 },
        auth: { windowMs: 60_000, limit: 30 },
      },
      login: { maxFailures: 5, lockoutMs: 15 * 60_000 },
      session: { idleMs: 120 * 60_000, maxAgeMs: 12 * 3_600_000 },
    });
    expect(
      loadConfig({
        RATE_LIMIT_INGEST_PER_MINUTE: '600',
        RATE_LIMIT_UPLOAD_PER_MINUTE: '5',
        RATE_LIMIT_AUTH_PER_MINUTE: '10',
        LOGIN_MAX_FAILURES: '3',
        LOGIN_LOCKOUT_MINUTES: '60',
        SESSION_IDLE_MINUTES: '30',
        SESSION_MAX_HOURS: '8',
      }),
    ).toMatchObject({
      rateLimits: { ingest: { limit: 600 }, upload: { limit: 5 }, auth: { limit: 10 } },
      login: { maxFailures: 3, lockoutMs: 60 * 60_000 },
      session: { idleMs: 30 * 60_000, maxAgeMs: 8 * 3_600_000 },
    });
  });

  it('reads the ordering of live events and the checkpoint interval (S12)', () => {
    expect(loadConfig({}).detection).toEqual({
      reorderWindowMs: 10_000,
      reorderIdleMs: 5_000,
      reorderMaxEvents: 100_000,
      maxFutureSkewMs: 86_400_000,
      checkpointMs: 15_000,
    });
    expect(
      loadConfig({
        REORDER_WINDOW_SECONDS: '0',
        REORDER_IDLE_MS: '250',
        REORDER_MAX_EVENTS: '5000',
        MAX_FUTURE_SKEW_SECONDS: '0',
        DETECTOR_CHECKPOINT_SECONDS: '60',
      }).detection,
    ).toEqual({
      reorderWindowMs: 0,
      reorderIdleMs: 250,
      reorderMaxEvents: 5_000,
      maxFutureSkewMs: 0,
      checkpointMs: 60_000,
    });
  });

  it.each([
    ['a negative reorder window', { REORDER_WINDOW_SECONDS: '-1' }],
    ['a reorder window over an hour', { REORDER_WINDOW_SECONDS: '3601' }],
    ['an idle release under 100 ms', { REORDER_IDLE_MS: '50' }],
    ['a buffer of less than a thousand events', { REORDER_MAX_EVENTS: '10' }],
    ['a future skew over a week', { MAX_FUTURE_SKEW_SECONDS: '604801' }],
    ['a checkpoint interval of zero', { DETECTOR_CHECKPOINT_SECONDS: '0' }],
  ])('refuses %s', (_name, env) => {
    expect(() => loadConfig(env)).toThrow(ConfigError);
  });

  it.each([
    ['a zero rate limit', { RATE_LIMIT_INGEST_PER_MINUTE: '0' }],
    ['a fractional rate limit', { RATE_LIMIT_AUTH_PER_MINUTE: '1.5' }],
    ['a lockout threshold of zero', { LOGIN_MAX_FAILURES: '0' }],
    [
      'an idle timeout longer than the session',
      { SESSION_IDLE_MINUTES: '600', SESSION_MAX_HOURS: '2' },
    ],
    ['sessions longer than a week', { SESSION_MAX_HOURS: '169' }],
    [
      'a password hash that is not argon2id',
      { ADMIN_PASSWORD_HASH: '$2b$12$abcdefghijklmnopqrstuv' },
    ],
    ['a user name with spaces', { ADMIN_USERNAME: 'soc admin' }],
  ])('rejects %s', (_label, env) => {
    expect(() => loadConfig(env)).toThrow(ConfigError);
  });

  it.each([
    [
      'the development ingest token',
      { INGEST_TOKEN: DEV_INGEST_TOKEN, DATABASE_URL: productionDb },
      'INGEST_TOKEN',
    ],
    [
      'a short ingest token',
      { INGEST_TOKEN: 'short-token', DATABASE_URL: productionDb },
      'INGEST_TOKEN',
    ],
    ['the development database password', { DATABASE_URL: DEV_DATABASE_URL }, 'DATABASE_URL'],
    ['no admin user name', { ADMIN_USERNAME: '' }, 'ADMIN_USERNAME'],
    ['no admin password hash', { ADMIN_PASSWORD_HASH: '' }, 'ADMIN_PASSWORD_HASH'],
    [
      'the development password hash',
      { ADMIN_PASSWORD_HASH: DEV_ADMIN_PASSWORD_HASH },
      'ADMIN_PASSWORD_HASH',
    ],
    [
      'a cheap password hash',
      { ADMIN_PASSWORD_HASH: strongHash.replace('m=19456', 'm=1024') },
      'ADMIN_PASSWORD_HASH',
    ],
    ['no session secret', { SESSION_SECRET: '' }, 'SESSION_SECRET'],
    ['the development session secret', { SESSION_SECRET: DEV_SESSION_SECRET }, 'SESSION_SECRET'],
    ['a short session secret', { SESSION_SECRET: 'x'.repeat(31) }, 'SESSION_SECRET'],
  ])('refuses to start in production with %s', (_label, env, variable) => {
    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        INGEST_TOKEN: strongToken,
        DATABASE_URL: productionDb,
        ...productionAuth,
        ...env,
      }),
    ).toThrow(variable);
  });

  it('accepts a hash with its parameters in any order', () => {
    const reordered = strongHash.replace('m=19456,t=2,p=1', 'p=1,t=2,m=19456');
    expect(
      loadConfig({
        NODE_ENV: 'production',
        INGEST_TOKEN: strongToken,
        DATABASE_URL: productionDb,
        ...productionAuth,
        ADMIN_PASSWORD_HASH: reordered,
      }).admin?.passwordHash,
    ).toBe(reordered);
  });

  describe('CONNECTOR_SECRET_KEY (S17)', () => {
    /** 32 bytes in standard base64, as `openssl rand -base64 32` prints them. */
    const key = Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 37 + 11) % 256));
    const keyText = key.toString('base64');

    it('is off by default, in development and in production', () => {
      expect(loadConfig({}).connectors.secretKey).toBeNull();
      const production = loadConfig({
        NODE_ENV: 'production',
        INGEST_TOKEN: strongToken,
        DATABASE_URL: productionDb,
        ...productionAuth,
      });
      expect(production.connectors.secretKey).toBeNull();
    });

    it('reads 32 bytes of standard base64', () => {
      expect(loadConfig({ CONNECTOR_SECRET_KEY: keyText }).connectors.secretKey).toEqual(key);
      expect(loadConfig({ CONNECTOR_SECRET_KEY: ` ${keyText}\n` }).connectors.secretKey).toEqual(
        key,
      );
    });

    it('reaches the server Docker Compose starts, where an unset key is an empty one (S17-R12)', () => {
      // Compose hands a container only the variables its service names: without this one
      // there, setting it in `.env` changed nothing and connectors stayed off.
      const compose = parseYaml(readFileSync(join(repoRoot, 'docker-compose.yml'), 'utf8')) as {
        services: { server: { environment: Record<string, string> } };
      };
      const handed = compose.services.server.environment;
      expect(handed['CONNECTOR_SECRET_KEY']).toBe('${CONNECTOR_SECRET_KEY:-}');
      // Unset on the host, the container gets the empty string: off, not a refused value.
      expect(loadConfig({ CONNECTOR_SECRET_KEY: '' }).connectors.secretKey).toBeNull();
    });

    it('refuses anything else, naming the variable and never the value', () => {
      const bad = [
        keyText.slice(0, -1),
        `${keyText}=`,
        keyText.replace(/=$/, ''),
        Buffer.alloc(31, 7).toString('base64'),
        Buffer.alloc(48, 7).toString('base64'),
        key.toString('base64url'),
        `${keyText.slice(0, 20)} ${keyText.slice(21)}`,
        Buffer.alloc(32, 0).toString('base64'),
        Buffer.alloc(32, 0x41).toString('base64'),
        'dev-connector-key-change-me',
      ];
      for (const value of bad) {
        expect(parseConnectorKey(value), value).toBeUndefined();
        try {
          loadConfig({ CONNECTOR_SECRET_KEY: value });
          expect.unreachable(value);
        } catch (err) {
          expect(err).toBeInstanceOf(ConfigError);
          expect(String(err)).toContain('CONNECTOR_SECRET_KEY');
          expect(String(err)).not.toContain(value.trim());
        }
      }
    });
  });

  describe('the secrets of before (S41)', () => {
    const key = (byte: number) =>
      Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 5 + byte) % 256)).toString('base64');

    it('are none, unless a secret is being changed', () => {
      const none = { sessionSecret: null, connectorKey: null };
      expect(loadConfig({}).previous).toEqual(none);
      // As Docker Compose hands them when nobody sets them.
      const empty = { SESSION_SECRET_PREVIOUS: '', CONNECTOR_SECRET_KEY_PREVIOUS: '' };
      expect(loadConfig(empty).previous).toEqual(none);
      const compose = readFileSync(join(repoRoot, 'docker-compose.yml'), 'utf8');
      for (const name of Object.keys(empty)) expect(compose).toContain(`${name}: \${${name}:-}`);
    });

    it('are read with the ones that take their place', () => {
      const { previous } = loadConfig({
        SESSION_SECRET: 'the new one',
        SESSION_SECRET_PREVIOUS: 'the old one',
        CONNECTOR_SECRET_KEY: key(1),
        CONNECTOR_SECRET_KEY_PREVIOUS: key(2),
      });
      expect(previous.sessionSecret).toBe('the old one');
      expect(previous.connectorKey?.toString('base64')).toBe(key(2));
    });

    it.each([
      ['alone', { SESSION_SECRET_PREVIOUS: 'the-old-one' }],
      ['the same', { SESSION_SECRET: 'the-old-one', SESSION_SECRET_PREVIOUS: 'the-old-one' }],
      ['alone', { CONNECTOR_SECRET_KEY_PREVIOUS: key(3) }],
      ['the same', { CONNECTOR_SECRET_KEY: key(3), CONNECTOR_SECRET_KEY_PREVIOUS: key(3) }],
      ['no key', { CONNECTOR_SECRET_KEY: key(3), CONNECTOR_SECRET_KEY_PREVIOUS: 'the-old-one' }],
    ])('are refused when they are %s, without saying them', (_, env) => {
      let said = '';
      try {
        loadConfig(env);
      } catch (err) {
        said = String(err);
      }
      expect(said).toContain('_PREVIOUS');
      expect(said).not.toContain('the-old-one');
      expect(said).not.toContain(key(3));
    });
  });

  describe('retention of events (S19)', () => {
    it('is off until someone asks for it', () => {
      expect(loadConfig({}).retention).toEqual({ days: null, maxBytes: null });
      expect(loadConfig({ EVENT_RETENTION_DAYS: '', EVENT_RETENTION_GB: ' ' }).retention).toEqual({
        days: null,
        maxBytes: null,
      });
    });

    it('reads whole days and gigabytes', () => {
      expect(
        loadConfig({ EVENT_RETENTION_DAYS: '90', EVENT_RETENTION_GB: '200' }).retention,
      ).toEqual({ days: 90, maxBytes: 200e9 });
    });

    it.each(['0', '-1', '2.5', '3651', 'ninety', '90 days'])('refuses %s days', (value) => {
      expect(() => loadConfig({ EVENT_RETENTION_DAYS: value })).toThrow(/EVENT_RETENTION_DAYS/);
    });

    it('reaches the server Docker Compose starts, with a lock table for a year of days', () => {
      const compose = parseYaml(readFileSync(join(repoRoot, 'docker-compose.yml'), 'utf8')) as {
        services: {
          server: { environment: Record<string, string> };
          postgres: { command: string[]; shm_size: string };
        };
      };
      const handed = compose.services.server.environment;
      expect(handed['EVENT_RETENTION_DAYS']).toBe('${EVENT_RETENTION_DAYS:-}');
      expect(handed['EVENT_RETENTION_GB']).toBe('${EVENT_RETENTION_GB:-}');
      expect(compose.services.postgres.command).toContain('max_locks_per_transaction=512');
      // The 64 MB of Docker are not enough for several searches over 31 million events (S18-06).
      expect(compose.services.postgres.shm_size).toBe('256mb');
    });
  });

  describe('the room for events (S41)', () => {
    it('has a part that is never used, and a limit for each token', () => {
      expect(loadConfig({}).room).toEqual({ reserveBytes: 1e9, tokenBytesPerDay: 5e9 });
      const { room } = loadConfig({ DISK_RESERVE_GB: '20', INGEST_TOKEN_GB_PER_DAY: '50' });
      expect(room).toEqual({ reserveBytes: 20e9, tokenBytesPerDay: 50e9 });
    });

    it('has no limits when somebody says so', () => {
      const { room } = loadConfig({ DISK_RESERVE_GB: '0', INGEST_TOKEN_GB_PER_DAY: '0' });
      expect(room).toEqual({ reserveBytes: 0, tokenBytesPerDay: null });
      expect(() => loadConfig({ DISK_RESERVE_GB: '-1' })).toThrow(/DISK_RESERVE_GB/);
    });

    it('reaches the server Docker Compose starts', () => {
      const compose = readFileSync(join(repoRoot, 'docker-compose.yml'), 'utf8');
      expect(compose).toContain('DISK_RESERVE_GB: ${DISK_RESERVE_GB:-1}');
      expect(compose).toContain('INGEST_TOKEN_GB_PER_DAY: ${INGEST_TOKEN_GB_PER_DAY:-5}');
    });
  });

  describe('the archive of events (S22)', () => {
    it('is off until someone gives it a folder', () => {
      expect(loadConfig({}).archiveDir).toBeNull();
      expect(loadConfig({ EVENT_ARCHIVE_DIR: ' ' }).archiveDir).toBeNull();
    });

    it('is where it says, from the root of the repository if it does not say from where', () => {
      const elsewhere = resolve('/mnt/nas/ambar');
      expect(loadConfig({ EVENT_ARCHIVE_DIR: elsewhere }).archiveDir).toBe(elsewhere);
      expect(loadConfig({ EVENT_ARCHIVE_DIR: './archive' }).archiveDir).toBe(
        join(repoRoot, 'archive'),
      );
    });

    it('is in Docker a folder that the server can write in, mounted where it is told', () => {
      const compose = parseYaml(readFileSync(join(repoRoot, 'docker-compose.yml'), 'utf8')) as {
        services: { server: { environment: Record<string, string>; volumes: string[] } };
        volumes: Record<string, unknown>;
      };
      const { environment, volumes } = compose.services.server;
      const inside = '/var/lib/centinela/archive';
      expect(environment['EVENT_ARCHIVE_DIR']).toBe(`\${EVENT_ARCHIVE_DIR:+${inside}}`);
      expect(volumes).toContain(`\${EVENT_ARCHIVE_DIR:-archive}:${inside}`);
      expect(compose.volumes).toHaveProperty('archive');
      expect(foldersOfTheImage()).toContain(inside);
    });
  });

  describe('the database of countries (S28)', () => {
    it('is where the command that brings it leaves it', () => {
      const file = join(repoRoot, 'data', 'countries.mmdb');
      expect(loadConfig({}).countryDatabase).toBe(file);
      expect(countryDatabasePath({})).toBe(file);
      const elsewhere = resolve('/srv/geo.mmdb');
      expect(loadConfig({ COUNTRY_DATABASE: elsewhere }).countryDatabase).toBe(elsewhere);
      expect(countryDatabasePath({ COUNTRY_DATABASE: elsewhere })).toBe(elsewhere);
    });

    it('is in Docker a file of a volume that the server can write in', () => {
      const compose = parseYaml(readFileSync(join(repoRoot, 'docker-compose.yml'), 'utf8')) as {
        services: { server: { environment: Record<string, string>; volumes: string[] } };
        volumes: Record<string, unknown>;
      };
      const { environment, volumes } = compose.services.server;
      const inside = '/var/lib/centinela/countries';
      expect(environment['COUNTRY_DATABASE']).toBe(`${inside}/countries.mmdb`);
      expect(volumes).toContain(`countries:${inside}`);
      expect(compose.volumes).toHaveProperty('countries');
      expect(foldersOfTheImage()).toContain(inside);
    });
  });

  describe('the syslog collector of the installation (S65)', () => {
    const production = {
      NODE_ENV: 'production',
      INGEST_TOKEN: strongToken,
      DATABASE_URL: productionDb,
      ...productionAuth,
    };

    it('is not there until it has a token', () => {
      expect(loadConfig({}).syslog).toEqual({ token: null, port: 514 });
      expect(loadConfig({ SYSLOG_TOKEN: '', SYSLOG_PORT: '' }).syslog).toEqual({
        token: null,
        port: 514,
      });
      expect(loadConfig({ SYSLOG_TOKEN: 'of-the-collector', SYSLOG_PORT: '1514' }).syslog).toEqual({
        token: 'of-the-collector',
        port: 1514,
      });
      expect(() => loadConfig({ SYSLOG_PORT: '0' })).toThrow(/SYSLOG_PORT/);
    });

    it('has a token of its own, and a long one in production', () => {
      expect(() => loadConfig({ SYSLOG_TOKEN: DEV_INGEST_TOKEN })).toThrow(
        /SYSLOG_TOKEN: must be another one than INGEST_TOKEN/,
      );
      expect(() => loadConfig({ ...production, SYSLOG_TOKEN: strongToken })).toThrow(
        /SYSLOG_TOKEN: must be another one than INGEST_TOKEN/,
      );
      expect(() => loadConfig({ ...production, SYSLOG_TOKEN: 'of-the-collector' })).toThrow(
        /SYSLOG_TOKEN: must be at least 32 characters/,
      );
      const token = 'c'.repeat(32);
      expect(loadConfig({ ...production, SYSLOG_TOKEN: token }).syslog.token).toBe(token);
      expect(loadConfig(production).syslog.token).toBeNull();
    });
  });

  describe('how the server itself is (S46)', () => {
    it('gives metrics to nobody until there is a token for them', () => {
      expect(loadConfig({}).metricsToken).toBeNull();
      expect(loadConfig({ METRICS_TOKEN: ' ' }).metricsToken).toBeNull();
      expect(loadConfig({ METRICS_TOKEN: 'for-prometheus' }).metricsToken).toBe('for-prometheus');
    });

    it('wants a long one in production', () => {
      const production = {
        NODE_ENV: 'production',
        INGEST_TOKEN: strongToken,
        DATABASE_URL: productionDb,
        ...productionAuth,
      };
      expect(() => loadConfig({ ...production, METRICS_TOKEN: 'for-prometheus' })).toThrow(
        /METRICS_TOKEN: must be at least 32 characters/,
      );
      expect(loadConfig({ ...production, METRICS_TOKEN: 'm'.repeat(32) }).metricsToken).toBe(
        'm'.repeat(32),
      );
      expect(loadConfig(production).metricsToken).toBeNull();
    });

    it('looks at the disk where the program is unless it is told another', () => {
      expect(loadConfig({}).databaseDisk).toBe(resolve(repoRoot));
      const elsewhere = resolve('/var/lib/postgresql');
      expect(loadConfig({ DATABASE_DISK: elsewhere }).databaseDisk).toBe(elsewhere);
    });

    it('knows where the certificate of the dashboard is (S58)', () => {
      const place = (env: Record<string, string>) => loadConfig(env).certificate;
      expect(place({})).toBeNull();
      expect(place({ DASHBOARD_URL: 'http://localhost:5173' })).toBeNull();
      const DASHBOARD_URL = 'https://siem.company.lan';
      const name = 'siem.company.lan';
      expect(place({ DASHBOARD_URL })).toEqual({ name, host: name, port: 443 });
      expect(place({ DASHBOARD_URL: `${DASHBOARD_URL}:8443` })).toEqual({
        name,
        host: name,
        port: 8443,
      });
      // The name is of who opens it, and the server finds who has it somewhere else.
      const at = (HTTPS_CHECK_ADDRESS: string) => place({ DASHBOARD_URL, HTTPS_CHECK_ADDRESS });
      expect(at('proxy:443')).toEqual({ name, host: 'proxy', port: 443 });
      expect(at('[2001:db8::1]:8443')).toEqual({ name, host: '2001:db8::1', port: 8443 });
      expect(place({ DASHBOARD_URL: 'https://[2001:db8::1]' })).toEqual({
        name: '2001:db8::1',
        host: '2001:db8::1',
        port: 443,
      });
      for (const wrong of ['proxy', 'proxy:0', 'proxy:70000', 'https://proxy:443', 'a b:443']) {
        expect(() => at(wrong), wrong).toThrow(/HTTPS_CHECK_ADDRESS: must be as proxy:443/);
      }
      expect(() => loadConfig({ HTTPS_CHECK_ADDRESS: 'proxy:443' })).toThrow(/needs DASHBOARD_URL/);
    });

    it('takes the token from Docker Compose', () => {
      const compose = parseYaml(readFileSync(join(repoRoot, 'docker-compose.yml'), 'utf8')) as {
        services: { server: { environment: Record<string, string> } };
      };
      expect(compose.services.server.environment['METRICS_TOKEN']).toBe('${METRICS_TOKEN:-}');
    });
  });

  it('never includes secret values in error messages', () => {
    const secret = 'short-but-secret';
    try {
      loadConfig({
        NODE_ENV: 'production',
        INGEST_TOKEN: secret,
        DATABASE_URL: productionDb,
        ...productionAuth,
        SESSION_SECRET: `${secret}-session`,
      });
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(ConfigError);
      expect(String(err)).not.toContain(secret);
      expect(String(err)).toContain('SESSION_SECRET');
    }
  });
});
