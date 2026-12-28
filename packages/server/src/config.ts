/**
 * Server configuration from environment variables (ARCHITECTURE §15), validated with zod.
 * Development defaults let `npm run dev` work out of the box; production refuses to start
 * with the development secrets or without the admin credentials.
 */
import { isAbsolute, resolve } from 'node:path';
import ipaddr from 'ipaddr.js';
import { z } from 'zod';
import { MIN_PRODUCTION_ARGON2, parseArgon2idHash } from './auth/phc.js';
import { readProvider, type ProviderSettings } from './auth/provider-settings.js';
import type { CertificatePlace } from './health/certificate.js';
import { repoRoot } from './paths.js';
import { readSummaries, type SummarySettings } from './summary/settings.js';

export const DEV_DATABASE_URL = 'postgres://centinela:centinela@localhost:5432/centinela';
export const DEV_INGEST_TOKEN = 'dev-ingest-token-change-me';
export const DEV_DATABASE_PASSWORD = 'centinela';
export const MIN_PRODUCTION_TOKEN_LENGTH = 32;

/** Development sign-in (`admin` / `centinela-dev`); production refuses both the hash and the password. */
export const DEV_ADMIN_USERNAME = 'admin';
export const DEV_ADMIN_PASSWORD = 'centinela-dev';
export const DEV_ADMIN_PASSWORD_HASH =
  '$argon2id$v=19$m=65536,p=4,t=3$YhaR1/jbzCvM/0fnfvl7XQ$UCStiHN2Xq4nZZzKQc5nvLrr9HxSkIehlpNuQDkifzk';
export const DEV_SESSION_SECRET = 'dev-session-secret-change-me';
export const MIN_PRODUCTION_SECRET_LENGTH = 32;

const LOG_LEVELS = ['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'] as const;

/**
 * Express `trust proxy`: `false` (default: the socket address is the client), the number of
 * proxy hops in front of the server, or the proxies' addresses and subnets. `true` is
 * refused: it trusts every hop, so any client could choose its own IP with
 * `X-Forwarded-For` and walk around the rate limits, the sign-in lockout and the audit log
 * (express-rate-limit reports it as ERR_ERL_PERMISSIVE_TRUST_PROXY).
 */
export type TrustProxy = false | number | string[];

/** proxy-addr's names for the special ranges. */
const TRUST_PROXY_KEYWORDS = new Set(['loopback', 'linklocal', 'uniquelocal']);
export const MAX_TRUST_PROXY_HOPS = 32;

function isStrictIp(text: string): boolean {
  return ipaddr.IPv4.isValidFourPartDecimal(text) || ipaddr.IPv6.isValid(text);
}

/** An address, a subnet in CIDR notation or a keyword (`loopback`, ...). */
function isTrustedProxyEntry(entry: string): boolean {
  if (TRUST_PROXY_KEYWORDS.has(entry)) return true;
  const slash = entry.indexOf('/');
  if (slash === -1) return isStrictIp(entry);
  const address = entry.slice(0, slash);
  const prefix = entry.slice(slash + 1);
  if (!isStrictIp(address) || !/^\d{1,3}$/.test(prefix)) return false;
  return Number(prefix) <= (ipaddr.IPv4.isValidFourPartDecimal(address) ? 32 : 128);
}

/** `TRUST_PROXY` → Express setting, or undefined when the value is not allowed. */
export function parseTrustProxy(raw: string): TrustProxy | undefined {
  const value = raw.trim();
  if (value === '' || value === 'false' || value === '0') return false;
  if (/^\d+$/.test(value)) {
    const hops = Number(value);
    return hops <= MAX_TRUST_PROXY_HOPS ? hops : undefined;
  }
  const entries = value.split(',').map((entry) => entry.trim());
  return entries.every(isTrustedProxyEntry) ? entries : undefined;
}

/** Empty strings count as unset, so `FOO=` in a .env file falls back to the default. */
const optionalString = z
  .string()
  .optional()
  .transform((v) => (v === undefined || v.trim() === '' ? undefined : v));

const connectorKeyVar = optionalString.pipe(
  z
    .string()
    .refine((value) => parseConnectorKey(value) !== undefined, {
      message: 'must be 32 random bytes in base64 (openssl rand -base64 32)',
    })
    .optional(),
);

/** A whole number in `[min, max]`, or undefined when it is not set. */
const optionalIntVar = (min: number, max: number) =>
  optionalString.pipe(z.coerce.number<string | undefined>().int().min(min).max(max).optional());

/** A whole number in `[min, max]` with a default. */
const intVar = (min: number, max: number, fallback: number) =>
  optionalString.pipe(
    z.coerce.number<string | undefined>().int().min(min).max(max).default(fallback),
  );

/** Whose accounts have to sign in with a code besides the password (S32). */
export const SECOND_FACTOR_POLICIES = ['nobody', 'administrators', 'everybody'] as const;
export type SecondFactorPolicy = (typeof SECOND_FACTOR_POLICIES)[number];

const ADMIN_USERNAME_PATTERN = /^[\x21-\x7e]{1,128}$/;

/** The longest line takes a second or two, and a slow machine several times that (S74). */
const MIN_STUCK_SECONDS = 10;
const STUCK_SECONDS = 60;

/** Of `SETUP_CODE`, in production: enough for nobody to find it by trying. */
const MIN_SETUP_CODE_LENGTH = 20;

/** Where `npm run countries:update` leaves the database of countries (S28). */
const DEFAULT_COUNTRY_DATABASE = './data/countries.mmdb';

/** Bytes of `CONNECTOR_SECRET_KEY` (S17): an AES-256 key. */
export const CONNECTOR_KEY_BYTES = 32;

/**
 * `CONNECTOR_SECRET_KEY` (S17, ARCHITECTURE §15): 32 random bytes in standard base64, as
 * `openssl rand -base64 32` prints them, which encrypt connector credentials. Undefined for
 * anything else: other alphabets, missing padding, another length, or the same byte 32
 * times (a placeholder such as `AAAA…`), which no random key is.
 */
export function parseConnectorKey(text: string): Buffer | undefined {
  const value = text.trim();
  // Buffer.from skips characters outside the alphabet without a word; check them first.
  if (!/^[A-Za-z0-9+/]{43}=$/.test(value)) return undefined;
  const key = Buffer.from(value, 'base64');
  if (key.length !== CONNECTOR_KEY_BYTES) return undefined;
  return key.every((byte) => byte === key[0]) ? undefined : key;
}

/** `proxy:443`, or `[2001:db8::1]:443`, taken apart. */
function addressOf(text: string): { host: string; port: number } | undefined {
  const [, six, name, port] = /^(?:\[([0-9a-f:.]+)\]|([a-z0-9._-]+)):(\d{1,5})$/i.exec(text) ?? [];
  const host = six ?? name;
  return host === undefined || Number(port) < 1 || Number(port) > 65535
    ? undefined
    : { host, port: Number(port) };
}

/**
 * Where to look at the certificate that browsers and hosts see (S58): in the dashboard, or where
 * `HTTPS_CHECK_ADDRESS` says that the server finds who has it. Null without HTTPS.
 */
function certificatePlace(
  dashboard: string | undefined,
  address: string | undefined,
): CertificatePlace | null {
  const url = dashboard === undefined ? null : new URL(dashboard);
  if (url?.protocol !== 'https:') return null;
  const name = url.hostname.replace(/^\[|\]$/g, '');
  const own = { host: name, port: Number(url.port || 443) };
  return { name, ...(address === undefined ? own : (addressOf(address) ?? own)) };
}

const connectorKey = (text: string | undefined): Buffer | null =>
  text === undefined ? null : (parseConnectorKey(text) ?? null);

/**
 * With `SETUP_CODE` and no account in the configuration, whoever has the code creates the first
 * administrator in the dashboard (S43).
 */
function isSetUpInTheDashboard(env: {
  SETUP_CODE?: string | undefined;
  ADMIN_USERNAME?: string | undefined;
  ADMIN_PASSWORD_HASH?: string | undefined;
}): boolean {
  return (
    env.SETUP_CODE !== undefined &&
    env.ADMIN_USERNAME === undefined &&
    env.ADMIN_PASSWORD_HASH === undefined
  );
}

const envSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    PORT: optionalString.pipe(
      z.coerce.number<string | undefined>().int().min(1).max(65535).default(3000),
    ),
    DATABASE_URL: optionalString.pipe(
      z.url({ protocol: /^postgres(?:ql)?$/ }).default(DEV_DATABASE_URL),
    ),
    LOG_LEVEL: optionalString.pipe(z.enum(LOG_LEVELS).default('info')),
    INGEST_TOKEN: optionalString.pipe(z.string().default(DEV_INGEST_TOKEN)),
    SYSLOG_TOKEN: optionalString,
    SYSLOG_PORT: intVar(1, 65_535, 514),
    RULES_DIR: optionalString.pipe(z.string().default('./rules')),
    CONTENT_DIR: optionalString.pipe(z.string().default('./content')),
    TRUST_PROXY: optionalString.pipe(
      z
        .string()
        .default('false')
        .refine((value) => parseTrustProxy(value) !== undefined, {
          message:
            'must be false, a hop count (1-32) or a comma-separated list of proxy addresses, subnets or loopback/linklocal/uniquelocal; true is refused because it lets any client choose its IP',
        }),
    ),
    ADMIN_USERNAME: optionalString.pipe(
      z
        .string()
        .regex(ADMIN_USERNAME_PATTERN, 'must be 1-128 printable characters without spaces')
        .optional(),
    ),
    ADMIN_PASSWORD_HASH: optionalString.pipe(
      z
        .string()
        .refine((hash) => parseArgon2idHash(hash) !== undefined, {
          message: 'must be an argon2id hash (run `npm run hash-password`)',
        })
        .optional(),
    ),
    SETUP_CODE: optionalString,
    SESSION_SECRET: optionalString,
    SESSION_SECRET_PREVIOUS: optionalString,
    REQUIRE_SECOND_FACTOR: optionalString.pipe(z.enum(SECOND_FACTOR_POLICIES).default('nobody')),
    DASHBOARD_URL: optionalString,
    SIGN_IN_ISSUER: optionalString,
    SIGN_IN_CLIENT_ID: optionalString,
    SIGN_IN_CLIENT_SECRET: optionalString,
    SIGN_IN_NAME: optionalString,
    SIGN_IN_DOMAIN: optionalString,
    SIGN_IN_SECOND_FACTOR: optionalString.pipe(z.enum(['ambar', 'provider']).default('ambar')),
    RATE_LIMIT_INGEST_PER_MINUTE: intVar(1, 100_000, 120),
    RATE_LIMIT_UPLOAD_PER_MINUTE: intVar(1, 10_000, 120),
    RATE_LIMIT_AUTH_PER_MINUTE: intVar(1, 10_000, 30),
    RATE_LIMIT_KEY_PER_MINUTE: intVar(1, 100_000, 300),
    INGEST_MAX_PENDING: intVar(1, 1_000, 16),
    INGEST_MAX_PENDING_PER_TOKEN: intVar(1, 1_000, 4),
    LOGIN_MAX_FAILURES: intVar(1, 100, 5),
    LOGIN_LOCKOUT_MINUTES: intVar(1, 1_440, 15),
    SESSION_IDLE_MINUTES: intVar(1, 10_080, 120),
    SESSION_MAX_HOURS: intVar(1, 168, 12),
    REORDER_WINDOW_SECONDS: intVar(0, 3_600, 10),
    REORDER_IDLE_MS: intVar(100, 600_000, 5_000),
    REORDER_MAX_EVENTS: intVar(1_000, 5_000_000, 100_000),
    MAX_FUTURE_SKEW_SECONDS: intVar(0, 604_800, 86_400),
    DETECTOR_CHECKPOINT_SECONDS: intVar(1, 3_600, 15),
    STUCK_AFTER_SECONDS: optionalIntVar(0, 3_600),
    EVENT_RETENTION_DAYS: optionalIntVar(1, 3_650),
    EVENT_RETENTION_GB: optionalIntVar(1, 1_000_000),
    DISK_RESERVE_GB: intVar(0, 1_000, 1),
    INGEST_TOKEN_GB_PER_DAY: intVar(0, 1_000_000, 5),
    EVENT_ARCHIVE_DIR: optionalString,
    COUNTRY_DATABASE: optionalString.pipe(z.string().default(DEFAULT_COUNTRY_DATABASE)),
    METRICS_TOKEN: optionalString,
    DATABASE_DISK: optionalString,
    HTTPS_CA_FILE: optionalString,
    HTTPS_CHECK_ADDRESS: optionalString.pipe(
      z
        .string()
        .refine((text) => addressOf(text) !== undefined, { message: 'must be as proxy:443' })
        .optional(),
    ),
    CONNECTOR_SECRET_KEY: connectorKeyVar,
    CONNECTOR_SECRET_KEY_PREVIOUS: connectorKeyVar,
    AI_URL: optionalString,
    AI_MODEL: optionalString,
    AI_KEY: optionalString,
  })
  .superRefine((env, ctx) => {
    for (const name of ['SESSION_SECRET', 'CONNECTOR_SECRET_KEY'] as const) {
      const before = env[`${name}_PREVIOUS`];
      if (before === undefined || (env[name] !== undefined && env[name] !== before)) continue;
      ctx.addIssue({
        code: 'custom',
        path: [`${name}_PREVIOUS`],
        message: `is the one that ${name} takes the place of: both are needed, and not the same`,
      });
    }
    // With the same one, what the collector sends could be of any host.
    if (env.SYSLOG_TOKEN === env.INGEST_TOKEN) {
      ctx.addIssue({
        code: 'custom',
        path: ['SYSLOG_TOKEN'],
        message: 'must be another one than INGEST_TOKEN',
      });
    }
    if ((env.STUCK_AFTER_SECONDS ?? 0) > 0 && (env.STUCK_AFTER_SECONDS ?? 0) < MIN_STUCK_SECONDS) {
      ctx.addIssue({
        code: 'custom',
        path: ['STUCK_AFTER_SECONDS'],
        message: `must be 0, which looks at nothing, or ${MIN_STUCK_SECONDS} at least`,
      });
    }
    if (env.SESSION_IDLE_MINUTES > env.SESSION_MAX_HOURS * 60) {
      ctx.addIssue({
        code: 'custom',
        path: ['SESSION_IDLE_MINUTES'],
        message: 'must not be longer than SESSION_MAX_HOURS',
      });
    }
    if (env.HTTPS_CHECK_ADDRESS !== undefined && !env.DASHBOARD_URL?.startsWith('https://')) {
      ctx.addIssue({
        code: 'custom',
        path: ['HTTPS_CHECK_ADDRESS'],
        message: 'needs DASHBOARD_URL, with https, which has the name of the certificate',
      });
    }
    const isProduction = env.NODE_ENV === 'production';
    for (const [name, message] of [
      ...readProvider(env, isProduction).problems,
      ...readSummaries(env).problems,
    ]) {
      ctx.addIssue({ code: 'custom', path: [name], message });
    }
    if (!isProduction) return;
    const setUpInTheDashboard = isSetUpInTheDashboard(env);
    if (setUpInTheDashboard && (env.SETUP_CODE ?? '').length < MIN_SETUP_CODE_LENGTH) {
      ctx.addIssue({
        code: 'custom',
        path: ['SETUP_CODE'],
        message: `must be at least ${MIN_SETUP_CODE_LENGTH} characters in production`,
      });
    }
    if (env.ADMIN_USERNAME === undefined && !setUpInTheDashboard) {
      ctx.addIssue({
        code: 'custom',
        path: ['ADMIN_USERNAME'],
        message: 'is required in production, or SETUP_CODE in the place of both',
      });
    }
    if (env.ADMIN_PASSWORD_HASH === undefined) {
      if (!setUpInTheDashboard) {
        ctx.addIssue({
          code: 'custom',
          path: ['ADMIN_PASSWORD_HASH'],
          message: 'is required in production (run `npm run hash-password`)',
        });
      }
    } else if (env.ADMIN_PASSWORD_HASH === DEV_ADMIN_PASSWORD_HASH) {
      ctx.addIssue({
        code: 'custom',
        path: ['ADMIN_PASSWORD_HASH'],
        message: 'must not be the development password hash in production',
      });
    } else {
      const params = parseArgon2idHash(env.ADMIN_PASSWORD_HASH);
      if (params && (params.m < MIN_PRODUCTION_ARGON2.m || params.t < MIN_PRODUCTION_ARGON2.t)) {
        ctx.addIssue({
          code: 'custom',
          path: ['ADMIN_PASSWORD_HASH'],
          message: `must use at least m=${MIN_PRODUCTION_ARGON2.m} and t=${MIN_PRODUCTION_ARGON2.t} in production`,
        });
      }
    }
    if (env.SESSION_SECRET === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['SESSION_SECRET'],
        message: 'is required in production',
      });
    } else if (env.SESSION_SECRET === DEV_SESSION_SECRET) {
      ctx.addIssue({
        code: 'custom',
        path: ['SESSION_SECRET'],
        message: 'must be changed from the development default in production',
      });
    } else if (env.SESSION_SECRET.length < MIN_PRODUCTION_SECRET_LENGTH) {
      ctx.addIssue({
        code: 'custom',
        path: ['SESSION_SECRET'],
        message: `must be at least ${MIN_PRODUCTION_SECRET_LENGTH} characters in production`,
      });
    }
    if (env.INGEST_TOKEN === DEV_INGEST_TOKEN) {
      ctx.addIssue({
        code: 'custom',
        path: ['INGEST_TOKEN'],
        message: 'must be changed from the development default in production',
      });
    } else if (env.INGEST_TOKEN.length < MIN_PRODUCTION_TOKEN_LENGTH) {
      ctx.addIssue({
        code: 'custom',
        path: ['INGEST_TOKEN'],
        message: `must be at least ${MIN_PRODUCTION_TOKEN_LENGTH} characters in production`,
      });
    }
    for (const name of ['METRICS_TOKEN', 'SYSLOG_TOKEN'] as const) {
      const token = env[name];
      if (token === undefined || token.length >= MIN_PRODUCTION_TOKEN_LENGTH) continue;
      ctx.addIssue({
        code: 'custom',
        path: [name],
        message: `must be at least ${MIN_PRODUCTION_TOKEN_LENGTH} characters in production`,
      });
    }
    if (decodeURIComponent(new URL(env.DATABASE_URL).password) === DEV_DATABASE_PASSWORD) {
      ctx.addIssue({
        code: 'custom',
        path: ['DATABASE_URL'],
        message: 'must not use the development database password in production',
      });
    }
  });

export interface RateLimitOptions {
  windowMs: number;
  /** Requests per client IP per window. */
  limit: number;
}

export interface Config {
  nodeEnv: 'development' | 'test' | 'production';
  isProduction: boolean;
  port: number;
  databaseUrl: string;
  logLevel: (typeof LOG_LEVELS)[number];
  ingestToken: string;
  /** The syslog collector of the installation (S65): its token, or null without one, and where it listens. */
  syslog: { token: string | null; port: number };
  /** Absolute path; relative values are resolved against the repository root. */
  rulesDir: string;
  /** Absolute path; relative values are resolved against the repository root. */
  contentDir: string;
  trustProxy: TrustProxy;
  /**
   * The account of ADMIN_USERNAME, always an administrator. Null when there is none, and then
   * the first administrator is created in the dashboard with `setupCode` (S43).
   */
  admin: {
    username: string;
    /** argon2id PHC string. */
    passwordHash: string;
    /** True when the development password hash is in use (never in production). */
    usingDevPassword: boolean;
  } | null;
  /** Null when there is an account in the configuration. */
  setupCode: string | null;
  /**
   * Keys the session id hashes and CSRF tokens, and seals the second factors; changing it signs
   * everyone out and makes the second factors unreadable (S32).
   */
  sessionSecret: string;
  /** Whose accounts have to turn on the second factor before anything else (S32). */
  secondFactor: SecondFactorPolicy;
  /** With whom people can sign in besides a password; null for nobody (S40). */
  provider: ProviderSettings | null;
  /** With which AI the summaries of the cases are written; null for none (S37). */
  summaries: SummarySettings | null;
  /**
   * One-minute windows. `ingest` is per token (S11); `upload` and `auth` are per client IP,
   * and `auth` also limits requests to `/api/ingest` without a valid token, per client IP.
   */
  rateLimits: {
    ingest: RateLimitOptions;
    upload: RateLimitOptions;
    auth: RateLimitOptions;
    /** Of each key of a program (S41). */
    key: RateLimitOptions;
  };
  /**
   * `/api/ingest` requests in progress at once before the next is answered `503`, and
   * how many of them one token may hold before its next is answered `429` (S11, S11-09).
   */
  ingest: { maxPending: number; maxPendingPerToken: number };
  /**
   * Temporary lockout: `maxFailures` failed sign-ins from one client as one account lock the two
   * for `lockoutMs`, and four times as many as any account lock the client (S32).
   */
  login: { maxFailures: number; lockoutMs: number };
  /** Sessions end after `idleMs` without requests, and at the latest after `maxAgeMs`. */
  session: { idleMs: number; maxAgeMs: number };
  /** Ordering of live events and the detector checkpoint (ARCHITECTURE §6.2, §6.3). */
  detection: {
    /** How far behind the newest event the reorder buffer waits before evaluating. */
    reorderWindowMs: number;
    /** With no new batch for this long, everything buffered is evaluated. */
    reorderIdleMs: number;
    reorderMaxEvents: number;
    /** Events dated further ahead of the receive time than this are rejected. */
    maxFutureSkewMs: number;
    /** How often the detector's state is saved while it changes. */
    checkpointMs: number;
  };
  /** After how long in one thing the server is ended, to start again (S74); 0 never does. */
  stuckAfterSeconds: number;
  /**
   * Which days of events are removed (ARCHITECTURE §8.5): those that ended more than `days`
   * ago, and the oldest while all of them take more than `maxBytes`. Null: no such limit.
   */
  retention: { days: number | null; maxBytes: number | null };
  /**
   * The room of the disk that is never used for events, and what each token can bring in a day
   * (S41, ARCHITECTURE §7.7). Zero, and null, for no such limit.
   */
  room: { reserveBytes: number; tokenBytesPerDay: number | null };
  /**
   * The folder where events are written before they leave the database (ARCHITECTURE §8.8), an
   * absolute path like `rulesDir`. Null: there is no archive, and what leaves is gone.
   */
  archiveDir: string | null;
  /**
   * The database that says in which country an address is (S28), an absolute path. No country
   * is shown while there is no file there.
   */
  countryDatabase: string;
  /** What Prometheus sends to read `/api/metrics` (S46); null when nothing is there. */
  metricsToken: string | null;
  /**
   * A folder of the disk where the database is, an absolute path, whose room the page of Health
   * tells (S46). By default the one where the program is, which is that of both in one machine.
   */
  databaseDisk: string;
  /**
   * The certificate of the authority that signed the one of the dashboard, a PEM file with an
   * absolute path, when it is one that no machine knows (S43). The configuration of each host
   * carries it. Null when the authority is one of those that everybody knows.
   */
  httpsCaFile: string | null;
  /** Who has the certificate that browsers and hosts see, to say when it ends (S58). */
  certificate: CertificatePlace | null;
  /**
   * Connectors (S17): the key that encrypts their credentials, or null when
   * `CONNECTOR_SECRET_KEY` is unset. Without it no connector runs and none can be added;
   * the server says so when it starts.
   */
  connectors: { secretKey: Buffer | null };
  /**
   * The secrets that these ones take the place of (S41): what they sealed is sealed again with
   * the new ones when the server starts. Null when nothing changes.
   */
  previous: { sessionSecret: string | null; connectorKey: Buffer | null };
}

const MINUTE_MS = 60_000;
const perMinute = (limit: number): RateLimitOptions => ({ windowMs: MINUTE_MS, limit });

export class ConfigError extends Error {
  constructor(readonly issues: string[]) {
    super(`Invalid configuration:\n${issues.map((issue) => `  - ${issue}`).join('\n')}`);
    this.name = 'ConfigError';
  }
}

function resolveDir(dir: string): string {
  return isAbsolute(dir) ? dir : resolve(repoRoot, dir);
}

/** Where `COUNTRY_DATABASE` says that the file is, for the command that brings it. */
export function countryDatabasePath(env: NodeJS.ProcessEnv = process.env): string {
  return resolveDir(optionalString.parse(env['COUNTRY_DATABASE']) ?? DEFAULT_COUNTRY_DATABASE);
}

/** Parse configuration from an environment object (defaults to `process.env`). */
export function loadConfig(env: Record<string, string | undefined> = process.env): Config {
  const result = envSchema.safeParse(env);
  if (!result.success) {
    // Messages name the variable and the rule, never the value (it may be a secret).
    throw new ConfigError(
      result.error.issues.map((issue) => `${issue.path.join('.') || '(env)'}: ${issue.message}`),
    );
  }
  const parsed = result.data;
  const setUpInTheDashboard = isSetUpInTheDashboard(parsed);
  return {
    nodeEnv: parsed.NODE_ENV,
    isProduction: parsed.NODE_ENV === 'production',
    port: parsed.PORT,
    databaseUrl: parsed.DATABASE_URL,
    logLevel: parsed.LOG_LEVEL,
    ingestToken: parsed.INGEST_TOKEN,
    syslog: { token: parsed.SYSLOG_TOKEN ?? null, port: parsed.SYSLOG_PORT },
    rulesDir: resolveDir(parsed.RULES_DIR),
    contentDir: resolveDir(parsed.CONTENT_DIR),
    trustProxy: parseTrustProxy(parsed.TRUST_PROXY) ?? false,
    admin: setUpInTheDashboard
      ? null
      : {
          username: parsed.ADMIN_USERNAME ?? DEV_ADMIN_USERNAME,
          passwordHash: parsed.ADMIN_PASSWORD_HASH ?? DEV_ADMIN_PASSWORD_HASH,
          usingDevPassword:
            (parsed.ADMIN_PASSWORD_HASH ?? DEV_ADMIN_PASSWORD_HASH) === DEV_ADMIN_PASSWORD_HASH,
        },
    setupCode: setUpInTheDashboard ? (parsed.SETUP_CODE ?? null) : null,
    sessionSecret: parsed.SESSION_SECRET ?? DEV_SESSION_SECRET,
    secondFactor: parsed.REQUIRE_SECOND_FACTOR,
    provider: readProvider(parsed, parsed.NODE_ENV === 'production').settings,
    summaries: readSummaries(parsed).settings,
    rateLimits: {
      ingest: perMinute(parsed.RATE_LIMIT_INGEST_PER_MINUTE),
      upload: perMinute(parsed.RATE_LIMIT_UPLOAD_PER_MINUTE),
      auth: perMinute(parsed.RATE_LIMIT_AUTH_PER_MINUTE),
      key: perMinute(parsed.RATE_LIMIT_KEY_PER_MINUTE),
    },
    ingest: {
      maxPending: parsed.INGEST_MAX_PENDING,
      maxPendingPerToken: parsed.INGEST_MAX_PENDING_PER_TOKEN,
    },
    login: {
      maxFailures: parsed.LOGIN_MAX_FAILURES,
      lockoutMs: parsed.LOGIN_LOCKOUT_MINUTES * MINUTE_MS,
    },
    session: {
      idleMs: parsed.SESSION_IDLE_MINUTES * MINUTE_MS,
      maxAgeMs: parsed.SESSION_MAX_HOURS * 60 * MINUTE_MS,
    },
    detection: {
      reorderWindowMs: parsed.REORDER_WINDOW_SECONDS * 1000,
      reorderIdleMs: parsed.REORDER_IDLE_MS,
      reorderMaxEvents: parsed.REORDER_MAX_EVENTS,
      maxFutureSkewMs: parsed.MAX_FUTURE_SKEW_SECONDS * 1000,
      checkpointMs: parsed.DETECTOR_CHECKPOINT_SECONDS * 1000,
    },
    // Whoever looks at the server with a debugger stops it for as long as they want.
    stuckAfterSeconds:
      parsed.STUCK_AFTER_SECONDS ?? (parsed.NODE_ENV === 'production' ? STUCK_SECONDS : 0),
    retention: {
      days: parsed.EVENT_RETENTION_DAYS ?? null,
      maxBytes: parsed.EVENT_RETENTION_GB === undefined ? null : parsed.EVENT_RETENTION_GB * 1e9,
    },
    room: {
      reserveBytes: parsed.DISK_RESERVE_GB * 1e9,
      tokenBytesPerDay:
        parsed.INGEST_TOKEN_GB_PER_DAY === 0 ? null : parsed.INGEST_TOKEN_GB_PER_DAY * 1e9,
    },
    archiveDir:
      parsed.EVENT_ARCHIVE_DIR === undefined ? null : resolveDir(parsed.EVENT_ARCHIVE_DIR),
    countryDatabase: resolveDir(parsed.COUNTRY_DATABASE),
    metricsToken: parsed.METRICS_TOKEN ?? null,
    databaseDisk: resolveDir(parsed.DATABASE_DISK ?? '.'),
    httpsCaFile: parsed.HTTPS_CA_FILE === undefined ? null : resolveDir(parsed.HTTPS_CA_FILE),
    certificate: certificatePlace(parsed.DASHBOARD_URL, parsed.HTTPS_CHECK_ADDRESS),
    connectors: { secretKey: connectorKey(parsed.CONNECTOR_SECRET_KEY) },
    previous: {
      sessionSecret: parsed.SESSION_SECRET_PREVIOUS ?? null,
      connectorKey: connectorKey(parsed.CONNECTOR_SECRET_KEY_PREVIOUS),
    },
  };
}
