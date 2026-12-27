/**
 * Authentication, ingest tokens and the audit log (session S6), and the accounts of the people
 * who use the dashboard (S32): request and response schemas for `/api/auth/*`, `/api/accounts`,
 * `/api/tokens` and `/api/audit` (ARCHITECTURE §9).
 */
import { z } from 'zod';
import { cursorSchema, csvEnumSchema, limitSchema, pageSchema } from './api.js';
import { jsonSchema, sourceTypeSchema, SOURCE_TYPES, utcTimestampSchema } from './events.js';

// ---------------------------------------------------------------------------
// Cookies and headers shared by the server and the dashboard
// ---------------------------------------------------------------------------

/** httpOnly session cookie; the `__Host-` prefix forces `Secure`, `Path=/` and no `Domain`. */
export const SESSION_COOKIE = '__Host-centinela';
/** CSRF double-submit cookie, readable by the dashboard's JavaScript. */
export const CSRF_COOKIE = '__Host-centinela-csrf';
/**
 * The same two cookies without the prefix and without `Secure`, used only in development
 * over plain HTTP on `localhost`: WebKit (Safari) does not store `Secure` cookies from
 * `http://localhost`, and a `__Host-` cookie must be `Secure`. HTTPS and production always
 * use the `__Host-` names.
 */
export const LOCAL_SESSION_COOKIE = 'centinela-local';
export const LOCAL_CSRF_COOKIE = 'centinela-local-csrf';
/** Header that must repeat the CSRF cookie on every state-changing request. */
export const CSRF_HEADER = 'X-CSRF-Token';

// ---------------------------------------------------------------------------
// Roles (S32, ARCHITECTURE §12.1)
// ---------------------------------------------------------------------------

/**
 * What an account may do, from the one that may least: each role can do all that the one
 * before it can. `viewer` sees and changes nothing; `analyst` works with alerts and rules;
 * `admin` also decides who enters and what is connected.
 */
export const ROLES = ['viewer', 'analyst', 'admin'] as const;
export const roleSchema = z.enum(ROLES);
export type Role = z.infer<typeof roleSchema>;

/** Whether `role` can do what `least` can. */
export function hasRole(role: Role, least: Role): boolean {
  return ROLES.indexOf(role) >= ROLES.indexOf(least);
}

// ---------------------------------------------------------------------------
// POST /api/auth/login, GET /api/auth/me, POST /api/auth/logout
// ---------------------------------------------------------------------------

export const MAX_USERNAME_LENGTH = 128;
export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_LENGTH = 1024;
/** Six digits, or a recovery code of sixteen letters and digits, with spaces or dashes. */
const codeSchema = z.string().trim().min(1).max(40);

export const loginBodySchema = z.strictObject({
  username: z.string().min(1).max(MAX_USERNAME_LENGTH),
  password: z.string().min(1).max(MAX_PASSWORD_LENGTH),
  /** Of the second factor, for an account that has it. */
  code: codeSchema.optional(),
});
export type LoginBody = z.infer<typeof loginBodySchema>;

/** Where an account comes from: ADMIN_USERNAME and ADMIN_PASSWORD_HASH, or the dashboard. */
export const accountOriginSchema = z.enum(['configuration', 'dashboard']);
export type AccountOrigin = z.infer<typeof accountOriginSchema>;

/** The signed-in analyst; answer of `POST /api/auth/login` and `GET /api/auth/me`. */
export const sessionInfoSchema = z.object({
  id: z.uuid(),
  username: z.string().min(1),
  /** The name of the person; empty when nobody wrote it. */
  name: z.string(),
  role: roleSchema,
  origin: accountOriginSchema,
  /**
   * Whether it signs in with a code besides the password, whether the configuration asks for
   * it, and how many recovery codes it has.
   */
  secondFactor: z.boolean(),
  secondFactorRequired: z.boolean(),
  recoveryCodes: z.int().nonnegative(),
  /**
   * What it has to do before anything else: choose a password in the place of the temporary
   * one, or turn on the second factor where the configuration asks for it.
   */
  pending: z.enum(['password', 'second-factor']).nullable(),
  /** Absolute end of the session; idle sessions end earlier. */
  expiresAt: utcTimestampSchema,
});
export type SessionInfo = z.infer<typeof sessionInfoSchema>;

/**
 * Why a sign-in was refused, in the `path` of the errors of its problem, for what is not a
 * wrong user name or password: the dashboard asks for the code, or says it in words.
 */
export const SIGN_IN_REASONS = [
  'code-needed',
  'code-wrong',
  'code-locked',
  'code-unreadable',
  'temporary-expired',
  // With a passkey (S40): it opens nothing here, it took too long, what it says is not right, or
  // it has signed fewer times than it had.
  'passkey-unknown',
  'passkey-late',
  'passkey-wrong',
  'passkey-copied',
  // The one of the provider, once its code is asked for: it was too long ago.
  'provider-late',
] as const;
export type SignInReason = (typeof SIGN_IN_REASONS)[number];

// ---------------------------------------------------------------------------
// One's own account: password and second factor (S32)
// ---------------------------------------------------------------------------

const passwordSchema = z.string().min(1).max(MAX_PASSWORD_LENGTH);

/** Why a new password is not taken, in the `path` of the errors of its problem. */
export const PASSWORD_PROBLEMS = ['too-short', 'same', 'has-username', 'repeated'] as const;
export type PasswordProblem = (typeof PASSWORD_PROBLEMS)[number];

/** `POST /api/auth/password`: what is wrong with the new one is answered as a `400`. */
export const passwordBodySchema = z.strictObject({
  current: passwordSchema,
  password: passwordSchema,
});
export type PasswordBody = z.infer<typeof passwordBodySchema>;

/**
 * `POST /api/auth/second-factor/draft` and `POST /api/auth/recovery-codes`: the password again,
 * and a code for an account that has the second factor on.
 */
export const confirmBodySchema = z.strictObject({
  password: passwordSchema,
  /** Of the second factor, for the accounts that have it on. */
  code: codeSchema.optional(),
});
export type ConfirmBody = z.infer<typeof confirmBodySchema>;

/** What an app of codes needs, before anything is kept. */
export const secondFactorDraftSchema = z.object({
  /** For whoever types it: base32, in groups of four. */
  secret: z.string().min(16),
  /** For whoever points the camera at it: `otpauth://totp/…`. */
  uri: z.string().startsWith('otpauth://totp/'),
  /** The same secret, sealed by the server, to give back with the first code. */
  draft: z.string().min(1),
});
export type SecondFactorDraft = z.infer<typeof secondFactorDraftSchema>;

/** `POST /api/auth/second-factor`: turns it on. */
export const secondFactorOnBodySchema = z.strictObject({
  draft: z.string().min(1).max(1024),
  code: codeSchema,
});
export type SecondFactorOnBody = z.infer<typeof secondFactorOnBodySchema>;

/** Shown once: each one signs in once in the place of a code. */
export const recoveryCodesSchema = z.object({ codes: z.array(z.string().min(16)).min(1) });
export type RecoveryCodes = z.infer<typeof recoveryCodesSchema>;

/** `POST /api/auth/second-factor/off`. */
export const secondFactorOffBodySchema = z.strictObject({
  password: passwordSchema,
  code: codeSchema,
});
export type SecondFactorOffBody = z.infer<typeof secondFactorOffBodySchema>;

// ---------------------------------------------------------------------------
// The accounts of the others: /api/accounts, for administrators (S32)
// ---------------------------------------------------------------------------

export const MAX_ACCOUNTS = 200;
export const MAX_ACCOUNT_USERNAME_LENGTH = 64;
export const MAX_ACCOUNT_NAME_LENGTH = 100;

/** The name somebody signs in with. Two that differ only in capitals are the same. */
export const accountUsernameSchema = z
  .string()
  .trim()
  .min(1)
  .max(MAX_ACCOUNT_USERNAME_LENGTH)
  .regex(/^[A-Za-z0-9][A-Za-z0-9._@-]*$/, 'letters, digits, ".", "_", "@" and "-"');

/** Printable text only: the name is shown to others and written to the audit log. */
const accountNameSchema = z
  .string()
  .trim()
  .max(MAX_ACCOUNT_NAME_LENGTH)
  .regex(/^[^\p{Cc}\p{Cf}]*$/u, 'name must not contain control characters');

export const accountSchema = z.object({
  id: z.uuid(),
  username: z.string().min(1),
  name: z.string(),
  role: roleSchema,
  origin: accountOriginSchema,
  secondFactor: z.boolean(),
  /** Until when its temporary password works; null once the person chose their own. */
  temporaryUntil: utcTimestampSchema.nullable(),
  createdAt: utcTimestampSchema,
  createdBy: z.string().nullable(),
  lastSignInAt: utcTimestampSchema.nullable(),
  /** An account is never deleted, since the audit log names it: it is disabled. */
  disabledAt: utcTimestampSchema.nullable(),
});
export type Account = z.infer<typeof accountSchema>;

export const accountListSchema = z.object({ items: z.array(accountSchema) });
export type AccountList = z.infer<typeof accountListSchema>;

export const accountCreateBodySchema = z.strictObject({
  username: accountUsernameSchema,
  name: accountNameSchema.default(''),
  role: roleSchema,
});
export type AccountCreateBody = z.input<typeof accountCreateBodySchema>;

export const accountUpdateBodySchema = z
  .strictObject({
    name: accountNameSchema.optional(),
    role: roleSchema.optional(),
    disabled: z.boolean().optional(),
  })
  .refine((body) => Object.values(body).some((value) => value !== undefined), {
    message: 'say what changes',
  });
export type AccountUpdateBody = z.input<typeof accountUpdateBodySchema>;

/** An account with the password to give to its owner, which is shown once. */
export const accountWithPasswordSchema = z.object({
  account: accountSchema,
  temporaryPassword: z.string().min(16),
});
export type AccountWithPassword = z.infer<typeof accountWithPasswordSchema>;

/** Why an account cannot be changed so, in the `path` of the errors of a `409`. */
export const ACCOUNT_CONFLICTS = [
  'username-taken',
  'too-many',
  'own-account',
  'configuration',
  'second-factor-required',
  'last-administrator',
  'too-many-keys',
  'too-many-passkeys',
  'passkey-taken',
] as const;
export type AccountConflict = (typeof ACCOUNT_CONFLICTS)[number];

// ---------------------------------------------------------------------------
// The first administrator: GET and POST /api/auth/setup (S43)
// ---------------------------------------------------------------------------

/**
 * What the sign-in page has to know before anybody signs in: whether nobody can enter yet, so the
 * first administrator has to be created, whether somebody has a passkey, and the name of the
 * provider of the organization, or null (S40).
 */
export const setupStateSchema = z.object({
  needed: z.boolean(),
  passkeys: z.boolean(),
  provider: z.string().nullable(),
});
export type SetupState = z.infer<typeof setupStateSchema>;

export const setupBodySchema = z.strictObject({
  /** The one of SETUP_CODE: whoever installed it has it, and nobody else of the network. */
  code: z.string().trim().min(1).max(200),
  username: accountUsernameSchema,
  name: accountNameSchema.default(''),
  /** What is wrong with it is answered as a `400`, as in `POST /api/auth/password`. */
  password: passwordSchema,
});
export type SetupBody = z.input<typeof setupBodySchema>;

/** Why the first administrator was not created, in the `path` of the errors of the problem. */
export const SETUP_REASONS = ['setup-code', 'setup-done'] as const;
export type SetupReason = (typeof SETUP_REASONS)[number];

// ---------------------------------------------------------------------------
// Ingest tokens: GET/POST /api/tokens, POST /api/tokens/:id/revoke
// ---------------------------------------------------------------------------

export const MAX_TOKEN_LABEL_LENGTH = 100;
/** Most host names or prefixes one token may name. */
export const MAX_TOKEN_HOSTS = 100;

/**
 * A host a scoped token may send for (ARCHITECTURE §9): a host name as a request or one of
 * its lines may carry it, or the start of one followed by `*`. A name holds letters,
 * digits, `.`, `_` and `-`, and `:` for a device that names itself by an IPv6 address, as
 * a collector sender's `hosts` do (S16-R16). Hosts compare without regard to case, so
 * patterns are stored lower-cased. Nothing here is ever compiled as a regex.
 */
export const tokenHostPatternSchema = z
  .string()
  .trim()
  .min(1)
  .max(256)
  .regex(/^[A-Za-z0-9._:-]*\*?$/, 'a host name, or the start of one followed by "*"')
  .toLowerCase();

const unique = <T>(values: T[]): T[] => [...new Set(values)];

/** A stored ingest token. The secret itself is shown once, when the token is created. */
export const ingestTokenSchema = z.object({
  id: z.uuid(),
  label: z.string().min(1).max(MAX_TOKEN_LABEL_LENGTH),
  /** First characters of the secret, so an operator can tell tokens apart. */
  prefix: z.string().min(1),
  /** Source types the token may send; empty: every source. */
  sources: z.array(sourceTypeSchema),
  /** Host names, or prefixes ending in `*`, the token may send for; empty: every host. */
  hosts: z.array(z.string().min(1)),
  createdAt: utcTimestampSchema,
  lastUsedAt: utcTimestampSchema.nullable(),
  revokedAt: utcTimestampSchema.nullable(),
});
export type IngestToken = z.infer<typeof ingestTokenSchema>;

export const ingestTokenListSchema = z.object({ items: z.array(ingestTokenSchema) });
export type IngestTokenList = z.infer<typeof ingestTokenListSchema>;

export const ingestTokenCreateBodySchema = z.strictObject({
  label: z
    .string()
    .trim()
    .min(1)
    .max(MAX_TOKEN_LABEL_LENGTH)
    // Printable text only: the label is shown in the dashboard and written to the audit log.
    .regex(/^[^\p{Cc}\p{Cf}]+$/u, 'label must not contain control characters'),
  /** Leave empty to allow every source. */
  sources: z.array(sourceTypeSchema).max(SOURCE_TYPES.length).default([]).transform(unique),
  /** Leave empty to allow every host. */
  hosts: z.array(tokenHostPatternSchema).max(MAX_TOKEN_HOSTS).default([]).transform(unique),
});
/** What the dashboard sends; `sources` and `hosts` may be left out. */
export type IngestTokenCreateBody = z.input<typeof ingestTokenCreateBodySchema>;

export const ingestTokenCreatedSchema = z.object({
  token: ingestTokenSchema,
  /** The bearer token for `POST /api/ingest`; it cannot be shown again. */
  secret: z.string().min(32),
});
export type IngestTokenCreated = z.infer<typeof ingestTokenCreatedSchema>;

// ---------------------------------------------------------------------------
// Audit log: GET /api/audit
// ---------------------------------------------------------------------------

export const AUDIT_ACTIONS = [
  'auth.login',
  'auth.login_failed',
  'auth.lockout',
  'auth.logout',
  'auth.password',
  'auth.second_factor_on',
  'auth.second_factor_off',
  'auth.recovery_codes',
  'auth.passkey_add',
  'auth.passkey_remove',
  'auth.provider_link',
  'auth.provider_unlink',
  'auth.sessions_end',
  'account.create',
  'account.update',
  'account.password',
  'account.second_factor_off',
  'case.open',
  'case.update',
  'case.comment',
  'case.close',
  'case.reopen',
  'case.evidence',
  'case.summary',
  'case.task',
  'action.create',
  'action.update',
  'action.delete',
  'action.test',
  'action.ask',
  'action.approve',
  'action.reject',
  'action.run',
  'alert.triage',
  'alert.bulk_triage',
  'rule.update',
  'rule.create',
  'rule.edit',
  'rule.delete',
  'token.create',
  'token.revoke',
  'key.create',
  'key.revoke',
  'ingest.upload',
  'host.create',
  'host.update',
  /** One that never sent anything (S54). */
  'host.delete',
  /** One that is not going to send any more (S67). */
  'host.retire',
  /** A firewall or another device that sends syslog (S65). */
  'device.create',
  'device.update',
  'device.delete',
  'connector.create',
  'connector.update',
  'connector.delete',
  'destination.create',
  'destination.update',
  'destination.delete',
  'destination.test',
  'events.expire',
  'events.export',
  'events.restore',
  'events.release',
  'search.save',
  'search.delete',
  'hunt.start',
  'hunt.stop',
  'exception.create',
  'exception.update',
  'exception.end',
  'entity.update',
  'entity.import',
  'indicators.create',
  'indicators.update',
  'indicators.import',
  'indicators.delete',
  'audit.accept',
  'secret.change',
] as const;
export const auditActionSchema = z.enum(AUDIT_ACTIONS);
export type AuditAction = z.infer<typeof auditActionSchema>;

/** The longest action name an entry may carry. */
export const MAX_AUDIT_ACTION_LENGTH = 100;

/**
 * The action of a stored entry: one of `AUDIT_ACTIONS`, or a name this version does not
 * know. Entries are never rewritten, so after a rollback the log holds actions a newer
 * version wrote; they must not stop the log from being read (S14-R10). Writing an entry
 * and filtering the log still take only known actions (`auditActionSchema`).
 */
export const storedAuditActionSchema = z.string().min(1).max(MAX_AUDIT_ACTION_LENGTH);

export function isAuditAction(action: string): action is AuditAction {
  return auditActionSchema.safeParse(action).success;
}

export const auditEntrySchema = z.object({
  id: z.uuid(),
  at: utcTimestampSchema,
  /** Signed-in analyst, or the attempted user name for a failed login (attacker-chosen). */
  actor: z.string().nullable(),
  action: storedAuditActionSchema,
  /** Alert, rule or token id the action applies to. */
  target: z.string().nullable(),
  ip: z.string().nullable(),
  details: z.record(z.string(), jsonSchema),
});
export type AuditEntry = z.infer<typeof auditEntrySchema>;

export const auditQuerySchema = z.object({
  action: csvEnumSchema(AUDIT_ACTIONS).optional(),
  cursor: cursorSchema.optional(),
  limit: limitSchema,
});
export type AuditQuery = z.infer<typeof auditQuerySchema>;

export const auditPageSchema = pageSchema(auditEntrySchema);
export type AuditPage = z.infer<typeof auditPageSchema>;
