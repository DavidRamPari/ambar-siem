/**
 * Passkeys, and where an account is signed in (S40, ARCHITECTURE §12.3). What is bytes goes as
 * base64url, which is how a browser writes it when it is asked for JSON.
 */
import { z } from 'zod';
import { confirmBodySchema, loginBodySchema } from './auth.js';
import { utcTimestampSchema } from './events.js';

export const MAX_PASSKEYS_PER_ACCOUNT = 10;
export const MAX_PASSKEY_NAME_LENGTH = 60;

/**
 * What a passkey can sign with, by their numbers of COSE and in the order that the browser is
 * told: ES256, which every maker has, Ed25519 and RS256, which some keys of Windows need.
 */
export const PASSKEY_ALGORITHMS = [-7, -8, -257] as const;
export const passkeyAlgorithmSchema = z.literal(PASSKEY_ALGORITHMS);
export type PasskeyAlgorithm = z.infer<typeof passkeyAlgorithmSchema>;

const bytesSchema = (longest: number) =>
  z
    .string()
    .min(1)
    .max(longest)
    .regex(/^[A-Za-z0-9_-]+$/, 'must be base64url');

export const passkeySchema = z.object({
  id: z.uuid(),
  /** As whoever made it called it: the phone, or the laptop of the office. */
  name: z.string().min(1),
  /** The address of the dashboard where it works, and nowhere else. */
  origin: z.string().min(1),
  /** Whether it is in every device of its owner, and not only in the one where it was made. */
  synced: z.boolean(),
  createdAt: utcTimestampSchema,
  lastUsedAt: utcTimestampSchema.nullable(),
});
export type Passkey = z.infer<typeof passkeySchema>;

/** `GET /api/auth/passkeys`: those of one's own account, the newest first. */
export const passkeyListSchema = z.object({ items: z.array(passkeySchema) });
export type PasskeyList = z.infer<typeof passkeyListSchema>;

/** `POST /api/auth/passkeys/draft`: a browser that somebody left open is not enough. */
export const passkeyDraftBodySchema = confirmBodySchema.extend({
  /** Of the second factor, for the accounts that have it on. */
  code: loginBodySchema.shape.code,
});
export type PasskeyDraftBody = z.infer<typeof passkeyDraftBodySchema>;

/** What the browser needs to make one. */
export const passkeyDraftSchema = z.object({
  challenge: z.string().min(1),
  user: z.object({ id: z.string().min(1), name: z.string().min(1), displayName: z.string() }),
  /** Those that the account has here already, so that no device makes a second one. */
  exclude: z.array(z.string().min(1)),
});
export type PasskeyDraft = z.infer<typeof passkeyDraftSchema>;

/** What the browser answers about the one that it made: `POST /api/auth/passkeys`. */
export const passkeyCreateBodySchema = z.strictObject({
  name: z
    .string()
    .trim()
    .min(1)
    .max(MAX_PASSKEY_NAME_LENGTH)
    .regex(/^[^\p{Cc}\p{Cf}]+$/u, 'must not contain control characters'),
  credentialId: bytesSchema(1364),
  clientData: bytesSchema(4096),
  authenticatorData: bytesSchema(8192),
  /** The public half, as SPKI: `getPublicKey()` of the browser. */
  publicKey: bytesSchema(4096),
  algorithm: passkeyAlgorithmSchema,
});
export type PasskeyCreateBody = z.infer<typeof passkeyCreateBodySchema>;

/** `POST /api/auth/login/passkey/challenge`. */
export const passkeyChallengeSchema = z.object({ challenge: z.string().min(1) });
export type PasskeyChallenge = z.infer<typeof passkeyChallengeSchema>;

/** `POST /api/auth/login/passkey`: what the passkey signed. */
export const passkeyLoginBodySchema = z.strictObject({
  credentialId: bytesSchema(1364),
  clientData: bytesSchema(4096),
  authenticatorData: bytesSchema(8192),
  signature: bytesSchema(2048),
});
export type PasskeyLoginBody = z.infer<typeof passkeyLoginBodySchema>;

// ---------------------------------------------------------------------------
// Where an account is signed in: /api/auth/sessions
// ---------------------------------------------------------------------------

export const SIGN_IN_WAYS = ['password', 'passkey', 'provider'] as const;
export const signInWaySchema = z.enum(SIGN_IN_WAYS);
export type SignInWay = z.infer<typeof signInWaySchema>;

export const ownSessionSchema = z.object({
  id: z.uuid(),
  /** The one that asks. */
  current: z.boolean(),
  signedInWith: signInWaySchema,
  ip: z.string().nullable(),
  /** What the browser says that it is; anybody can write anything there. */
  userAgent: z.string().nullable(),
  createdAt: utcTimestampSchema,
  lastSeenAt: utcTimestampSchema,
  expiresAt: utcTimestampSchema,
});
export type OwnSession = z.infer<typeof ownSessionSchema>;

/** Those that are good now: the one that asks first, and then the last one that did something. */
export const ownSessionListSchema = z.object({ items: z.array(ownSessionSchema) });
export type OwnSessionList = z.infer<typeof ownSessionListSchema>;

/** `POST /api/auth/sessions/end-others`: how many there were. */
export const sessionsEndedSchema = z.object({ ended: z.int().nonnegative() });
export type SessionsEnded = z.infer<typeof sessionsEndedSchema>;
