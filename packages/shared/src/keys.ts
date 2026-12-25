/**
 * Keys with which a program asks the API for something in the name of an account (S41,
 * ARCHITECTURE §12.2): a script that takes the alerts to another system, or one that asks whether an address
 * is known. A machine that sends its logs has a token of ingestion, which does nothing else.
 */
import { z } from 'zod';
import { confirmBodySchema, loginBodySchema } from './auth.js';
import { utcTimestampSchema } from './events.js';

/** What a key can do: read, or work the alerts and the cases too. No key is an administrator. */
export const KEY_ROLES = ['viewer', 'analyst'] as const;
export const keyRoleSchema = z.enum(KEY_ROLES);
export type KeyRole = z.infer<typeof keyRoleSchema>;

/** Days that a key can last. */
export const KEY_DAYS = [30, 90, 180, 365] as const;

/** Of one account, among those that work. */
export const MAX_KEYS_PER_ACCOUNT = 10;
export const MAX_KEY_NAME_LENGTH = 60;

/**
 * Why a key does not work any more: somebody ended it, its days are over, its account has another
 * password since then, or the account is disabled.
 */
export const KEY_ENDINGS = ['revoked', 'expired', 'password', 'disabled'] as const;
export const keyEndingSchema = z.enum(KEY_ENDINGS);
export type KeyEnding = z.infer<typeof keyEndingSchema>;

export const apiKeySchema = z.object({
  id: z.uuid(),
  /** What it is for, as whoever made it wrote it. The audit log says it with each change. */
  name: z.string().min(1),
  /** How it begins, to know which one it is. */
  prefix: z.string().min(1),
  /** In whose name it asks. */
  username: z.string().min(1),
  /** The most that it can do. It never does more than its account can. */
  role: keyRoleSchema,
  createdAt: utcTimestampSchema,
  expiresAt: utcTimestampSchema,
  lastUsedAt: utcTimestampSchema.nullable(),
  /** Null while it works. */
  ended: keyEndingSchema.nullable(),
});
export type ApiKey = z.infer<typeof apiKeySchema>;

/** Those that work, and those that ended in the last days, the newest first. */
export const apiKeyListSchema = z.object({ items: z.array(apiKeySchema) });
export type ApiKeyList = z.infer<typeof apiKeyListSchema>;

/** `POST /api/auth/keys`: a browser that somebody left open is not enough to make one. */
export const apiKeyCreateBodySchema = confirmBodySchema.extend({
  /** Of the second factor, for the accounts that have it on. */
  code: loginBodySchema.shape.code,
  name: z
    .string()
    .trim()
    .min(1)
    .max(MAX_KEY_NAME_LENGTH)
    .regex(/^[^\p{Cc}\p{Cf}]+$/u, 'must not contain control characters'),
  role: keyRoleSchema,
  days: z.literal(KEY_DAYS),
});
export type ApiKeyCreateBody = z.infer<typeof apiKeyCreateBodySchema>;

/** A key that was just made, with its secret, which is shown once. */
export const apiKeyCreatedSchema = z.object({ key: apiKeySchema, secret: z.string().min(1) });
export type ApiKeyCreated = z.infer<typeof apiKeyCreatedSchema>;
