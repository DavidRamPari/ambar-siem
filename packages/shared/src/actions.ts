/**
 * Response actions (S36, ARCHITECTURE §7.6 and §9): what an organization's own programs can do
 * for a case, such as blocking an address, and each time that somebody asked for one. Ámbar
 * does nothing by itself: a person asks, a person approves, and then a signed webhook tells the
 * program.
 */
import { z } from 'zod';
import { DELIVERY_ERRORS, deliveryErrorSchema, webhookCredentialsSchema } from './destinations.js';
import {
  MAX_ENTITY_NAME_LENGTH,
  entityKindSchema,
  entitySchema,
  type EntityKind,
} from './entities.js';
import { ipAddressSchema, utcTimestampSchema } from './events.js';
import { isStorable } from './search.js';

export const MAX_ACTIONS = 30;
export const MAX_ACTION_NAME_LENGTH = 100;
export const MAX_ACTION_DESCRIPTION_LENGTH = 500;
export const MAX_ACTION_REASON_LENGTH = 1_000;
/** For how long what was asked can be approved. What was right yesterday may not be today. */
export const APPROVAL_HOURS = 24;

/** Who approves: somebody else than whoever asks, or also whoever asks, for a team of one. */
export const ACTION_APPROVERS = ['other', 'anyone'] as const;
export const actionApproversSchema = z.enum(ACTION_APPROVERS);
export type ActionApprovers = z.infer<typeof actionApproversSchema>;

// ---------------------------------------------------------------------------
// What can be asked for
// ---------------------------------------------------------------------------

const nameSchema = z
  .string()
  .trim()
  .min(1)
  .max(MAX_ACTION_NAME_LENGTH)
  .regex(/^[^\p{Cc}\p{Cf}]+$/u, 'must not contain control characters');
const descriptionSchema = z
  .string()
  .trim()
  .max(MAX_ACTION_DESCRIPTION_LENGTH)
  .refine(isStorable, 'has a character that cannot be stored');

export const RUN_STATES = ['waiting', 'sending', 'done', 'failed', 'rejected', 'expired'] as const;
/**
 * How it goes: it waits for somebody to approve it, it is being sent, the other side took it, it
 * did not, somebody said no, or nobody said anything in time.
 */
export const runStateSchema = z.enum(RUN_STATES);
export type RunState = z.infer<typeof runStateSchema>;

export const actionSchema = z.object({
  id: z.uuid(),
  name: z.string().min(1),
  /** What it does, for whoever has to approve it. */
  description: z.string(),
  /** What it is done to. */
  target: entityKindSchema,
  approvers: actionApproversSchema,
  enabled: z.boolean(),
  /** The host that is told: all that is shown of an address that may be a secret. */
  host: z.string(),
  /** The last time that it was approved, and how that went. */
  lastRun: z.object({ at: utcTimestampSchema, state: runStateSchema }).nullable(),
  createdAt: utcTimestampSchema,
  updatedAt: utcTimestampSchema,
});
export type Action = z.infer<typeof actionSchema>;

/** `GET /api/actions`, by name. */
export const actionListSchema = z.object({ items: z.array(actionSchema) });
export type ActionList = z.infer<typeof actionListSchema>;

/** `POST /api/actions`. */
export const actionCreateBodySchema = z.strictObject({
  name: nameSchema,
  description: descriptionSchema,
  target: entityKindSchema,
  approvers: actionApproversSchema,
  credentials: webhookCredentialsSchema,
});
export type ActionCreateBody = z.input<typeof actionCreateBodySchema>;

/** `PATCH /api/actions/:id`. What was asked for before a change can no longer be approved. */
export const actionUpdateBodySchema = actionCreateBodySchema
  .extend({ enabled: z.boolean() })
  .partial()
  .refine((body) => Object.values(body).some((value) => value !== undefined), 'say what changes');
export type ActionUpdateBody = z.input<typeof actionUpdateBodySchema>;

/** The key that signs is made by the server and shown once: null when it was not made now. */
export const actionCreatedSchema = z.object({
  action: actionSchema,
  signingSecret: z.string().startsWith('whsec_').nullable(),
});
export type ActionCreated = z.infer<typeof actionCreatedSchema>;

/** Why an action cannot be added or changed so, in the `path` of the errors of a `409`. */
export const ACTION_CONFLICTS = ['name-taken', 'too-many'] as const;
export type ActionConflict = (typeof ACTION_CONFLICTS)[number];

// ---------------------------------------------------------------------------
// Each time that it is asked for
// ---------------------------------------------------------------------------

/** What it is done to. It comes from a log or from a person, and is only ever a value. */
export const actionTargetSchema = z.object({ kind: entityKindSchema, name: z.string().min(1) });
export type ActionTarget = z.infer<typeof actionTargetSchema>;

/** A name in one line. An address has to be one, and nothing else: no range, no zone. */
export function isTargetOf(kind: EntityKind, name: string): boolean {
  if (kind === 'address') return ipAddressSchema.safeParse(name).success;
  return name.length <= MAX_ENTITY_NAME_LENGTH && /^[^\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+$/u.test(name);
}

/** Why it was not done: as with a notification, or that Ámbar was off when it had to be sent. */
export const RUN_ERRORS = [...DELIVERY_ERRORS, 'late'] as const;
export const runErrorSchema = deliveryErrorSchema.extend({ code: z.enum(RUN_ERRORS) });
export type RunError = z.infer<typeof runErrorSchema>;

export const actionRunSchema = z.object({
  id: z.uuid(),
  /** The action as it was when somebody asked for it; `id` is null when it is not there now. */
  action: z.object({
    id: z.uuid().nullable(),
    name: z.string().min(1),
    description: z.string(),
    host: z.string(),
    approvers: actionApproversSchema,
  }),
  target: actionTargetSchema,
  /** Whether some alert of the case names it. */
  named: z.boolean(),
  /** What Ámbar knows of it now. */
  about: entitySchema.pick({ importance: true, owner: true, address: true }).nullable(),
  /**
   * The people who signed in to Ámbar from the target, when it is an address, in the last thirty
   * days. Null when nobody did.
   */
  signedIn: z.object({ people: z.int().positive(), lastAt: utcTimestampSchema }).nullable(),
  reason: z.string().min(1),
  state: runStateSchema,
  askedAt: utcTimestampSchema,
  askedBy: z.string().min(1),
  /** When it can no longer be approved. */
  expiresAt: utcTimestampSchema,
  /** Who approved it or said no, when, and why not. */
  decidedAt: utcTimestampSchema.nullable(),
  decidedBy: z.string().nullable(),
  note: z.string().nullable(),
  /** When the other side took it, or when it was given up. */
  endedAt: utcTimestampSchema.nullable(),
  /** Why it was not taken the last time that it was tried. */
  error: runErrorSchema.nullable(),
});
export type ActionRun = z.infer<typeof actionRunSchema>;

const sentenceSchema = z
  .string()
  .trim()
  .min(1)
  .max(MAX_ACTION_REASON_LENGTH)
  .refine(isStorable, 'has a character that cannot be stored');

/** `POST /api/cases/:id/runs`: somebody asks for an action. */
export const runCreateBodySchema = z.strictObject({
  actionId: z.uuid(),
  /** Of the kind that the action takes. */
  target: z.string().trim().min(1).max(MAX_ENTITY_NAME_LENGTH),
  reason: sentenceSchema,
});
export type RunCreateBody = z.input<typeof runCreateBodySchema>;

/** `POST /api/cases/:id/runs/:runId/reject`, also by whoever asked and thought again. */
export const runRejectBodySchema = z.strictObject({
  note: sentenceSchema.nullable().default(null),
});
export type RunRejectBody = z.input<typeof runRejectBodySchema>;

export const caseRunParamsSchema = z.object({ id: z.uuid(), runId: z.uuid() });

// ---------------------------------------------------------------------------
// What the other side gets
// ---------------------------------------------------------------------------

/**
 * The body of the webhook, signed as those of the notifications (§7.4). `webhook-id` is the same
 * each time that one approval is sent: whoever gets it twice does it once.
 */
export const actionBodySchema = z.object({
  type: z.enum(['action.run', 'test']),
  /** When it was approved. */
  timestamp: utcTimestampSchema,
  data: z.object({
    action: z.string(),
    target: actionTargetSchema.nullable(),
    reason: z.string().nullable(),
    case: z.object({ number: z.int().positive(), title: z.string() }).nullable(),
    askedBy: z.string().nullable(),
    approvedBy: z.string().nullable(),
  }),
});
export type ActionBody = z.infer<typeof actionBodySchema>;
