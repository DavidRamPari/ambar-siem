/**
 * Exceptions (S26, ARCHITECTURE §5.9 and §9): what is normal in one place and a rule should
 * not raise an alert for. Each one says what the event has to say, who decided it, why and
 * until when. What it leaves out is counted.
 */
import { z } from 'zod';
import { levelSchema, ruleTypeSchema } from './alerts.js';
import { utcTimestampSchema } from './events.js';
import { isStorable } from './search.js';

/** How a value of the event is compared, always without regard to upper and lower case. */
export const EXCEPTION_KINDS = ['is', 'starts', 'ends', 'contains', 'network'] as const;
export const exceptionKindSchema = z.enum(EXCEPTION_KINDS);
export type ExceptionKind = z.infer<typeof exceptionKindSchema>;

export const MAX_EXCEPTION_CONDITIONS = 10;
export const MAX_EXCEPTION_VALUES = 50;
export const MAX_EXCEPTION_VALUE_LENGTH = 2_000;
/** A shorter part of a value is in nearly every one. */
export const MIN_EXCEPTION_PART_LENGTH = 3;
export const MAX_EXCEPTION_REASON_LENGTH = 500;
/** Nothing is left out for longer than this without somebody looking at it again. */
export const MAX_EXCEPTION_DAYS = 365;
/** The same, when it is for every rule. */
export const MAX_EVERY_RULE_DAYS = 90;
/** In force at the same time. */
export const MAX_EXCEPTIONS = 500;

const PARTS: ReadonlySet<ExceptionKind> = new Set(['starts', 'ends', 'contains']);

const storableText = z.string().refine(isStorable, 'has a character that cannot be stored');

const addressSchema = z.union([z.ipv4(), z.ipv6()]);
/** The widest networks: one with more addresses would be nearly any. */
const MIN_PREFIX = { v4: 8, v6: 16 } as const;

/** What is wrong with a value for its kind; undefined when it can be used. */
export function exceptionValueProblem(kind: ExceptionKind, value: string): string | undefined {
  if (PARTS.has(kind) && value.trim().length < MIN_EXCEPTION_PART_LENGTH) {
    return `must have at least ${MIN_EXCEPTION_PART_LENGTH} characters`;
  }
  if (kind !== 'network' || addressSchema.safeParse(value).success) return undefined;
  const version = z.cidrv4().safeParse(value).success
    ? 'v4'
    : z.cidrv6().safeParse(value).success
      ? 'v6'
      : undefined;
  if (version === undefined) return 'must be an address or a network, such as 10.0.0.0/24';
  const prefix = Number(value.slice(value.indexOf('/') + 1));
  return prefix < MIN_PREFIX[version] ? `must be /${MIN_PREFIX[version]} or longer` : undefined;
}

export const exceptionConditionSchema = z
  .strictObject({
    /** As the event names it. */
    field: storableText.trim().min(1).max(200),
    kind: exceptionKindSchema,
    /** One of them is enough. They are what they say: `*` is an asterisk. */
    values: z
      .array(storableText.min(1).max(MAX_EXCEPTION_VALUE_LENGTH))
      .min(1)
      .max(MAX_EXCEPTION_VALUES),
  })
  .superRefine(({ kind, values }, context) => {
    for (const [i, value] of values.entries()) {
      const message = exceptionValueProblem(kind, value);
      if (message !== undefined) {
        context.addIssue({ code: 'custom', path: ['values', i], message });
      }
    }
  });
export type ExceptionCondition = z.infer<typeof exceptionConditionSchema>;

/** All of them have to be so. */
export const exceptionConditionsSchema = z
  .array(exceptionConditionSchema)
  .min(1)
  .max(MAX_EXCEPTION_CONDITIONS);

/** What it is for: the alerts of one rule, or of every one when it is null. */
const scopeSchema = z.guid().nullable();

const daysSchema = z.number().int().min(1).max(MAX_EXCEPTION_DAYS);
const reasonSchema = storableText.trim().min(1).max(MAX_EXCEPTION_REASON_LENGTH);

const notTooLong = ({ ruleId, days }: { ruleId: string | null; days: number }) =>
  ruleId !== null || days <= MAX_EVERY_RULE_DAYS;

export const exceptionBodySchema = z
  .strictObject({
    ruleId: scopeSchema,
    conditions: exceptionConditionsSchema,
    reason: reasonSchema,
    /** How long it is in force, from now. */
    days: daysSchema,
    /** Closes the alerts that are open and it would have left out. */
    closeOpen: z.boolean().default(false),
    /**
     * What those are: a rule that was wrong, or something that did happen and is normal here, as
     * the scanner of the house (S79).
     */
    closeAs: z.enum(['false_positive', 'benign']).default('false_positive'),
    /** The alert that it is written from, which goes with them if what is kept of it holds. */
    alertId: z.uuid().optional(),
  })
  .refine(notTooLong, {
    message: `at most ${MAX_EVERY_RULE_DAYS} days when it is for every rule`,
    path: ['days'],
  });
/** What the dashboard sends; `closeOpen` and `closeAs` may be left out. */
export type ExceptionBody = z.input<typeof exceptionBodySchema>;

export const exceptionPatchBodySchema = z
  .strictObject({ reason: reasonSchema.optional(), days: daysSchema.optional() })
  .refine(({ reason, days }) => reason !== undefined || days !== undefined, {
    message: 'says nothing to change',
  });
export type ExceptionPatchBody = z.infer<typeof exceptionPatchBodySchema>;

const count = z.number().int().min(0);

/** `ended`: somebody ended it before its time. */
export const EXCEPTION_STATES = ['active', 'expired', 'ended'] as const;

export const ruleExceptionSchema = z.object({
  id: z.uuid(),
  ruleId: scopeSchema,
  /** Null when it is for every rule, or when its rule is not there any more. */
  ruleTitle: z.string().nullable(),
  conditions: z.array(
    z.object({ field: z.string(), kind: exceptionKindSchema, values: z.array(z.string()) }),
  ),
  reason: z.string(),
  createdBy: z.string(),
  createdAt: utcTimestampSchema,
  /** It leaves out what happened before this. */
  until: utcTimestampSchema,
  state: z.enum(EXCEPTION_STATES),
  endedBy: z.string().nullable(),
  endedAt: utcTimestampSchema.nullable(),
  /** How many times it kept a rule from raising an alert, and when the last one happened. */
  leftOut: count,
  lastLeftOut: utcTimestampSchema.nullable(),
});
export type RuleException = z.infer<typeof ruleExceptionSchema>;

export const exceptionsQuerySchema = z.object({
  /** Those of this rule and the ones that are for every rule. */
  ruleId: z.guid().optional(),
  /** `past`: those that are not in force any more, the newest of them. */
  state: z.enum(['active', 'past']).default('active'),
});
export type ExceptionsQuery = z.infer<typeof exceptionsQuerySchema>;

export const exceptionListSchema = z.object({ items: z.array(ruleExceptionSchema) });
export type ExceptionList = z.infer<typeof exceptionListSchema>;

export const exceptionCreatedSchema = z.object({
  exception: ruleExceptionSchema,
  /** How many alerts it closed. */
  closed: count,
});
export type ExceptionCreated = z.infer<typeof exceptionCreatedSchema>;

/** The alerts that a new exception is tried on: those of the last days. */
export const EXCEPTION_REACH_DAYS = 30;

export const exceptionReachBodySchema = z.strictObject({
  ruleId: scopeSchema,
  conditions: exceptionConditionsSchema,
  /** The alert that it is written from. */
  alertId: z.uuid().optional(),
});
export type ExceptionReachBody = z.infer<typeof exceptionReachBodySchema>;

/** `POST /api/exceptions/reach`: what an exception would have done in the last days. */
export const exceptionReachSchema = z.object({
  /** The alerts of the rule, or of every one, in those days. */
  alerts: count,
  /** Those it was tried on: the newest whose events are still there. */
  looked: count,
  /** Those there would not have been. */
  covered: count,
  /**
   * The ones that count more events than they keep, when all those that they keep hold. What
   * the others said is not known, so they are not among the covered ones.
   */
  partly: z.object({ alerts: count, events: count, kept: count }),
  /**
   * Whether what is kept of the alert that it is written from holds. Null without one, when it
   * is closed and when nothing of it is left.
   */
  own: z.boolean().nullable(),
  /** The open ones that can be closed with it: the covered ones, and its own if that holds. */
  open: count,
});
export type ExceptionReach = z.infer<typeof exceptionReachSchema>;

// ---- the noise -------------------------------------------------------------------------------------

export const NOISE_DAYS = [7, 30, 90] as const;
/** The rules that the report has: those with the most alerts, if they have more than one. */
export const MAX_NOISE_RULES = 10;

export const noiseQuerySchema = z.object({
  /** How many days to look at. */
  days: z
    .enum(['7', '30', '90'])
    .default('30')
    .transform((days) => Number(days)),
});

export const noiseRuleSchema = z.object({
  id: z.string(),
  title: z.string(),
  type: ruleTypeSchema,
  /** The one its alerts have now; null when the rule is not there any more. */
  level: levelSchema.nullable(),
  enabled: z.boolean(),
  /** Its alerts in those days, and how many times it matched. */
  alerts: count,
  matches: count,
  closed: count,
  /** Of the closed ones, those that somebody said were a false alarm or something normal. */
  harmless: count,
  /** What is the same in most of its alerts, the most repeated first. */
  often: z.array(
    z.object({ what: z.enum(['host', 'user', 'ip']), value: z.string(), alerts: count }),
  ),
  /** Exceptions in force that are for this rule, and what they have left out. */
  exceptions: count,
  leftOut: count,
});
export type NoiseRule = z.infer<typeof noiseRuleSchema>;

export const noiseSchema = z.object({
  days: z.number().int(),
  /** When those days begin. */
  from: utcTimestampSchema,
  /** The alerts of every rule in those days. */
  alerts: count,
  rules: z.array(noiseRuleSchema).max(MAX_NOISE_RULES),
});
export type Noise = z.infer<typeof noiseSchema>;
