import { z } from 'zod';

/**
 * Why a rule raised an alert (S21b, ARCHITECTURE §5.8): what it asks for that the event has,
 * and where in the event it is. For a correlation, what it counts or waits for.
 */

/** How a rule compares a value with what it looks for. */
export const REASON_KINDS = [
  'is',
  'contains',
  'starts',
  'ends',
  /** With `*` or `?` in the middle. */
  'pattern',
  'regex',
  /** An address inside a range. */
  'network',
  'lt',
  'lte',
  'gt',
  'gte',
  /** The event has the field, with any value. */
  'exists',
  /** The event does not have the field, or has it empty. */
  'absent',
  /** The same as another field, or with what it says somewhere. */
  'same',
  'contains-field',
  'starts-field',
  'ends-field',
  /** A part of a date. */
  'minute',
  'hour',
  'day',
  'week',
  'month',
  'year',
  /** Anything else than that, or nothing. */
  'not',
  /** It is another thing, which is the same for what the rule is about (S77). */
  'counts-as',
] as const;
export const reasonKindSchema = z.enum(REASON_KINDS);
export type ReasonKind = z.infer<typeof reasonKindSchema>;

/** A part of what the event says: text, or how many characters were left out. */
export const saidPartSchema = z.union([
  z.object({
    text: z.string().min(1),
    /** It is what the rule looks for. */
    hit: z.boolean(),
  }),
  z.object({ cut: z.number().int().positive() }),
]);
export type SaidPart = z.infer<typeof saidPartSchema>;

export const matchReasonSchema = z.object({
  /** As the rule names it; null when it looks in the whole line. */
  field: z.string().min(1).nullable(),
  /** The fields of the event that it is, when they have other names there (S25). */
  from: z.array(z.string().min(1)),
  kind: reasonKindSchema,
  /**
   * What the rule looks for and is there: one text or several. Empty for a field that only has
   * to be there, or not.
   */
  wanted: z.array(z.string()),
  /** How `wanted` is written in the event, when it is not as such. */
  encoding: z.enum(['base64', 'utf16']).nullable(),
  /** What the event says in that field; null when it says nothing. */
  said: z.array(saidPartSchema).nullable(),
  /**
   * `said` is not in the log as such. It is an address as the server that answers it reads it, and
   * the log has it written in another way (S75, S79).
   */
  read: z.boolean(),
});
export type MatchReason = z.infer<typeof matchReasonSchema>;

export const sigmaWhySchema = z.object({
  type: z.literal('sigma'),
  /** The event it is about: the newest of the alert. */
  eventId: z.uuid(),
  /** Empty when the rule takes everything but its exceptions. */
  reasons: z.array(matchReasonSchema),
  /** The rule also names cases that it leaves out, and the event is none of them. */
  exceptions: z.boolean(),
});

export const correlationWhySchema = z.object({
  type: z.literal('correlation'),
  counts: z.enum([
    'event_count',
    'value_count',
    'value_sum',
    'value_avg',
    'value_median',
    'value_percentile',
    'temporal',
    'temporal_ordered',
  ]),
  /** What the number has to be, all of it; empty when it waits for every rule. */
  limits: z.array(
    z.object({ is: z.enum(['gt', 'gte', 'lt', 'lte', 'eq', 'neq']), number: z.number() }),
  ),
  percentile: z.number().nullable(),
  /** The field whose values it counts or adds up; several, joined by ` + `. */
  valueField: z.string().min(1).nullable(),
  withinMs: z.number().int().positive(),
  /** It is triggered when nothing comes for that long. */
  silence: z.boolean(),
  /** What the events have in common, with the value that they had. */
  same: z.array(z.object({ field: z.string().min(1), value: z.string().nullable() })),
  /** The rules it counts or waits for, in the order of the rule. */
  rules: z.array(z.object({ id: z.guid(), title: z.string().min(1) })),
});

export const alertWhySchema = z.discriminatedUnion('type', [sigmaWhySchema, correlationWhySchema]);
export type AlertWhy = z.infer<typeof alertWhySchema>;
export type SigmaWhy = z.infer<typeof sigmaWhySchema>;
export type CorrelationWhy = z.infer<typeof correlationWhySchema>;
