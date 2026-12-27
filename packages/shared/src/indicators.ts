/**
 * Threat indicators (S27, ARCHITECTURE §5.13, §8.12 and §9): lists of addresses, networks,
 * domains and files that somebody calls dangerous. An event that has one of them says so, and
 * the rules for the category `threat_indicator` raise the alert.
 */
import { z } from 'zod';
import { utcTimestampSchema } from './events.js';
import { isStorable } from './search.js';

/** What a list can have. An `address` is one or a whole network; a `file`, its hash. */
export const INDICATOR_KINDS = ['address', 'domain', 'file'] as const;
export const indicatorKindSchema = z.enum(INDICATOR_KINDS);
export type IndicatorKind = z.infer<typeof indicatorKindSchema>;

/** The category of the rules for an event that has something of a list. */
export const THREAT_INDICATOR_CATEGORY = 'threat_indicator';

/**
 * What an event says of what it has of a list: the value as the list has it, its kind, the name
 * of the list, and in which field of the event it is.
 */
export const THREAT_FIELDS = {
  value: 'threat.indicator.value',
  kind: 'threat.indicator.type',
  list: 'threat.feed.name',
  field: 'threat.enrichments.matched.field',
} as const;

// ---------------------------------------------------------------------------
// Lists
// ---------------------------------------------------------------------------

export const MAX_INDICATOR_LISTS = 100;
/** Of all of the lists together. */
export const MAX_INDICATORS = 2_000_000;
export const MAX_LIST_NAME_LENGTH = 100;
export const MAX_LIST_TEXT_LENGTH = 500;
/** A list says for how many days it is good since it was last brought. */
export const MAX_LIST_DAYS = 3_650;

const count = z.number().int().min(0);

export const LOOK_BACK_STATES = ['waiting', 'running', 'done', 'too-many', 'failed'] as const;

/** The search for what is new in a list among the events that were stored before it. */
export const lookBackSchema = z.object({
  state: z.enum(LOOK_BACK_STATES),
  /** The period, and up to where it was looked at, from the newest to the oldest. */
  from: utcTimestampSchema,
  to: utcTimestampSchema,
  doneFrom: utcTimestampSchema,
  /** Events that were looked at, and those that have something of the list. */
  events: count,
  found: count,
});
export type LookBack = z.infer<typeof lookBackSchema>;

export const indicatorListSchema = z.object({
  id: z.uuid(),
  name: z.string().min(1),
  /** Where it comes from and under which terms, in the words of whoever brought it. */
  origin: z.string().nullable(),
  terms: z.string().nullable(),
  enabled: z.boolean(),
  /**
   * For how many days it is good since it was last brought, and until when that is. Past it
   * nothing is compared with the list. Null: until somebody changes it.
   */
  days: z.number().int().min(1).nullable(),
  goodUntil: utcTimestampSchema.nullable(),
  /** What it has, and how many of them are past a date of their own. */
  counts: z.object({ address: count, domain: count, file: count, expired: count }),
  createdBy: z.string(),
  createdAt: utcTimestampSchema,
  /** When what it has was last brought, and by whom. */
  broughtBy: z.string(),
  broughtAt: utcTimestampSchema,
  /** Events that had something of it, and the last of them. */
  matches: count,
  lastMatchAt: utcTimestampSchema.nullable(),
  /** The last search for it among what was stored; null when there was nothing to look for. */
  lookBack: lookBackSchema.nullable(),
});
export type IndicatorList = z.infer<typeof indicatorListSchema>;

export const indicatorListsSchema = z.object({
  items: z.array(indicatorListSchema).max(MAX_INDICATOR_LISTS),
});
export type IndicatorLists = z.infer<typeof indicatorListsSchema>;

const line = (max: number) =>
  z.string().trim().max(max).refine(isStorable, 'has a character that cannot be stored');

const nameSchema = line(MAX_LIST_NAME_LENGTH).min(1);
const textOrNothing = line(MAX_LIST_TEXT_LENGTH)
  .transform((text) => (text === '' ? null : text))
  .nullable();
const daysSchema = z.number().int().min(1).max(MAX_LIST_DAYS).nullable();

export const indicatorListCreateBodySchema = z.strictObject({
  name: nameSchema,
  origin: textOrNothing.default(null),
  terms: textOrNothing.default(null),
  days: daysSchema.default(null),
});
export type IndicatorListCreateBody = z.input<typeof indicatorListCreateBodySchema>;

export const indicatorListPatchBodySchema = z
  .strictObject({
    name: nameSchema.optional(),
    origin: textOrNothing.optional(),
    terms: textOrNothing.optional(),
    days: daysSchema.optional(),
    enabled: z.boolean().optional(),
  })
  .refine((patch) => Object.values(patch).some((value) => value !== undefined), {
    message: 'says nothing to change',
  });
export type IndicatorListPatchBody = z.input<typeof indicatorListPatchBodySchema>;

export const indicatorListParamsSchema = z.object({ id: z.uuid() });

// ---------------------------------------------------------------------------
// What a list has, as a file
// ---------------------------------------------------------------------------

/** The most that one file can have, in bytes. A million hashes of 64 characters are 65 MB. */
export const MAX_LIST_FILE_BYTES = 150 * 1024 * 1024;

export const INDICATOR_PROBLEMS = [
  /** A whole address of the web, with its path. */
  'url',
  /** An address that nobody on the internet has. */
  'not-public',
  /** A network, or a name, that takes in too much. */
  'wide',
  /** A name without a dot. */
  'one-word',
  /** The hash that every empty file has. */
  'empty-file',
  /** Something that is none of the kinds. */
  'unknown',
  /** Its date has passed. */
  'expired',
  /** Its date cannot be read. This one goes in, without an end of its own. */
  'bad-date',
] as const;
export const indicatorProblemCodeSchema = z.enum(INDICATOR_PROBLEMS);
export type IndicatorProblemCode = z.infer<typeof indicatorProblemCodeSchema>;

export const MAX_INDICATOR_EXAMPLES = 5;

/** Lines that cannot be used, or not all of them, for one reason: how many, and the first ones. */
export const indicatorProblemSchema = z.object({
  code: indicatorProblemCodeSchema,
  lines: count,
  examples: z
    .array(z.object({ line: z.number().int().min(1), value: z.string() }))
    .max(MAX_INDICATOR_EXAMPLES),
});
export type IndicatorProblem = z.infer<typeof indicatorProblemSchema>;

export const indicatorFileQuerySchema = z.object({
  /** `replace`: the list has what the file has and nothing else; `add`: also what it had. */
  mode: z.enum(['replace', 'add']).default('replace'),
  /** Without it nothing changes, and the answer says what would. */
  apply: z.enum(['true', 'false']).default('false'),
});
export type IndicatorFileQuery = z.input<typeof indicatorFileQuerySchema>;

export const indicatorFileResultSchema = z.object({
  /** What the file has that can be used, by kind and each one once. */
  found: z.object({ address: count, domain: count, file: count }),
  /** What the list did not have, and what it loses. */
  added: count,
  removed: count,
  problems: z.array(indicatorProblemSchema),
  applied: z.boolean(),
});
export type IndicatorFileResult = z.infer<typeof indicatorFileResultSchema>;

// ---------------------------------------------------------------------------
// One by one
// ---------------------------------------------------------------------------

export const MAX_LISTED_INDICATORS = 100;

export const indicatorsQuerySchema = z.object({
  /** How the value begins. */
  q: line(255).optional(),
  /** Of one kind only. */
  kind: indicatorKindSchema.optional(),
  /** How many to leave out at the beginning. */
  offset: z.coerce.number().int().min(0).max(MAX_INDICATORS).default(0),
  /** The most that one answer has. */
  limit: z.coerce.number().int().min(1).max(MAX_LISTED_INDICATORS).default(50),
});
export type IndicatorsQuery = z.infer<typeof indicatorsQuerySchema>;

export const indicatorSchema = z.object({
  kind: indicatorKindSchema,
  value: z.string().min(1),
  /** What the list says of it. */
  note: z.string().nullable(),
  /** The page that the list gives for it; only `https` and `http`. */
  link: z.url({ protocol: /^https?$/ }).nullable(),
  addedAt: utcTimestampSchema,
  /** After this it is no longer compared; null: while it is in the list. */
  expiresAt: utcTimestampSchema.nullable(),
});
export type Indicator = z.infer<typeof indicatorSchema>;

export const indicatorPageSchema = z.object({
  items: z.array(indicatorSchema),
  total: count,
});
export type IndicatorPage = z.infer<typeof indicatorPageSchema>;

/** A value of an event or of an alert that is in a list now. */
export const knownThreatSchema = indicatorSchema.extend({
  /** What the event says, which can be an address of a network of the list. */
  seen: z.string(),
  list: z.object({ id: z.uuid(), name: z.string() }),
});
export type KnownThreat = z.infer<typeof knownThreatSchema>;

export const MAX_ASKED_VALUES = 200;
