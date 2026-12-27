/**
 * Rules written in the dashboard (S30, ARCHITECTURE §5.12 and §9). They are Sigma rules like the
 * ones in the repository and run on the same engine. What is wrong with one is said with its line
 * and with how to put it right, and one that has an error is not kept, so it can never be on.
 */
import { z } from 'zod';
import { feedSchema } from './coverage.js';
import { normalizedEventSchema, sourceTypeSchema, utcTimestampSchema } from './events.js';
import { ruleMetaSchema } from './rules.js';
import { isStorable } from './search.js';

/** Every rule of SigmaHQ fits but one, which is a list of two thousand drivers. */
export const MAX_RULE_LENGTH = 60_000;
/** The longest that the Sigma specification allows. */
export const MAX_RULE_TITLE_LENGTH = 256;
export const MAX_OWN_RULES = 500;
/**
 * What the texts of all of them can add up to, in characters. The engine has each one in memory
 * and reads all of them again when one changes.
 */
export const MAX_OWN_RULES_LENGTH = 1_000_000;
/** What can be kept of them in a day: every text that a rule has had stays, also once deleted. */
export const MAX_RULE_TEXT_PER_DAY = 10_000_000;
/** A Sysmon event as XML, and longer ones. */
export const MAX_TRIED_LINE_LENGTH = 60_000;

export const ruleTextSchema = z
  .string()
  .min(1)
  .max(MAX_RULE_LENGTH)
  .refine(isStorable, 'has a character that cannot be stored');

// ---- what is wrong with a text ---------------------------------------------------------------

/** They stop a rule from being kept: it could not be read, or could not run. */
export const RULE_ERRORS = [
  // The text.
  'yaml',
  'yaml-tab',
  'yaml-indent',
  'yaml-quotes',
  'yaml-escape',
  'yaml-repeated',
  'yaml-several',
  'not-a-rule',
  'too-much',
  // What it says of itself.
  'missing',
  'value',
  'title-long',
  'level',
  'id',
  'id-taken',
  'id-changed',
  'name-taken',
  'status',
  'attribution',
  // What it looks for.
  'selection-empty',
  'selection',
  'value-empty',
  'value-null',
  'modifier',
  'modifier-together',
  'modifier-expand',
  'modifier-keyword',
  'modifier-wildcard',
  'network',
  'exists',
  'number',
  'time',
  'regex',
  'timeframe',
  'condition',
  'condition-name',
  'condition-names',
  'condition-old',
  // A correlation.
  'correlation',
  'correlation-type',
  'correlation-timespan',
  'correlation-condition',
  'correlation-rule',
  'correlation-rule-broken',
  'correlation-cycle',
  'correlation-group',
  'correlation-alias',
] as const;

/** Probably a mistake, and the rule can run with it. */
export const RULE_WARNINGS = [
  'key',
  'selection-unused',
  'field',
  'logsource',
  // What no log ever says (docs/DETECTION.md#rule-lint).
  'lint-partial-path',
  'lint-folder',
  'lint-bad-start',
  'lint-separator',
  'lint-file-name',
  'lint-cmd-space',
  'lint-dword',
  'lint-unsatisfiable',
] as const;

export const ruleProblemSchema = z.object({
  severity: z.enum(['error', 'warning']),
  code: z.enum([...RULE_ERRORS, ...RULE_WARNINGS]),
  /** What it is about, as it is written: a key, a name, a value. */
  detail: z.string().nullable(),
  /** What was probably meant. */
  suggestion: z.string().nullable(),
  /** Counted from 1; null when it is about something that is not there. */
  line: z.number().int().positive().nullable(),
});
export type RuleProblem = z.infer<typeof ruleProblemSchema>;
export type RuleProblemCode = RuleProblem['code'];

const titledRuleSchema = z.object({ id: z.guid(), title: z.string().min(1) });
export type TitledRule = z.infer<typeof titledRuleSchema>;

export const ruleCheckBodySchema = z.strictObject({
  source: ruleTextSchema,
  /** The one that is being changed; none for a new one. */
  id: z.guid().optional(),
});
export type RuleCheckBody = z.infer<typeof ruleCheckBodySchema>;

export const ruleCheckSchema = z.object({
  /** In the order of the text. */
  problems: z.array(ruleProblemSchema),
  /** What the rule says of itself; null while it has an error. */
  rule: ruleMetaSchema.nullable(),
  /** What has to be connected for it to have logs, and whether they arrive; null for the same. */
  logs: z.object({ arrive: z.boolean(), feeds: z.array(feedSchema) }).nullable(),
  /** The rules that raise no alerts of their own while this one is on. */
  silences: z.array(titledRuleSchema),
  /** Those that its last events have, and then the ones that other rules ask for in its logs. */
  fields: z.array(z.string()),
});
export type RuleCheck = z.infer<typeof ruleCheckSchema>;

// ---- trying it -------------------------------------------------------------------------------

/** How far back a rule is tried: the longest of these that there is time for. */
export const TRIED_HOURS = [1, 24, 168] as const;
export const MAX_TRIED_EXAMPLES = 5;

export const ruleTryBodySchema = z.strictObject({
  source: ruleTextSchema,
  /** The one that is being changed; none for a new one. */
  id: z.guid().optional(),
  with: z.discriminatedUnion('kind', [
    /** What is stored of the last days. */
    z.strictObject({ kind: z.literal('recent') }),
    z.strictObject({ kind: z.literal('event'), id: z.uuid() }),
    /** A line, as its source writes it. */
    z.strictObject({
      kind: z.literal('line'),
      source: sourceTypeSchema,
      text: z.string().min(1).max(MAX_TRIED_LINE_LENGTH),
    }),
  ]),
});
export type RuleTryBody = z.infer<typeof ruleTryBodySchema>;

/** One thing that a rule asks for, and what the event says there. */
export const triedItemSchema = z.object({
  /** As written in the rule; `keywords` for what is looked for in the whole line. */
  key: z.string(),
  matched: z.boolean(),
  /** The beginning of it; null when the event does not have it. */
  said: z.string().nullable(),
});
export type TriedItem = z.infer<typeof triedItemSchema>;

export const triedPartSchema = z.object({
  name: z.string(),
  matched: z.boolean(),
  /** The rule leaves out what matches it. */
  leavesOut: z.boolean(),
  /** Of the alternative that matches or, when none does, of the one that comes closest. */
  items: z.array(triedItemSchema),
});
export type TriedPart = z.infer<typeof triedPartSchema>;

export const triedEventSchema = z.object({
  event: normalizedEventSchema,
  matched: z.boolean(),
  /** It is of a log that the rule does not look at, so what it says does not matter. */
  otherLogs: z.boolean(),
  /** Empty for a correlation, which looks at other rules. */
  parts: z.array(triedPartSchema),
});
export type TriedEvent = z.infer<typeof triedEventSchema>;

export const ruleTrySchema = z.object({
  /** What was looked at; null when it was one event, or a line. */
  hours: z.literal(TRIED_HOURS).nullable(),
  /** Of a correlation, how many times it would have been triggered. */
  matched: z.number().int().nonnegative(),
  /** When the last ones happened, the newest first. */
  times: z.array(utcTimestampSchema).max(MAX_TRIED_EXAMPLES),
  /** Those that match, the newest first. When none does, the one that comes closest. */
  examples: z.array(triedEventSchema).max(MAX_TRIED_EXAMPLES),
});
export type RuleTry = z.infer<typeof ruleTrySchema>;

// ---- writing it ------------------------------------------------------------------------------

export const LANGUAGES = ['en', 'es'] as const;

/** What to begin with: a rule to change, an event to look for, or an example. */
export const ruleDraftQuerySchema = z
  .object({
    /** The rule to copy. */
    from: z.guid().optional(),
    /** The event that the rule has to find. */
    event: z.uuid().optional(),
    /** Of the comments in the text. */
    language: z.enum(LANGUAGES).default('en'),
  })
  .refine(({ from, event }) => from === undefined || event === undefined, {
    message: 'give a rule or an event, not both',
  });
export type RuleDraftQuery = z.infer<typeof ruleDraftQuerySchema>;

export const ruleDraftSchema = z.object({ source: ruleTextSchema });
export type RuleDraft = z.infer<typeof ruleDraftSchema>;

export const newRuleBodySchema = z.strictObject({ source: ruleTextSchema });
export type NewRuleBody = z.infer<typeof newRuleBodySchema>;

const versionSchema = z.number().int().positive();

export const changedRuleBodySchema = z.strictObject({
  source: ruleTextSchema,
  /** The one that was being changed: it is refused when somebody changed it meanwhile. */
  version: versionSchema,
});
export type ChangedRuleBody = z.infer<typeof changedRuleBodySchema>;

/**
 * Why a change is answered with `409`, as the `path` of its errors: the rule is of the
 * repository, somebody changed it meanwhile, there are `MAX_OWN_RULES`, their texts would pass
 * `MAX_OWN_RULES_LENGTH`, or what was kept in a day `MAX_RULE_TEXT_PER_DAY`, or other rules look
 * at it and could not run any more, with an error for each one and its title.
 */
export const RULE_REFUSALS = [
  'not-own',
  'changed',
  'too-many',
  'too-long',
  'too-often',
  'breaks',
] as const;
export type RuleRefusal = (typeof RULE_REFUSALS)[number];

/** Who wrote a rule, and which of the texts that it has had is the one it has now. */
export const ownRuleSchema = z.object({
  version: versionSchema,
  createdBy: z.string(),
  createdAt: utcTimestampSchema,
  changedBy: z.string(),
  changedAt: utcTimestampSchema,
});
export type OwnRuleInfo = z.infer<typeof ownRuleSchema>;

/** One of the texts that a rule has had. */
export const ruleVersionSchema = z.object({
  version: versionSchema,
  /** Null when it was deleted then. */
  source: z.string().nullable(),
  writtenBy: z.string(),
  writtenAt: utcTimestampSchema,
});
export type RuleVersion = z.infer<typeof ruleVersionSchema>;

/** The newest first. */
export const ruleVersionsSchema = z.object({ items: z.array(ruleVersionSchema) });
export type RuleVersions = z.infer<typeof ruleVersionsSchema>;
