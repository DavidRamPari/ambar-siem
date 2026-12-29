/**
 * HTTP API contract (ARCHITECTURE §9): request and response schemas shared by the
 * server (validation at the boundary) and the web client (parsing responses).
 *
 * Query-string schemas accept strings and coerce them; use `z.input<typeof schema>`
 * for the shape a client sends and `z.infer<typeof schema>` for what the server gets.
 */
import { z } from 'zod';
import {
  alertSchema,
  alertStatusSchema,
  levelSchema,
  LEVELS,
  ALERT_STATUSES,
  monitorMetaSchema,
  resolutionSchema,
  techniqueIdSchema,
} from './alerts.js';
import { caseLinkSchema } from './case-link.js';
import { countrySourceSchema, entitySchema } from './entities.js';
import {
  normalizedEventSchema,
  outcomeSchema,
  sourceTypeSchema,
  utcTimestampSchema,
} from './events.js';
import { knownThreatSchema } from './indicators.js';
import { ownRuleSchema } from './own-rules.js';
import { ruleMetaSchema, ruleOriginSchema } from './rules.js';
import { alertWhySchema } from './why.js';
import { MAX_SEARCH_LENGTH } from './search.js';

// ---------------------------------------------------------------------------
// Building blocks
// ---------------------------------------------------------------------------

export const DEFAULT_PAGE_LIMIT = 50;
export const MAX_PAGE_LIMIT = 200;

/** The most that one answer has. */
export const limitSchema = z.coerce
  .number()
  .int()
  .min(1)
  .max(MAX_PAGE_LIMIT)
  .default(DEFAULT_PAGE_LIMIT);

/** Where the answer before ended, its `nextCursor`; without it, the first ones. */
export const cursorSchema = z
  .string()
  .max(256)
  .regex(/^[A-Za-z0-9_-]+$/, 'cursor must be base64url');

/** ISO 8601 timestamp with `Z` or an explicit offset, as accepted in query strings. */
export const isoTimestampParamSchema = z.iso.datetime({ offset: true });

/** `"true"` / `"false"` in a query string (`z.coerce.boolean` would turn "false" into true). */
export const queryBooleanSchema = z.enum(['true', 'false']).transform((v) => v === 'true');

/** Short free-form filter value from a query string. */
export const filterStringSchema = z.string().trim().min(1).max(256);

/** The parts of a comma-separated list, or of a parameter that is there several times. */
const listParamSchema = z.union([z.string(), z.array(z.string())]).transform((raw) =>
  (Array.isArray(raw) ? raw : [raw])
    .flatMap((part) => part.split(','))
    .map((part) => part.trim())
    .filter((part) => part.length > 0),
);

/**
 * A comma-separated list (or repeated parameter) of enum values, e.g. `level=high,critical`.
 * Always yields a non-empty, de-duplicated array.
 */
export function csvEnumSchema<const T extends readonly [string, ...string[]]>(values: T) {
  return listParamSchema
    .pipe(z.array(z.enum(values)).min(1))
    .transform((items) => [...new Set(items)])
    .describe(`Any of these, with commas between them: \`${values.join('`, `')}\`.`);
}

/** `from`/`to` filters; the server defaults to the last 24 hours when absent. */
export const timeRangeQuerySchema = z.object({
  from: isoTimestampParamSchema.optional(),
  to: isoTimestampParamSchema.optional(),
});

function fromNotAfterTo(value: { from?: string | undefined; to?: string | undefined }): boolean {
  return (
    value.from === undefined ||
    value.to === undefined ||
    Date.parse(value.from) <= Date.parse(value.to)
  );
}
const fromNotAfterToMessage = { message: '`from` must not be after `to`', path: ['from'] };

/** The width of a time series' steps. */
export const BUCKETS = ['5m', '1h', '1d'] as const;
export const bucketSchema = z.enum(BUCKETS);
export type Bucket = z.infer<typeof bucketSchema>;

/** Minutes the reader's clock is ahead of UTC: a day of a chart begins at their midnight. */
export const utcOffsetSchema = z
  .number()
  .int()
  .min(-12 * 60)
  .max(14 * 60);

/** What a time series is asked with. */
const seriesParams = {
  /** The width of each step of time. */
  bucket: bucketSchema.default('1h'),
  /** Minutes that the reader's clock is ahead of UTC: a day begins at their midnight. */
  utcOffset: z.coerce.number().pipe(utcOffsetSchema).default(0),
};

const countSchema = z.number().int().min(0);
const timeBucketSchema = z.object({ t: z.iso.datetime(), count: countSchema });

/** A page of a keyset-paginated list. */
export function pageSchema<T extends z.ZodType>(item: T) {
  return z.object({
    items: z.array(item),
    nextCursor: cursorSchema.nullable(),
  });
}
export interface Page<T> {
  items: T[];
  nextCursor: string | null;
}

/** Path parameter for events and alerts (UUIDv7). */
export const uuidParamsSchema = z.object({ id: z.uuid() });
/** Path parameter for rules (Sigma ids are any 8-4-4-4-12 hex id). */
export const ruleIdParamsSchema = z.object({ id: z.guid() });

// ---------------------------------------------------------------------------
// Errors: application/problem+json (RFC 9457)
// ---------------------------------------------------------------------------

export const problemSchema = z.object({
  type: z.string().min(1),
  title: z.string().min(1),
  status: z.number().int().min(400).max(599),
  detail: z.string().optional(),
  errors: z.array(z.object({ path: z.string(), message: z.string() })).optional(),
});
export type Problem = z.infer<typeof problemSchema>;

// ---------------------------------------------------------------------------
// GET /api/health
// ---------------------------------------------------------------------------

export const healthResponseSchema = z.object({
  status: z.enum(['ok', 'degraded']),
  db: z.enum(['ok', 'down']),
  version: z.string().min(1),
});
export type HealthResponse = z.infer<typeof healthResponseSchema>;

// ---------------------------------------------------------------------------
// POST /api/ingest and POST /api/ingest/upload
// ---------------------------------------------------------------------------

function isIanaTimeZone(zone: string): boolean {
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: zone });
    return true;
  } catch {
    return false;
  }
}

export const INGEST_ACK_MODES = ['evaluated', 'stored'] as const;
export type IngestAck = (typeof INGEST_ACK_MODES)[number];

/**
 * Whether the name of a host can be a part of an address. A browser reads `.` and `..` there as
 * "this folder" and "the one above", so a host with such a name could be added and seen, and its
 * page could not be opened, changed, taken out nor retired.
 */
export const isAddressable = (name: string): boolean => name !== '.' && name !== '..';
export const NOT_ADDRESSABLE = 'a host is not called "." or ".."';

export const ingestQuerySchema = z.object({
  /** What wrote the lines. */
  source: sourceTypeSchema,
  /** Default host for lines that do not carry one (web access logs). */
  host: z
    .string()
    .trim()
    .min(1)
    .max(255)
    .regex(/^[A-Za-z0-9._-]+$/, 'host may contain letters, digits, ".", "_" and "-"')
    .refine(isAddressable, NOT_ADDRESSABLE)
    .default('unknown'),
  /** IANA zone for timestamps without an offset (RFC 3164 syslog). */
  tz: z
    .string()
    .max(64)
    .refine(isIanaTimeZone, { message: 'unknown IANA time zone' })
    .default('UTC'),
  /**
   * When the answer is sent (ARCHITECTURE §2.3): `evaluated` waits until the request's
   * events went through detection, so the alert counts are final; `stored` answers once
   * the events are stored and leaves detection to the reorder buffer (for shippers).
   */
  ack: z.enum(INGEST_ACK_MODES).default('evaluated'),
});
export type IngestQuery = z.infer<typeof ingestQuerySchema>;

/** Uploads and the command line always wait for detection, so they take no `ack`. */
export const uploadQuerySchema = ingestQuerySchema.omit({ ack: true }).extend({
  /**
   * For the next pieces of a file, `began` of the answer to its first one: what is stored since
   * then is of the same file, which can have a line several times (S80). Without it, whatever is
   * stored already is of before.
   */
  since: z.uuid().optional(),
});
export type UploadQuery = z.infer<typeof uploadQuerySchema>;

export const ingestSummarySchema = z.object({
  accepted: z.number().int().min(0),
  rejected: z.number().int().min(0),
  /** First 20 rejected lines (1-based line numbers). */
  rejections: z.array(z.object({ line: z.number().int().min(1), reason: z.string() })).max(20),
  alertsCreated: z.number().int().min(0),
  alertsUpdated: z.number().int().min(0),
  durationMs: z.number().min(0),
  /** Accepted events that had not been evaluated when the answer was written (`ack=stored`). */
  pending: z.number().int().min(0).default(0),
  /** Accepted events that arrived behind events already evaluated (ARCHITECTURE §6.2). */
  late: z.number().int().min(0).default(0),
  /** When the first and the last of the accepted events were, by their own time; none, null. */
  period: z.object({ from: z.iso.datetime(), to: z.iso.datetime() }).nullable().default(null),
});
export type IngestSummary = z.infer<typeof ingestSummarySchema>;

/** What an upload answers. Its `period` is also of the lines that were there. */
export const uploadSummarySchema = ingestSummarySchema.extend({
  /** Lines that were stored already, and are not stored again (S80). */
  repeated: z.number().int().min(0).default(0),
  /** What the next pieces of the same file say in `since`; null when no line of it was read. */
  began: z.uuid().nullable().default(null),
});
export type UploadSummary = z.infer<typeof uploadSummarySchema>;

/** The name of the file, which tells two servers that write the same line apart. */
export const recognizeQuerySchema = z.object({ name: z.string().max(255).optional() });

/** Which log a file is, by its first lines (S72). */
export const recognizedLogSchema = z.object({
  /** Null when nobody reads half of them. */
  source: sourceTypeSchema.nullable(),
  /** How many lines were looked at. */
  lines: z.number().int().min(0),
  /** How many of them are of that log. */
  read: z.number().int().min(0),
  /** When the first of those was, to send the oldest file first; without one, null. */
  from: z.iso.datetime().nullable(),
});
export type RecognizedLog = z.infer<typeof recognizedLogSchema>;

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/** What is asked of the events of a period, the same for a page, for counts and for a file. */
const eventConditionsSchema = timeRangeQuerySchema.extend({
  /** What wrote the line. */
  source: sourceTypeSchema.optional(),
  /** The machine it is of. */
  host: filterStringSchema.optional(),
  user: filterStringSchema.optional(),
  /** The address it came from. */
  ip: filterStringSchema.optional(),
  /** What happened, such as `ssh_login`. */
  action: filterStringSchema.optional(),
  /** Whether it was done. */
  outcome: outcomeSchema.optional(),
  /** What the box of Events takes: `root and outcome:failure` (ARCHITECTURE §8.7). */
  q: z.string().max(MAX_SEARCH_LENGTH).optional(),
});

export const eventsQuerySchema = eventConditionsSchema
  .extend({ cursor: cursorSchema.optional(), limit: limitSchema })
  .refine(fromNotAfterTo, fromNotAfterToMessage);
export type EventsQuery = z.infer<typeof eventsQuerySchema>;

export const EVENT_EXPORT_FORMATS = ['csv', 'ndjson'] as const;
export type EventExportFormat = (typeof EVENT_EXPORT_FORMATS)[number];
/** The most events a file takes: the newest ones. */
export const MAX_EXPORTED_EVENTS = 100_000;

export const eventExportQuerySchema = eventConditionsSchema
  .extend({
    /** For a spreadsheet, or one JSON object in each line. */
    format: z.enum(EVENT_EXPORT_FORMATS).default('csv'),
  })
  .refine(fromNotAfterTo, fromNotAfterToMessage);
export type EventExportQuery = z.infer<typeof eventExportQuerySchema>;

/** Fields whose values one request counts. */
export const MAX_COUNTED_FIELDS = 12;
/** Values of each field in one answer. */
export const MAX_COUNTED_VALUES = 50;

export const eventValuesQuerySchema = eventConditionsSchema
  .extend({
    /** Names as a search takes them, with commas between: `user,process.name,EventID`. */
    fields: listParamSchema
      .pipe(z.array(z.string().max(256)).min(1).max(MAX_COUNTED_FIELDS))
      .transform((names) => [...new Set(names)]),
    /** The most values of each field. */
    limit: z.coerce.number().int().min(1).max(MAX_COUNTED_VALUES).default(5),
  })
  .refine(fromNotAfterTo, fromNotAfterToMessage);
export type EventValuesQuery = z.infer<typeof eventValuesQuerySchema>;

const fieldValuesSchema = z.object({
  field: z.string(),
  /** Of the events that were counted, the ones that have the field. */
  events: countSchema,
  /** How many different values it has in them. */
  different: countSchema,
  /** The most frequent ones. One too long to be searched for is cut (`MAX_SEARCH_LENGTH`). */
  values: z.array(z.object({ value: z.string(), events: countSchema })),
});
export type FieldValues = z.infer<typeof fieldValuesSchema>;

export const eventValuesSchema = z.object({
  /** The events that were counted. */
  events: countSchema,
  /** Whether those are all the events the search finds, or the newest of them. */
  complete: z.boolean(),
  fields: z.array(fieldValuesSchema),
});
export type EventValues = z.infer<typeof eventValuesSchema>;

export const eventHistogramQuerySchema = eventConditionsSchema
  .extend(seriesParams)
  .refine(fromNotAfterTo, fromNotAfterToMessage);
export type EventHistogramQuery = z.infer<typeof eventHistogramQuerySchema>;

export const eventHistogramSchema = z.object({
  /** The events the search finds. */
  events: countSchema,
  /** Only the times that have any. */
  overTime: z.array(timeBucketSchema),
});
export type EventHistogram = z.infer<typeof eventHistogramSchema>;

export const eventsPageSchema = pageSchema(normalizedEventSchema);
export type EventsPage = z.infer<typeof eventsPageSchema>;

// ---------------------------------------------------------------------------
// Saved searches: /api/searches
// ---------------------------------------------------------------------------

/** The most searches kept, for everyone who uses the dashboard. */
export const MAX_SAVED_SEARCHES = 200;
export const MAX_SEARCH_NAME_LENGTH = 80;

export const savedSearchBodySchema = z.strictObject({
  name: z
    .string()
    .trim()
    .min(1)
    .max(MAX_SEARCH_NAME_LENGTH)
    // Printable text only, like the label of a token.
    .regex(/^[^\p{Cc}\p{Cf}]+$/u, 'must not contain control characters'),
  /** In the language of `parseSearch`; what is kept is what to look for, not when. */
  q: z.string().trim().min(1).max(MAX_SEARCH_LENGTH),
});
export type SavedSearchBody = z.infer<typeof savedSearchBodySchema>;

export const savedSearchSchema = z.object({
  id: z.uuid(),
  name: z.string(),
  q: z.string(),
  createdBy: z.string(),
  createdAt: utcTimestampSchema,
});
export type SavedSearch = z.infer<typeof savedSearchSchema>;

/** Every saved search, by name. */
export const savedSearchListSchema = z.object({ items: z.array(savedSearchSchema) });
export type SavedSearchList = z.infer<typeof savedSearchListSchema>;

// ---------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------

/** The newest first, or the most severe first and of those the newest (S54). */
export const ALERT_ORDERS = ['recent', 'severity'] as const;
export const alertOrderSchema = z.enum(ALERT_ORDERS);
export type AlertOrder = z.infer<typeof alertOrderSchema>;

/** Which alerts are asked for. */
const alertConditionsSchema = timeRangeQuerySchema.extend({
  status: csvEnumSchema(ALERT_STATUSES).optional(),
  level: csvEnumSchema(LEVELS).optional(),
  /** Those of one rule. */
  ruleId: filterStringSchema.optional(),
  /** The id of a technique of ATT&CK, exactly: `T1110.001`. */
  technique: techniqueIdSchema.optional(),
  /** Those that name this machine. */
  host: filterStringSchema.optional(),
  /** Those that name this address. */
  ip: filterStringSchema.optional(),
  /** Those that name this user. */
  user: filterStringSchema.optional(),
});
export type AlertConditions = z.infer<typeof alertConditionsSchema>;

export const alertsQuerySchema = alertConditionsSchema
  .extend({
    /** Which ones come first. A cursor goes on in the order in which it was given. */
    sort: alertOrderSchema.default('recent'),
    cursor: cursorSchema.optional(),
    limit: limitSchema,
  })
  .refine(fromNotAfterTo, fromNotAfterToMessage);
export type AlertsQuery = z.infer<typeof alertsQuerySchema>;

export const alertsPageSchema = pageSchema(alertSchema);
export type AlertsPage = z.infer<typeof alertsPageSchema>;

/** `GET /api/alerts/histogram`: the alerts of a list, counted over time (S54). */
export const alertHistogramQuerySchema = alertConditionsSchema
  .extend(seriesParams)
  .refine(fromNotAfterTo, fromNotAfterToMessage);
export type AlertHistogramQuery = z.infer<typeof alertHistogramQuerySchema>;

export const alertHistogramSchema = z.object({
  alerts: countSchema,
  /** Only the times that have any. */
  overTime: z.array(timeBucketSchema),
});
export type AlertHistogram = z.infer<typeof alertHistogramSchema>;

export const MAX_ALERT_DETAIL_EVENTS = 100;

export const alertDetailResponseSchema = z.object({
  alert: alertSchema,
  /** Null when the rule is no longer loaded (for example, removed from `rules/`). */
  rule: ruleMetaSchema.nullable(),
  /** The monitor of a `system` alert (S14); null for alerts raised by rules. */
  monitor: monitorMetaSchema.nullable().default(null),
  events: z.array(normalizedEventSchema).max(MAX_ALERT_DETAIL_EVENTS),
  /**
   * Why the rule raised it (S21b); null for a monitor, and when the rule is not loaded or
   * would not match the event any more.
   */
  why: alertWhySchema.nullable().default(null),
  /**
   * What is known of the hosts, users and addresses that it names (S28), but for the accounts
   * that every machine has.
   */
  about: z.array(entitySchema).default([]),
  /** Where the countries of `about` come from; null when none has one. */
  countries: countrySourceSchema.nullable().default(null),
  /** What its addresses, names and files are in the lists of threat indicators, now (S27). */
  threats: z.array(knownThreatSchema).default([]),
  /** The case that it is in (S33); null when it is in none. */
  inCase: caseLinkSchema.nullable().default(null),
});
export type AlertDetailResponse = z.infer<typeof alertDetailResponseSchema>;

export const MAX_NOTE_LENGTH = 4000;

interface TriageFields {
  status: z.infer<typeof alertStatusSchema>;
  resolution?: z.infer<typeof resolutionSchema> | null | undefined;
}
/**
 * Closing requires a resolution. While somebody works on an alert it can have one too, which is
 * what they think that it is (S54). A new one has none: nobody has looked at it (ARCHITECTURE §7).
 */
function resolutionMatchesStatus(value: TriageFields, ctx: z.RefinementCtx): void {
  const hasResolution = value.resolution !== undefined && value.resolution !== null;
  if (value.status === 'closed' && !hasResolution) {
    ctx.addIssue({
      code: 'custom',
      message: 'closing an alert requires a resolution',
      path: ['resolution'],
    });
  }
  if (value.status === 'new' && hasResolution) {
    ctx.addIssue({
      code: 'custom',
      message: 'an alert that nobody has looked at has no resolution',
      path: ['resolution'],
    });
  }
}

export const alertPatchBodySchema = z
  .strictObject({
    status: alertStatusSchema,
    resolution: resolutionSchema.nullable().optional(),
    note: z.string().max(MAX_NOTE_LENGTH).nullable().optional(),
  })
  .superRefine(resolutionMatchesStatus);
export type AlertPatchBody = z.infer<typeof alertPatchBodySchema>;

export const MAX_BULK_IDS = 500;

export const alertBulkBodySchema = z
  .strictObject({
    ids: z.array(z.uuid()).min(1).max(MAX_BULK_IDS),
    status: alertStatusSchema,
    resolution: resolutionSchema.nullable().optional(),
  })
  .superRefine(resolutionMatchesStatus);
export type AlertBulkBody = z.infer<typeof alertBulkBodySchema>;

export const alertBulkResponseSchema = z.object({ updated: z.number().int().min(0) });
export type AlertBulkResponse = z.infer<typeof alertBulkResponseSchema>;

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

export const rulesQuerySchema = z.object({
  /** Part of its title, its name, its description, its id or its file. */
  q: filterStringSchema.optional(),
  level: csvEnumSchema(LEVELS).optional(),
  /** The id of a technique of ATT&CK, exactly: `T1110.001`. */
  technique: techniqueIdSchema.optional(),
  /** Of SigmaHQ, of Ámbar or of this installation. */
  origin: ruleOriginSchema.optional(),
  /** Those that the engine can run, or the others. */
  supported: queryBooleanSchema.optional(),
  /** Those that are on, or the others. */
  enabled: queryBooleanSchema.optional(),
  /** Those that nothing they look at arrives for, or the others (S29). */
  waiting: queryBooleanSchema.optional(),
  cursor: cursorSchema.optional(),
  limit: limitSchema,
});
export type RulesQuery = z.infer<typeof rulesQuerySchema>;

export const ruleListItemSchema = ruleMetaSchema.extend({
  /** Number of alerts the rule produced. */
  matches: z.number().int().min(0),
  /** Nothing that it looks at arrives (S29). */
  waiting: z.boolean(),
});
export type RuleListItem = z.infer<typeof ruleListItemSchema>;

export const rulesPageSchema = pageSchema(ruleListItemSchema);
export type RulesPage = z.infer<typeof rulesPageSchema>;

export const ruleDetailResponseSchema = z.object({
  rule: ruleMetaSchema,
  /** The rule's YAML source text. */
  source: z.string(),
  /** Nothing that it looks at arrives (S29). */
  waiting: z.boolean(),
  /** Of a rule that was written in the dashboard; null for one of the repository (S30). */
  own: ownRuleSchema.nullable(),
});
export type RuleDetailResponse = z.infer<typeof ruleDetailResponseSchema>;

export const rulePatchBodySchema = z
  .strictObject({
    enabled: z.boolean().optional(),
    /** The level that its alerts take; null gives it back the one its author chose. */
    level: levelSchema.nullable().optional(),
  })
  .refine(({ enabled, level }) => enabled !== undefined || level !== undefined, {
    message: 'says nothing to change',
  });
export type RulePatchBody = z.infer<typeof rulePatchBodySchema>;

// ---------------------------------------------------------------------------
// GET /api/stats/overview
// ---------------------------------------------------------------------------

export const statsOverviewQuerySchema = timeRangeQuerySchema
  .extend(seriesParams)
  .refine(fromNotAfterTo, fromNotAfterToMessage);
export type StatsOverviewQuery = z.infer<typeof statsOverviewQuerySchema>;

export const statsOverviewResponseSchema = z.object({
  events: countSchema,
  alerts: z.object({
    total: countSchema,
    byLevel: z.record(levelSchema, countSchema),
    byStatus: z.record(alertStatusSchema, countSchema),
  }),
  eventsOverTime: z.array(timeBucketSchema),
  alertsOverTime: z.array(timeBucketSchema),
  topSourceIps: z.array(z.object({ ip: z.string(), count: countSchema })),
  topUsers: z.array(z.object({ user: z.string(), count: countSchema })),
  topRules: z.array(
    z.object({ ruleId: z.string(), title: z.string(), level: levelSchema, count: countSchema }),
  ),
});
export type StatsOverviewResponse = z.infer<typeof statsOverviewResponseSchema>;

// ---------------------------------------------------------------------------
// GET /api/attack
// ---------------------------------------------------------------------------

export const attackQuerySchema = timeRangeQuerySchema.refine(fromNotAfterTo, fromNotAfterToMessage);
export type AttackQuery = z.infer<typeof attackQuerySchema>;

export const attackResponseSchema = z.object({
  tactics: z.array(
    z.object({
      id: z.string().regex(/^TA\d{4}$/),
      shortname: z.string().min(1),
      name: z.string().min(1),
      techniques: z.array(
        z.object({
          id: techniqueIdSchema,
          name: z.string().min(1),
          url: z.url(),
          /** Supported, enabled rules that map to the technique. */
          rules: countSchema,
          /** Those of them that nothing they look at arrives for (S29). */
          waiting: countSchema,
          /** Alerts in the time range that map to the technique. */
          alerts: countSchema,
        }),
      ),
    }),
  ),
});
export type AttackResponse = z.infer<typeof attackResponseSchema>;

// ---------------------------------------------------------------------------
// GET /api/stream (Server-Sent Events)
// ---------------------------------------------------------------------------

export const ALERT_CHANGE_TYPES = ['alert.created', 'alert.updated'] as const;
export const alertChangeSchema = z.object({
  type: z.enum(ALERT_CHANGE_TYPES),
  alert: alertSchema,
});
export type AlertChange = z.infer<typeof alertChangeSchema>;
