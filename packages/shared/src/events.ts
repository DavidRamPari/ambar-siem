import { z } from 'zod';

/**
 * The one organization every row belongs to until several are supported (ARCHITECTURE
 * §8.1). Tables created from migration 004 on carry it as `tenant_id`.
 */
export const DEFAULT_TENANT_ID = '00000000-0000-7000-8000-000000000001';

/** Maximum length of `NormalizedEvent.message` (ARCHITECTURE §3.1, §12). */
export const MAX_MESSAGE_LENGTH = 8192;

export const SOURCE_TYPES = [
  'linux_auth',
  'nginx_access',
  'apache_access',
  'caddy_access',
  'traefik_access',
  'sysmon',
  'windows_event',
  'syslog',
  'fortigate',
  'mikrotik',
  'sysmon_linux',
  'journald',
  'm365_audit',
] as const;
export const sourceTypeSchema = z.enum(SOURCE_TYPES);
export type SourceType = z.infer<typeof sourceTypeSchema>;

/** The logs of the requests of a web server, or of what stands in front of one (S68). */
export const WEB_LOG_SOURCES = [
  'nginx_access',
  'apache_access',
  'caddy_access',
  'traefik_access',
] as const satisfies readonly SourceType[];
export type WebLogSource = (typeof WEB_LOG_SOURCES)[number];

/** ECS `event.category` values; `configuration` to `library` came with Windows (S13). */
export const EVENT_CATEGORIES = [
  'authentication',
  'iam',
  'session',
  'process',
  'web',
  'network',
  'file',
  'configuration',
  'registry',
  'driver',
  'library',
  'other',
] as const;
export const eventCategorySchema = z.enum(EVENT_CATEGORIES);
export type EventCategory = z.infer<typeof eventCategorySchema>;

export const OUTCOMES = ['success', 'failure', 'unknown'] as const;
export const outcomeSchema = z.enum(OUTCOMES);
export type Outcome = z.infer<typeof outcomeSchema>;

/** A Sigma logsource. Keys a rule does not set are ignored when routing (ARCHITECTURE §5.2). */
export const logSourceSchema = z.object({
  product: z.string().min(1).optional(),
  service: z.string().min(1).optional(),
  category: z.string().min(1).optional(),
});
export type LogSource = z.infer<typeof logSourceSchema>;

/** Any JSON: what each kind of message or of entry says of its own. */
export const jsonSchema = z.json();

/** What a field of an event has. */
export const fieldValueSchema = z.union([z.string(), z.number(), z.boolean(), z.null()]);
export type FieldValue = z.infer<typeof fieldValueSchema>;

/** ISO 8601 timestamp in UTC (`Z` suffix), any sub-second precision. */
export const utcTimestampSchema = z.iso.datetime();

/** IPv4 or IPv6 address, normalized (no brackets, no zone). */
export const ipAddressSchema = z.union([z.ipv4(), z.ipv6()]);

/**
 * The field that says that the command line of the parent process was completed, and holds
 * what its source logged of it: Sysmon for Linux writes the first word and Ámbar takes the
 * rest from the event of that process (S15b, ARCHITECTURE §4.7).
 */
export const PARENT_COMMAND_LINE_LOGGED = 'process.parent.command_line_logged';

export const normalizedEventSchema = z.object({
  id: z.uuid(),
  /** When it happened, as its log says. */
  ts: utcTimestampSchema,
  /** When it arrived. */
  ingestedAt: utcTimestampSchema,
  /** What wrote it. */
  source: sourceTypeSchema,
  /** The machine it is of. */
  host: z.string().min(1),
  /** Which rules look at it, as Sigma says it. */
  logsources: z.array(logSourceSchema),
  category: eventCategorySchema,
  /** What happened, such as `ssh_login`. */
  action: z.string().min(1),
  /** Whether it was done. */
  outcome: outcomeSchema,
  user: z.string().optional(),
  /** Where it came from. */
  srcIp: ipAddressSchema.optional(),
  srcPort: z.number().int().min(0).max(65535).optional(),
  /** The line, as it was written. */
  message: z.string().max(MAX_MESSAGE_LENGTH),
  /** Everything that was read in it, by the names that the rules use. */
  fields: z.record(z.string(), fieldValueSchema),
});
export type NormalizedEvent = z.infer<typeof normalizedEventSchema>;
