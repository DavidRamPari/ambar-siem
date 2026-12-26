import { z } from 'zod';
import { ipAddressSchema, utcTimestampSchema } from './events.js';

export const LEVELS = ['informational', 'low', 'medium', 'high', 'critical'] as const;
export const levelSchema = z.enum(LEVELS);
export type Level = z.infer<typeof levelSchema>;

/** Sorting weight per level (ARCHITECTURE §7). */
export const LEVEL_WEIGHT: Readonly<Record<Level, number>> = {
  informational: 1,
  low: 2,
  medium: 3,
  high: 4,
  critical: 5,
};

/**
 * A new match folds into an open alert with the same dedup key when it starts at most
 * this long after the alert's `lastSeen` (ARCHITECTURE §7).
 */
export const ALERT_SUPPRESSION_WINDOW_MS = 15 * 60 * 1000;

/** An alert that is matched this long after its last event, or before, was found as it happened. */
export const AS_IT_HAPPENED_MS = 15 * 60 * 1000;

/** At most this many contributing events are linked to one alert (ARCHITECTURE §2.3, §7). */
export const MAX_ALERT_EVENTS = 100;

export const ALERT_STATUSES = ['new', 'acknowledged', 'closed'] as const;
export const alertStatusSchema = z.enum(ALERT_STATUSES);
export type AlertStatus = z.infer<typeof alertStatusSchema>;

export const RESOLUTIONS = ['true_positive', 'false_positive', 'benign'] as const;
export const resolutionSchema = z.enum(RESOLUTIONS);
export type Resolution = z.infer<typeof resolutionSchema>;

export const RULE_TYPES = ['sigma', 'correlation'] as const;
export const ruleTypeSchema = z.enum(RULE_TYPES);
export type RuleType = z.infer<typeof ruleTypeSchema>;

/** What raised an alert: a rule, or `system`, one of Centinela's monitors (S14). */
export const ALERT_RULE_TYPES = [...RULE_TYPES, 'system'] as const;
export const alertRuleTypeSchema = z.enum(ALERT_RULE_TYPES);
export type AlertRuleType = z.infer<typeof alertRuleTypeSchema>;

/**
 * One of Centinela's monitors (S14, ARCHITECTURE §7.1): it watches Centinela's own inputs
 * instead of events and raises `system` alerts. Its texts come in both languages, since no
 * rule file carries them.
 */
export const monitorMetaSchema = z.object({
  id: z.string().regex(/^centinela-[a-z0-9-]{1,60}$/),
  level: levelSchema,
  title: z.object({ en: z.string().min(1), es: z.string().min(1) }),
  description: z.object({ en: z.string().min(1), es: z.string().min(1) }),
  techniques: z.array(z.string().regex(/^T\d{4}(?:\.\d{3})?$/)),
  tactics: z.array(z.string()),
});
export type MonitorMeta = z.infer<typeof monitorMetaSchema>;

/** Whether a rule id names one of Centinela's monitors (`centinela-…`) rather than a rule. */
export function isMonitorId(id: string): boolean {
  return monitorMetaSchema.shape.id.safeParse(id).success;
}

/**
 * The license of what raised an alert: DRL 1.1 for SigmaHQ rules, MIT for the project's own
 * rules, and AGPL-3.0-only for its monitors, which are part of its code (S49).
 */
export const LICENSES = ['DRL-1.1', 'MIT', 'AGPL-3.0-only'] as const;
export const licenseSchema = z.enum(LICENSES);
export type License = z.infer<typeof licenseSchema>;

/** ATT&CK technique or sub-technique id, e.g. `T1110` or `T1110.001`. */
export const techniqueIdSchema = z.string().regex(/^T\d{4}(?:\.\d{3})?$/);

export const NAMED_IN_ALERTS = ['ips', 'users', 'hosts'] as const;
export type NamedInAlerts = (typeof NAMED_IN_ALERTS)[number];

/** Names of each kind that an alert holds: whoever writes a log can write as many as they like. */
export const MAX_ALERT_NAMES = 100;

export const entitiesSchema = z.object({
  ips: z.array(ipAddressSchema),
  users: z.array(z.string()),
  hosts: z.array(z.string()),
  /**
   * The kinds of which its events name more than the hundred that an alert holds. The ones that
   * the inventory knows are kept before the others.
   */
  more: z.array(z.enum(NAMED_IN_ALERTS)).optional(),
});
export type Entities = z.infer<typeof entitiesSchema>;

export const alertSchema = z.object({
  id: z.uuid(),
  ruleId: z.string().min(1),
  ruleTitle: z.string().min(1),
  /** One event, several of them, or something that Centinela says of itself. */
  ruleType: alertRuleTypeSchema,
  level: levelSchema,
  status: alertStatusSchema,
  /** How it ended; null while it is not closed. */
  resolution: resolutionSchema.nullable(),
  /** What whoever looked at it wrote. */
  note: z.string().nullable(),
  /** What makes another match the same alert, while this one is not closed. */
  dedupKey: z.string().min(1),
  /** What its events have in common, when the rule is about several. */
  groupKey: z.string().nullable(),
  /** Where it happened, when it was in one machine. */
  host: z.string().nullable(),
  /** Of ATT&CK, by their ids. */
  techniques: z.array(techniqueIdSchema),
  tactics: z.array(z.string().min(1)),
  /** The addresses, users and hosts that its events name. */
  entities: entitiesSchema,
  /** When its first event happened, and the last one. */
  firstSeen: utcTimestampSchema,
  lastSeen: utcTimestampSchema,
  /**
   * When its rule matched for the last time, by the clock of the server. It is long after
   * `lastSeen` when its events arrived late or when what was stored was compared with a new list
   * of threats, and before it when a clock is wrong. The lists go by it.
   */
  matchedAt: utcTimestampSchema,
  /** How many times the rule matched. */
  count: z.number().int().min(1),
  /** Who wrote the rule, where it is and with which licence: whoever shows the alert says it. */
  author: z.string().nullable(),
  ruleUrl: z.url().nullable(),
  license: licenseSchema.nullable(),
  createdAt: utcTimestampSchema,
  updatedAt: utcTimestampSchema,
});
export type Alert = z.infer<typeof alertSchema>;

/** When an alert was found, if it is not when its events say that it happened; null if it is. */
export function foundApart({ lastSeen, matchedAt }: Alert): string | null {
  const apart = Math.abs(Date.parse(matchedAt) - Date.parse(lastSeen));
  return apart > AS_IT_HAPPENED_MS ? matchedAt : null;
}
