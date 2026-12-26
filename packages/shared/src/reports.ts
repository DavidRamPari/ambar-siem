/**
 * Reports (S35, ARCHITECTURE §7.5 and §9): a case with its evidence, for whoever has to keep it
 * or to be told; and a week on one page, for whoever decides and does not look at the dashboard.
 * Each one is of the moment in which it is made, and says so.
 */
import { z } from 'zod';
import { alertSchema, levelSchema, licenseSchema, techniqueIdSchema } from './alerts.js';
import { MAX_CASE_ALERTS, caseEntrySchema, caseSchema } from './cases.js';
import { timeZoneSchema } from './destinations.js';
import { ENTITY_KINDS, countrySourceSchema, entitySchema } from './entities.js';
import { normalizedEventSchema, utcTimestampSchema } from './events.js';
import { knownThreatSchema } from './indicators.js';
import { playbookLanguageSchema } from './playbook.js';

const count = z.int().nonnegative();

/** In which language the explanations of the rules come; the rest is put in words by the page. */
export const reportQuerySchema = z.object({
  /** Of what explains each rule. */
  lang: playbookLanguageSchema.default('en'),
});
export type ReportQuery = z.infer<typeof reportQuerySchema>;

/**
 * What it means that a rule matched, for somebody who does not know it: the summary of its
 * playbook, which AI wrote, or what Ámbar says of one of its own monitors.
 */
export const explanationSchema = z.object({ text: z.string().min(1), byAi: z.boolean() });
export type Explanation = z.infer<typeof explanationSchema>;

/** Whoever wrote a rule, which the DRL asks to say wherever its alerts are shown. */
const attribution = {
  author: z.string().nullable(),
  url: z.url().nullable(),
  license: licenseSchema.nullable(),
};

// ---------------------------------------------------------------------------
// GET /api/cases/:id/report
// ---------------------------------------------------------------------------

/** Rules that a report explains one by one; of the others it has the name. */
export const MAX_REPORT_RULES = 20;
/** Of each rule, the events that are in the report as they were written: the first and the last. */
export const REPORT_FIRST_EVENTS = 2;
export const REPORT_LAST_EVENTS = 1;
/** Hosts, users and addresses, of each kind, that a report names. */
export const MAX_REPORT_NAMES = 12;

/** What one rule raised in a case. */
export const detectionSchema = z.object({
  ruleId: z.string().min(1),
  title: z.string().min(1),
  /** The highest of its alerts. */
  level: levelSchema,
  alerts: z.int().positive(),
  /** Times that it matched, also those whose events are not kept. */
  matches: z.int().positive(),
  /** Events of its alerts that are in the evidence. */
  kept: count,
  firstSeen: utcTimestampSchema,
  lastSeen: utcTimestampSchema,
  hosts: z.array(z.string()),
  techniques: z.array(techniqueIdSchema),
  tactics: z.array(z.string()),
  ...attribution,
  explained: explanationSchema.nullable(),
  /** In the order in which they happened. */
  events: z.array(normalizedEventSchema).max(REPORT_FIRST_EVENTS + REPORT_LAST_EVENTS),
});
export type Detection = z.infer<typeof detectionSchema>;

/** Somebody or something that the alerts of a case name. */
export const involvedSchema = entitySchema
  .pick({ kind: true, name: true, importance: true, owner: true, address: true })
  .extend({ alerts: z.int().positive() });
export type Involved = z.infer<typeof involvedSchema>;

/** The file with every event of the alerts of a case, by which it can be told from another. */
export const evidenceSchema = z.object({
  /** How many events it has, one on each line. */
  events: count,
  bytes: count,
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  /** Events that an alert had and the server has no more. */
  missing: count,
});
export type Evidence = z.infer<typeof evidenceSchema>;

export const caseReportSchema = z.object({
  /** When it was made. A case goes on, and its report does not. */
  at: utcTimestampSchema,
  case: caseSchema,
  /** The first to happen goes first. */
  alerts: z.array(alertSchema).max(MAX_CASE_ALERTS),
  entries: z.array(caseEntrySchema),
  /** The most severe first. */
  detections: z.array(detectionSchema).max(MAX_REPORT_RULES),
  /** Rules that are not in `detections` because there are too many. */
  moreRules: count,
  involved: z.object({
    /** Of each kind, those that more alerts name go first. */
    items: z.array(involvedSchema).max(MAX_REPORT_NAMES * ENTITY_KINDS.length),
    /** How many of each kind are not in `items`. */
    more: z.object({ host: count, user: count, address: count }),
    countries: countrySourceSchema.nullable(),
    /** Values of its events that are in a list of threats. */
    threats: z.array(knownThreatSchema),
  }),
  evidence: evidenceSchema,
});
export type CaseReport = z.infer<typeof caseReportSchema>;

/** `GET /api/cases/:id/evidence`: the name of its file. */
export const evidenceFileName = (caseNumber: number): string =>
  `case-${caseNumber}-evidence.ndjson`;

// ---------------------------------------------------------------------------
// GET /api/reports/week
// ---------------------------------------------------------------------------

const DAY_MS = 24 * 60 * 60 * 1000;

/** A week, by its Monday: `2026-12-14`. */
export const weekSchema = z.iso
  .date()
  .refine((day) => /^20/.test(day) && new Date(`${day}T00:00:00Z`).getUTCDay() === 1, {
    message: 'has to be a Monday, such as 2026-12-14',
  });

/** The Monday of the week of a day. */
export function mondayOf(day: string): string {
  const time = Date.parse(`${day}T00:00:00Z`);
  const sinceMonday = (new Date(time).getUTCDay() + 6) % 7;
  return addDays(day, -sinceMonday);
}

/** `days` days after a day, or before it. */
export function addDays(day: string, days: number): string {
  return new Date(Date.parse(`${day}T00:00:00Z`) + days * DAY_MS).toISOString().slice(0, 10);
}

export const weekReportQuerySchema = reportQuerySchema.extend({
  week: weekSchema,
  /** Where the reader is: a week begins at their midnight. */
  timeZone: timeZoneSchema,
});
export type WeekReportQuery = z.input<typeof weekReportQuerySchema>;

/** How many of each level; every level is there. */
export const levelCountsSchema = z.record(levelSchema, count);
export type LevelCounts = z.infer<typeof levelCountsSchema>;

/** Rules, cases, hosts and exceptions that a week names. */
export const MAX_WEEK_RULES = 5;
export const MAX_WEEK_CASES = 10;
export const MAX_WEEK_HOSTS = 10;
export const MAX_WEEK_EXCEPTIONS = 10;

export const weekRuleSchema = z.object({
  ruleId: z.string().min(1),
  title: z.string().min(1),
  level: levelSchema,
  alerts: z.int().positive(),
  hosts: count,
  /** Those of its alerts that somebody closed as a false positive. */
  falsePositives: count,
  ...attribution,
  explained: explanationSchema.nullable(),
});
export type WeekRule = z.infer<typeof weekRuleSchema>;

export const addedExceptionSchema = z.object({
  id: z.uuid(),
  /** Null for every rule. */
  rule: z.string().nullable(),
  reason: z.string(),
  createdBy: z.string(),
  until: utcTimestampSchema,
});
export type AddedException = z.infer<typeof addedExceptionSchema>;

/** Seconds that half of them took at most; null with none. */
const medianSchema = z.number().nonnegative().nullable();

export const weekReportSchema = z.object({
  /** When it was made. What people did later with its alerts and its cases is not in it. */
  at: utcTimestampSchema,
  week: weekSchema,
  timeZone: z.string(),
  from: utcTimestampSchema,
  /** When it ends. It can be in the future: then its numbers are until now. */
  to: utcTimestampSchema,
  /** Alerts by when they were raised. */
  alerts: z.object({
    byLevel: levelCountsSchema,
    /** Of the week before. */
    before: levelCountsSchema,
    byDay: z.array(z.object({ day: z.iso.date(), byLevel: levelCountsSchema })).length(7),
    /** How those of the week are now. */
    outcome: z.object({
      /** Those of which nobody has said what they are: with the next three, all of them. */
      open: count,
      /** Those of level high or critical that are not closed, whatever they are. */
      openSevere: count,
      truePositive: count,
      falsePositive: count,
      benign: count,
    }),
  }),
  cases: z.object({
    opened: count,
    closed: count,
    /** From the first alert until somebody opened it, of those that were opened. */
    toOpen: medianSchema,
    /** Until it was closed, of those that were closed. */
    toClose: medianSchema,
    /** Those that were open at some moment of the week; the most severe first. */
    items: z.array(caseSchema).max(MAX_WEEK_CASES),
    /** How many there are. */
    total: count,
  }),
  /** What raised alerts; the most severe first, and then what raised more. */
  rules: z.array(weekRuleSchema).max(MAX_WEEK_RULES),
  moreRules: count,
  watched: z.object({
    /** Hosts that were sending. */
    hosts: count,
    /** Events of the week; null when some of them have left the server. */
    events: count.nullable(),
  }),
  /** They leave out what a rule finds, so whoever reads this sees each one that was added. */
  exceptions: z.object({
    items: z.array(addedExceptionSchema).max(MAX_WEEK_EXCEPTIONS),
    added: count,
    inForce: count,
  }),
  /** What there is to do now. Null for a week that ended long ago. */
  pending: z
    .object({
      /** Alerts that nobody has looked at, of any week. */
      unseen: levelCountsSchema,
      openCases: count,
      casesWithoutOwner: count,
      silentHosts: z.object({
        items: z
          .array(z.object({ name: z.string(), lastSeenAt: utcTimestampSchema.nullable() }))
          .max(MAX_WEEK_HOSTS),
        total: count,
      }),
    })
    .nullable(),
});
export type WeekReport = z.infer<typeof weekReportSchema>;
