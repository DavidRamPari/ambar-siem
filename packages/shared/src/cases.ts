/**
 * Cases (S33, ARCHITECTURE §7.3 and §9): alerts that belong together, with somebody who has
 * them, what was said and done about them, and how it ended.
 */
import { z } from 'zod';
import { actionRunSchema, actionTargetSchema, runErrorSchema } from './actions.js';
import { alertSchema, levelSchema, RESOLUTIONS } from './alerts.js';
import { csvEnumSchema, cursorSchema, filterStringSchema, limitSchema, pageSchema } from './api.js';
import { CASE_STATES, caseLinkSchema } from './case-link.js';
import { summaryWriterSchema } from './case-summary.js';
import { caseTaskSchema, taskStateSchema } from './case-tasks.js';
import { utcTimestampSchema } from './events.js';
import { playbookLanguageSchema } from './playbook.js';
import { isStorable } from './search.js';

export const MAX_CASE_TITLE_LENGTH = 200;
/** Of a comment, and of what is said when a case is closed. */
export const MAX_CASE_TEXT_LENGTH = 4_000;
export const MAX_CASE_ALERTS = 500;
/** Open alerts that share something with those of a case, to be brought into it. */
export const MAX_NEAR_ALERTS = 50;
/** How far from the alerts of a case, before and after, those that are near it can be. */
export const NEAR_HOURS = 24;

/**
 * How a case ends: with the same words as an alert, or as one that was opened twice or by mistake,
 * which only one without alerts can be (S54). That one is in no report.
 */
export const CASE_RESOLUTIONS = [...RESOLUTIONS, 'mistake'] as const;
export const caseResolutionSchema = z.enum(CASE_RESOLUTIONS);
export type CaseResolution = z.infer<typeof caseResolutionSchema>;

/** Somebody who can have a case: an account that is an analyst or an administrator. */
export const casePersonSchema = z.object({
  id: z.uuid(),
  username: z.string().min(1),
  name: z.string(),
});
export type CasePerson = z.infer<typeof casePersonSchema>;

export const caseSchema = caseLinkSchema.extend({
  /** The highest of its alerts; null while it has none. */
  level: levelSchema.nullable(),
  owner: casePersonSchema.nullable(),
  alerts: z.int().nonnegative(),
  /** Those of them that are not closed. */
  openAlerts: z.int().nonnegative(),
  /** When the first of its alerts was raised, from which the times are counted. */
  firstAlertAt: utcTimestampSchema.nullable(),
  openedAt: utcTimestampSchema,
  openedBy: z.string().min(1),
  closedAt: utcTimestampSchema.nullable(),
  closedBy: z.string().nullable(),
  resolution: caseResolutionSchema.nullable(),
  summary: z.string().nullable(),
  /** Actions that somebody asked for in it and nobody has approved yet (S36). */
  waitingActions: z.int().nonnegative(),
  /** The last time that somebody did something in it. */
  updatedAt: utcTimestampSchema,
});
export type Case = z.infer<typeof caseSchema>;

// ---------------------------------------------------------------------------
// What was done in a case, in order. Nothing of it is changed or removed.
// ---------------------------------------------------------------------------

/** Some of the alerts that somebody added or took out, and how many they were. */
const movedAlertsSchema = z.object({
  count: z.int().positive(),
  first: z.array(z.object({ id: z.uuid(), title: z.string() })),
});
/** How many of them an entry names; the same for tasks. */
export const MAX_NAMED_ALERTS = 20;

/** What an entry says of an action that somebody asked for (S36). */
const runEntry = { run: z.uuid(), action: z.string(), target: actionTargetSchema };

const userNameSchema = z.string().nullable();
export const caseActionSchema = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('opened'), alerts: z.int().nonnegative() }),
  z.object({ kind: z.literal('comment'), text: z.string().min(1) }),
  z.object({ kind: z.literal('added'), alerts: movedAlertsSchema }),
  z.object({ kind: z.literal('removed'), alerts: movedAlertsSchema }),
  z.object({ kind: z.literal('owner'), from: userNameSchema, to: userNameSchema }),
  z.object({ kind: z.literal('title'), from: z.string(), to: z.string() }),
  z.object({
    kind: z.literal('closed'),
    resolution: caseResolutionSchema,
    summary: z.string().min(1),
    /** Alerts that were still open and were closed with it. */
    alerts: z.int().nonnegative(),
  }),
  z.object({ kind: z.literal('reopened') }),
  // Tasks and actions (S36).
  z.object({
    kind: z.literal('tasks'),
    count: z.int().positive(),
    first: z.array(z.string()),
  }),
  z.object({
    kind: z.literal('task'),
    text: z.string(),
    state: taskStateSchema,
    note: z.string().nullable(),
  }),
  z.object({ kind: z.literal('asked'), ...runEntry, reason: z.string() }),
  z.object({ kind: z.literal('approved'), ...runEntry }),
  z.object({ kind: z.literal('rejected'), ...runEntry, note: z.string().nullable() }),
  /** What came of it, which Ámbar writes down. */
  z.object({
    kind: z.literal('ran'),
    ...runEntry,
    state: z.enum(['done', 'failed', 'expired']),
    error: runErrorSchema.pick({ code: true, status: true }).nullable(),
  }),
  /** An AI wrote it because somebody asked for it (S37). */
  z.object({
    kind: z.literal('summary'),
    text: z.string().min(1),
    lang: playbookLanguageSchema,
    ...summaryWriterSchema.pick({ host: true, model: true }).shape,
  }),
]);
export type CaseAction = z.infer<typeof caseActionSchema>;

export const caseEntrySchema = z.object({
  id: z.uuid(),
  at: utcTimestampSchema,
  /** The user name of whoever did it. */
  by: z.string().min(1),
  /** The name of the key, when it was a program of theirs that did it (S41). */
  key: z.string().min(1).optional(),
  /** Null for one that a newer version wrote and this one cannot read. */
  action: caseActionSchema.nullable(),
});
export type CaseEntry = z.infer<typeof caseEntrySchema>;

// ---------------------------------------------------------------------------
// Requests and answers
// ---------------------------------------------------------------------------

/** One line, since it is shown in lists. */
const titleSchema = z
  .string()
  .trim()
  .min(1)
  .max(MAX_CASE_TITLE_LENGTH)
  .regex(/^[^\p{Cc}\p{Cf}]+$/u, 'must not contain control characters');

/** What people write or paste, with its line breaks; it is only ever shown as text. */
const textSchema = z
  .string()
  .trim()
  .min(1)
  .max(MAX_CASE_TEXT_LENGTH)
  .refine(isStorable, 'has a character that cannot be stored');

const alertIdsSchema = z
  .array(z.uuid())
  .max(MAX_CASE_ALERTS)
  .transform((ids) => [...new Set(ids)]);

export const casesQuerySchema = z.object({
  state: csvEnumSchema(CASE_STATES).optional(),
  /** `me`, `nobody` or the id of an account. */
  owner: z.union([z.enum(['me', 'nobody']), z.uuid()]).optional(),
  /** Words of the title, or the number. */
  q: z.string().trim().min(1).max(MAX_CASE_TITLE_LENGTH).optional(),
  cursor: cursorSchema.optional(),
  limit: limitSchema,
});
export type CasesQuery = z.infer<typeof casesQuerySchema>;

export const casePageSchema = pageSchema(caseSchema);
export type CasePage = z.infer<typeof casePageSchema>;

/** `POST /api/cases`. Its alerts that were new are acknowledged: somebody has them now. */
export const caseCreateBodySchema = z.strictObject({
  title: titleSchema,
  alertIds: alertIdsSchema.default([]),
  /** Null leaves it for whoever takes it. Without it, it is of whoever opens it. */
  ownerId: z.uuid().nullable().optional(),
});
export type CaseCreateBody = z.input<typeof caseCreateBodySchema>;

/** `PATCH /api/cases/:id`. */
export const caseUpdateBodySchema = z
  .strictObject({ title: titleSchema.optional(), ownerId: z.uuid().nullable().optional() })
  .refine((body) => Object.values(body).some((value) => value !== undefined), {
    message: 'say what changes',
  });
export type CaseUpdateBody = z.input<typeof caseUpdateBodySchema>;

/** `POST /api/cases/:id/alerts` and `POST /api/cases/:id/alerts/remove`. */
export const caseAlertsBodySchema = z.strictObject({
  alertIds: alertIdsSchema.refine((ids) => ids.length > 0, 'say which ones'),
});
export type CaseAlertsBody = z.input<typeof caseAlertsBodySchema>;

/** `POST /api/cases/:id/comments`. */
export const caseCommentBodySchema = z.strictObject({ text: textSchema });
export type CaseCommentBody = z.input<typeof caseCommentBodySchema>;

/** `POST /api/cases/:id/close`: how it ended, for it and for its alerts that are open. */
export const caseCloseBodySchema = z.strictObject({
  /** `mistake` is for a case without alerts. */
  resolution: caseResolutionSchema,
  summary: textSchema,
  /**
   * The last entry of the case that whoever closes it has read. If somebody else did something in
   * it afterwards it stays open (`something-new`), since closing it closes its alerts too. Without
   * this it is closed as it is.
   */
  seen: z.uuid().optional(),
});
export type CaseCloseBody = z.input<typeof caseCloseBodySchema>;

/** Why a case cannot be changed so, in the `path` of the errors of a `409`. */
export const CASE_CONFLICTS = [
  /** Some alert is in another case; `message` has the number of that case. */
  'in-other-case',
  'too-many-alerts',
  'closed',
  'not-closed',
  /** One with alerts was not opened by mistake: it ends as they do. */
  'has-alerts',
  /** Somebody else did something in it, and whoever closes it has not read it (S55). */
  'something-new',
  /** The account is not there any more, or can only look. */
  'owner',
  'too-many-tasks',
  /** The action is off, or not there any more. */
  'action-off',
  /** It is another one since somebody asked for it: it has to be asked for again. */
  'action-changed',
  /** The same action for the same target waits already. */
  'asked-already',
  /** Somebody decided before, or its time is over. */
  'not-waiting',
  /** Somebody else has to approve what one asks for. */
  'own-request',
  /** What would be sent for a summary is not what the person saw (S37). */
  'other-facts',
] as const;
export type CaseConflict = (typeof CASE_CONFLICTS)[number];

/** `GET /api/cases/:id`, and what each change of a case answers. */
export const caseDetailSchema = z.object({
  case: caseSchema,
  /** The first to happen goes first. */
  alerts: z.array(alertSchema).max(MAX_CASE_ALERTS),
  entries: z.array(caseEntrySchema),
  /**
   * Open alerts of no case that name a host, a user or an address of its alerts, not far from
   * them in time; the most severe first. None for a case that is closed.
   */
  near: z.array(alertSchema).max(MAX_NEAR_ALERTS),
  /** What there is to do, in the order in which it was added (S36). */
  tasks: z.array(caseTaskSchema),
  /** The actions that somebody asked for, the last one first (S36). */
  runs: z.array(actionRunSchema),
  /** With whom a summary of it can be written; null where nobody said with whom (S37). */
  writer: summaryWriterSchema.nullable(),
});
export type CaseDetail = z.infer<typeof caseDetailSchema>;

/** `GET /api/cases/near?alert=<id>`: before a case is opened for an alert. */
export const caseNearQuerySchema = z.object({
  /** The alert for which a case is going to be opened. */
  alert: z.uuid(),
});
export const caseNearSchema = z.object({
  alerts: z.array(alertSchema).max(MAX_NEAR_ALERTS),
  /** Open cases with an alert that is near this one. */
  cases: z.array(caseLinkSchema),
});
export type CaseNear = z.infer<typeof caseNearSchema>;

/** `GET /api/cases/loose-alerts`: the open alerts of no case, to bring some into one (S54). */
export const looseAlertsQuerySchema = z.object({
  /** Part of the name of a machine, a user or an address that they name. */
  about: filterStringSchema.optional(),
});
export const looseAlertsSchema = z.object({ alerts: z.array(alertSchema).max(MAX_NEAR_ALERTS) });
export type LooseAlerts = z.infer<typeof looseAlertsSchema>;

/** `GET /api/cases/people`: who can have a case. */
export const casePeopleSchema = z.object({ items: z.array(casePersonSchema) });
export type CasePeople = z.infer<typeof casePeopleSchema>;

/** `GET /api/cases/times`: how long they take, of those that were opened in the last days. */
export const CASE_TIMES_DAYS = 30;
/** Seconds that half of them take at most, from the first of their alerts; null with none. */
const medianSchema = z.number().nonnegative().nullable();
export const caseTimesSchema = z.object({
  days: z.int().positive(),
  opened: z.int().nonnegative(),
  closed: z.int().nonnegative(),
  /** Now, whenever they were opened. */
  open: z.int().nonnegative(),
  /** Of them, those that nobody has. */
  withoutOwner: z.int().nonnegative(),
  toOpen: medianSchema,
  toClose: medianSchema,
});
export type CaseTimes = z.infer<typeof caseTimesSchema>;

// ---------------------------------------------------------------------------
// GET /api/stream
// ---------------------------------------------------------------------------

/** Somebody did something in a case. It says which one, and the dashboard asks for it. */
export const CASE_CHANGE_TYPE = 'case.changed';
export const caseChangeSchema = z.object({ id: z.uuid() });
export type CaseChange = z.infer<typeof caseChangeSchema>;
