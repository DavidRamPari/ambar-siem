/**
 * How Ámbar itself is (S46, ARCHITECTURE §7.7 and §9): what it takes in, how long it needs for it,
 * the room that is left and what is wrong, for whoever has to know that it works before something
 * happens.
 */
import { z } from 'zod';
import { utcTimestampSchema } from './events.js';

const count = z.int().nonnegative();

/** How far back the page looks: minute by minute, and day by day. */
export const STATUS_HOURS = 24;
export const STATUS_DAYS = 30;
/** Minutes that are one point of the last hours. */
export const STATUS_BUCKET_MINUTES = 10;

/** The disk of the database, or the one where the program runs when nobody says which it is. */
export const diskSchema = z.object({
  free: count,
  total: count,
  /**
   * Whole days until it fills, if the database goes on growing as it did this week. Null when it
   * will not, because it does not grow or because the days that leave make room for the new ones.
   */
  daysLeft: count.nullable(),
});
export type Disk = z.infer<typeof diskSchema>;

/** A host that sends, and most of whose lines nobody can read. */
export const unreadSchema = z.object({
  host: z.string(),
  source: z.string(),
  /** Of the last hour. */
  unread: count,
  lines: count,
  /** Why the last of them was refused, as the server says it to whoever sends. */
  reason: z.string().nullable(),
});
export type Unread = z.infer<typeof unreadSchema>;

/** A host that sends, and whose events do not say the hour at which they arrive. */
export const lateSchema = z.object({
  host: z.string(),
  source: z.string(),
  /** How long after they happened its last events came; less than nothing, before they did. */
  lagSeconds: z.int(),
});
export type Late = z.infer<typeof lateSchema>;

/** Hosts that a problem names at most; `more` is how many others there are. */
export const MAX_STATUS_HOSTS = 20;

/**
 * Why a copy of the database is not good, as deploy/backup.sh says it (S45): its folder cannot be
 * written, is not the one that has the last copy, the database could not be read whole, a file is
 * no longer as it was written, or what was written could not be brought back.
 */
export const copyProblemSchema = z.enum(['folder', 'moved', 'dump', 'damaged', 'trial']);
export type CopyProblem = z.infer<typeof copyProblemSchema>;

/** What the server does by itself again and again, and nobody would miss at once (S58). */
export const serverWorkSchema = z.enum([
  /** It writes down how it is, which this page and some alerts come from. */
  'samples',
  /** It looks for hosts that went quiet, and for what is wrong with itself. */
  'monitors',
  /** It sends the notices of the alerts and the cases. */
  'notices',
  /** It does the actions that somebody approved. */
  'actions',
]);
export type ServerWork = z.infer<typeof serverWorkSchema>;

/** What is wrong, in the order in which it is said: the first ones lose something. */
export const statusProblemSchema = z.discriminatedUnion('code', [
  /** Things in the audit log or in the history of the cases that are not as they were written. */
  z.object({ code: z.literal('records_changed'), entries: z.int().positive() }),
  /** What left the server stuck in the last day, and it does not take any more (S74). */
  z.object({
    code: z.literal('set_aside'),
    times: z.int().positive(),
    /** When the last one was. */
    at: utcTimestampSchema,
    /** Of which logs, the last ones first. None when it was of the server itself. */
    logs: z.array(z.object({ host: z.string(), source: z.string() })).max(MAX_STATUS_HOSTS),
    more: count,
  }),
  /** The database does not take the alerts, which wait in the memory of the server. */
  z.object({ code: z.literal('alerts_held'), alerts: count }),
  /** What the server does each minute, and has not ended for five (S58). */
  z.object({
    code: z.literal('work_stopped'),
    works: z.array(z.object({ work: serverWorkSchema, since: utcTimestampSchema })).min(1),
  }),
  /** Only the room that is never used for events is left, and no event is taken (S41). */
  z.object({ code: z.literal('disk_full'), disk: diskSchema }),
  z.object({ code: z.literal('disk_low'), disk: diskSchema }),
  /** Tokens that brought all they can in a day, by their label: what they send has to wait. */
  z.object({ code: z.literal('token_spent'), names: z.array(z.string()).min(1) }),
  /** More arrives than it can take, and those who send are told to wait. */
  z.object({ code: z.literal('ingest_busy'), refused: count }),
  /** Nobody takes what the devices send by syslog: the collector does not ask any more (S65). */
  z.object({ code: z.literal('collector_away'), since: utcTimestampSchema }),
  z.object({
    code: z.literal('lines_unread'),
    hosts: z.array(unreadSchema).min(1).max(MAX_STATUS_HOSTS),
    more: count,
  }),
  /** The certificate that hosts and browsers see ends soon, or did (S58). */
  z.object({ code: z.literal('certificate_ending'), endsAt: utcTimestampSchema }),
  z.object({ code: z.literal('hosts_silent'), hosts: z.int().positive() }),
  z.object({
    code: z.literal('hosts_late'),
    hosts: z.array(lateSchema).min(1).max(MAX_STATUS_HOSTS),
    more: count,
  }),
  z.object({ code: z.literal('connectors_failing'), names: z.array(z.string()).min(1) }),
  z.object({ code: z.literal('notices_stuck'), names: z.array(z.string()).min(1) }),
  z.object({ code: z.literal('archive_stuck'), since: utcTimestampSchema }),
  /** The last copy is not good, or there is none for longer than a day and a half. */
  z.object({
    code: z.literal('copies_failing'),
    /** Null when nobody tried to take one. */
    why: copyProblemSchema.nullable(),
    /** When the last good one was taken; null when there is none. */
    goodAt: utcTimestampSchema.nullable(),
  }),
  /** The settings with a secret that was changed, which no start needs any more (S56). */
  z.object({ code: z.literal('secret_before'), names: z.array(z.string()).min(1) }),
]);
export type StatusProblem = z.infer<typeof statusProblemSchema>;

/** Every code, in the same order. */
export const STATUS_PROBLEM_CODES: readonly StatusProblem['code'][] =
  statusProblemSchema.options.map(({ shape }) => shape.code.value);

/** `GET /api/status`. */
export const statusSchema = z.object({
  at: utcTimestampSchema,
  version: z.string(),
  startedAt: utcTimestampSchema,
  problems: z.array(statusProblemSchema),
  ingest: z.object({
    /** Events in a minute, of the last five. */
    perMinute: z.number().nonnegative(),
    /** Of the last 24 hours, and the lines that nobody could read. */
    events: count,
    rejected: count,
    lastAt: utcTimestampSchema.nullable(),
  }),
  detection: z.object({
    rules: count,
    /**
     * The longest that an event of the last five minutes waited to be compared with the rules.
     * Null when none arrived.
     */
    delayMs: count.nullable(),
    /** Of that, what an event waits on purpose. */
    windowMs: count,
    /**
     * The part of the last hour in which it was taking something in, from 0 to 1. Near 1 those who
     * send begin to wait. Null when there is no sample of it.
     */
    busy: z.number().min(0).max(1).nullable(),
    waiting: count,
  }),
  database: z.object({
    bytes: count,
    /** What it grew each day of this week; null until there are two days to compare. */
    perDay: z.int().nullable(),
    /** The days that are kept, and how much; null for no limit. */
    keepDays: count.nullable(),
    keepBytes: count.nullable(),
  }),
  disk: diskSchema.nullable(),
  /** The last good copy of the database. Null when there is none that Ámbar knows of (S45). */
  copy: z
    .object({
      at: utcTimestampSchema,
      /** The events that it has. */
      events: count,
      /** What all the copies of its folder take. */
      bytes: count,
    })
    .nullable(),
  /** Of the program, in bytes. */
  memory: count,
  /** The last hours, some minutes in each point. Without a point the server was off. */
  hours: z.array(z.object({ at: utcTimestampSchema, events: count, delayMs: count.nullable() })),
  /** The size of the database at the end of each day. */
  days: z.array(z.object({ day: z.iso.date(), bytes: count })),
  /** What there is to do after installing it, and whether it was done (S43). */
  steps: z.object({
    /** Something that is not a file of a person has sent an event. */
    host: z.boolean(),
    /** Somebody is told of the alerts without having the dashboard open: something got there. */
    notices: z.boolean(),
    /** There is where to be told, although nothing got there yet (S54). */
    noticesAdded: z.boolean(),
    /** There is a limit for the events, so the disk does not fill with them. */
    retention: z.boolean(),
    /** More than one account can enter. */
    people: z.boolean(),
  }),
});
export type Status = z.infer<typeof statusSchema>;
