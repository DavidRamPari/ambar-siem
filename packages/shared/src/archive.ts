/**
 * The archive of events (S22, ARCHITECTURE §8.8 and §9): days that left the database as
 * compressed files, and the ones that were brought back for a while.
 */
import { z } from 'zod';
import {
  fieldValueSchema,
  normalizedEventSchema,
  utcTimestampSchema,
  type FieldValue,
} from './events.js';

/**
 * A UTC day, `2026-09-23`: events are kept, and leave, by days of the time they say. Not of
 * the year 0000, which is a date for ISO 8601 and none for PostgreSQL.
 */
export const eventDaySchema = z.iso.date().refine((day) => !day.startsWith('0000'), {
  message: 'must be a day of the year 0001 or later',
});

/** The most days that can be asked for at once, a little more than a year. */
export const MAX_RESTORE_DAYS = 400;
/** The longest that they can stay before they leave again. */
export const MAX_RESTORE_KEEP_DAYS = 365;

/**
 * The fields of an event, all of them: a log can have one called `__proto__`, which a record
 * of zod, and so the API, leaves out.
 */
const allFieldsSchema = z.custom<Record<string, FieldValue>>(
  (value) =>
    typeof value === 'object' &&
    value !== null &&
    !Array.isArray(value) &&
    Object.values(value).every((field) => fieldValueSchema.safeParse(field).success),
  'must be an object of texts, numbers, booleans and nulls',
);

/**
 * A line of a file of the archive: the event as the API gives it and what the database knows
 * besides, which are the stream it came from (§8.1) and a field that the API leaves out.
 */
export const archivedEventSchema = normalizedEventSchema.extend({
  fields: allFieldsSchema,
  streamId: z.uuid().nullable(),
});
export type ArchivedEvent = z.infer<typeof archivedEventSchema>;

export const ARCHIVE_PROBLEMS = [
  /** A file, or the folder of the archive, is not where it was. */
  'missing',
  /** A file is not the one that was written. */
  'changed',
  /** A line is not an event that this version can read. */
  'unreadable',
  /** The disk is full. */
  'no_space',
  /** The server may not write in the folder, or read a file. */
  'denied',
  /** Anything else; the log of the server says what. */
  'error',
] as const;
export const archiveProblemSchema = z.enum(ARCHIVE_PROBLEMS);
export type ArchiveProblem = z.infer<typeof archiveProblemSchema>;

export const ARCHIVED_DAY_STATES = [
  /** In its files only. */
  'archived',
  /** Asked for, behind others. */
  'waiting',
  'restoring',
  /** In the database too, until `until`. */
  'restored',
  /** It could not be brought back: `problem` says why. */
  'failed',
] as const;
export const archivedDayStateSchema = z.enum(ARCHIVED_DAY_STATES);
export type ArchivedDayState = z.infer<typeof archivedDayStateSchema>;

const count = z.number().int().min(0);

export const archivedDaySchema = z.object({
  day: eventDaySchema,
  /** About: two files of a day can have the same event. */
  events: count,
  /** What its files take. */
  bytes: count,
  /** What it took in the database, and will take again. */
  storedBytes: count,
  state: archivedDayStateSchema,
  /** When it leaves the database again. */
  until: utcTimestampSchema.nullable(),
  problem: archiveProblemSchema.nullable(),
});
export type ArchivedDay = z.infer<typeof archivedDaySchema>;

/** `GET /api/archive`. */
export const archiveResponseSchema = z.object({
  /** False when the server has no folder to keep files in: what leaves the database is gone. */
  enabled: z.boolean(),
  /** Why the days that should leave the database are still in it; null when nothing is wrong. */
  problem: archiveProblemSchema.nullable(),
  /** The days that have files, oldest first. */
  days: z.array(archivedDaySchema),
});
export type ArchiveResponse = z.infer<typeof archiveResponseSchema>;

const DAY_MS = 86_400_000;
const inOrder = ({ from, to }: { from?: string | undefined; to?: string | undefined }): boolean =>
  from === undefined || to === undefined || from <= to;
const NOT_IN_ORDER = { message: '`from` must not be after `to`', path: ['from'] };

/** Both days included, and either can be left out. */
export const archiveQuerySchema = z
  .object({ from: eventDaySchema.optional(), to: eventDaySchema.optional() })
  .refine(inOrder, NOT_IN_ORDER);
export type ArchiveQuery = z.infer<typeof archiveQuerySchema>;

/** `POST /api/archive/restore`: bring back the archived days from one to another, both included. */
export const restoreBodySchema = z
  .strictObject({
    from: eventDaySchema,
    to: eventDaySchema,
    /** How long they stay once they are back. */
    keepDays: z.number().int().min(1).max(MAX_RESTORE_KEEP_DAYS),
  })
  .refine(inOrder, NOT_IN_ORDER)
  .refine(({ from, to }) => (Date.parse(to) - Date.parse(from)) / DAY_MS < MAX_RESTORE_DAYS, {
    message: `must be at most ${MAX_RESTORE_DAYS} days before \`to\``,
    path: ['from'],
  });
export type RestoreBody = z.infer<typeof restoreBodySchema>;

/** `POST /api/archive/release`: they are not needed any more. */
export const releaseBodySchema = z
  .strictObject({ from: eventDaySchema, to: eventDaySchema })
  .refine(inOrder, NOT_IN_ORDER);
export type ReleaseBody = z.infer<typeof releaseBodySchema>;
