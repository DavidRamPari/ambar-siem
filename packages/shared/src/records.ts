/**
 * Whether the audit log and the history of the cases are as Ámbar wrote them (S41, ARCHITECTURE
 * §8.19). Each entry is sealed when it is written, with a key that is not in the database, so what
 * somebody changes there by hand shows.
 */
import { z } from 'zod';
import { storedAuditActionSchema } from './auth.js';
import { utcTimestampSchema } from './events.js';

const count = z.int().nonnegative();

/** Findings that are said one by one. */
export const MAX_RECORD_FINDINGS = 20;

/** An entry as it is now, which may not be what it was. */
export const recordEntrySchema = z.object({
  /** Null when what is there cannot be read as a time. */
  at: utcTimestampSchema.nullable(),
  by: z.string().nullable(),
  /** One of the audit log has its action; null for one of the history of a case. */
  action: storedAuditActionSchema.nullable(),
  /** The case, for one of its history. */
  case: z.uuid().nullable(),
});
export type RecordEntry = z.infer<typeof recordEntrySchema>;

export const recordFindingSchema = z.discriminatedUnion('what', [
  /** It does not say what it said when it was written. */
  z.object({ what: z.literal('changed'), entry: recordEntrySchema }),
  /**
   * The entry before it is missing with its seal, which the seal of this one was made with: nobody
   * can say whether it is as it was written.
   */
  z.object({ what: z.literal('unchecked'), entry: recordEntrySchema }),
  /** Entries that are not there any more. */
  z.object({
    what: z.literal('missing'),
    entries: z.int().positive(),
    /** When the first of them was written, or the last one before them that is there. */
    at: utcTimestampSchema.nullable(),
  }),
  /** Ámbar did not write it, or did while it was not sealing. */
  z.object({ what: z.literal('added'), entry: recordEntrySchema }),
  /** The last entries are not there any more, or are others. */
  z.object({
    what: z.literal('cut'),
    /** When the last one that is known to have been there was written. */
    at: utcTimestampSchema,
  }),
]);
export type RecordFinding = z.infer<typeof recordFindingSchema>;

/** `GET /api/audit/check`, and `POST` to look again now. */
export const recordCheckSchema = z.object({
  /** When it was looked at; null before the first time. */
  at: utcTimestampSchema.nullable(),
  /** Entries that are sealed. */
  entries: count,
  /** When the first one was sealed; what was written before is as it was then. */
  since: utcTimestampSchema.nullable(),
  /** What is not as Ámbar wrote it and nobody took note of, the oldest first. */
  found: z.array(recordFindingSchema).max(MAX_RECORD_FINDINGS),
  /** How many there are, of which `found` has the first ones. */
  total: count,
  /**
   * The first ones do not fit and all of the others do: either `SESSION_SECRET` is another one
   * since then, or somebody changed all of them.
   */
  otherSecret: z.boolean(),
});
export type RecordCheck = z.infer<typeof recordCheckSchema>;

export const MAX_ACCEPT_REASON_LENGTH = 500;

/** `POST /api/audit/accept`: what was found is known, and why it is so. */
export const recordAcceptBodySchema = z.strictObject({
  reason: z.string().trim().min(1).max(MAX_ACCEPT_REASON_LENGTH),
});
export type RecordAcceptBody = z.infer<typeof recordAcceptBodySchema>;
