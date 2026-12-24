/**
 * Hunts (S21, ARCHITECTURE §5.7 and §9): a rule over the events that are stored, for what
 * happened before the rule was there or while it was off. Each rule keeps its last one.
 */
import { z } from 'zod';
import { bucketSchema, utcOffsetSchema } from './api.js';
import { normalizedEventSchema, utcTimestampSchema } from './events.js';

/** `stopped`: somebody stopped it, or the server did when it closed. */
export const HUNT_STATES = ['running', 'done', 'stopped', 'failed'] as const;
export const huntStateSchema = z.enum(HUNT_STATES);
export type HuntState = z.infer<typeof huntStateSchema>;

/** The longest period, a little more than a year. */
export const MAX_HUNT_DAYS = 400;
/** The matches that are kept one by one: the newest. All of them are counted. */
export const MAX_HUNT_FOUND = 50;

const isoParam = z.iso.datetime({ offset: true });

export const huntBodySchema = z
  .strictObject({ from: isoParam, to: isoParam, utcOffset: utcOffsetSchema.default(0) })
  .refine(({ from, to }) => Date.parse(from) <= Date.parse(to), {
    message: '`from` must not be after `to`',
    path: ['from'],
  })
  .refine(({ from, to }) => Date.parse(to) - Date.parse(from) <= MAX_HUNT_DAYS * 86_400_000, {
    message: `at most ${MAX_HUNT_DAYS} days`,
    path: ['from'],
  });
export type HuntBody = z.infer<typeof huntBodySchema>;

const count = z.number().int().min(0);

/** One match: an event or, for a correlation, the events that fulfil it. */
export const huntMatchSchema = z.object({
  /** When it happened; for a correlation, its last event or the end of the silence after it. */
  t: utcTimestampSchema,
  /** When the last event happened, for a rule that waits for a silence; null for the others. */
  silentSince: utcTimestampSchema.nullable(),
  /** How many events it is, and the last one; null when that one is not stored any more. */
  events: count,
  event: normalizedEventSchema.nullable(),
});
export type HuntMatch = z.infer<typeof huntMatchSchema>;

export const huntSchema = z.object({
  /** The period it looks at. */
  from: utcTimestampSchema,
  to: utcTimestampSchema,
  state: huntStateSchema,
  /** Everything before this is looked at. */
  doneTo: utcTimestampSchema,
  /** The events that could match, which were given to the rule. */
  events: count,
  matches: count,
  /** The alerts they would be if nobody closed any: one lasts until it is not seen for a while. */
  alerts: count,
  /** Matches that are not among those because an exception leaves them out (S26). */
  leftOut: count,
  /** When the first match happened, and the last one. */
  firstMatch: utcTimestampSchema.nullable(),
  lastMatch: utcTimestampSchema.nullable(),
  /**
   * Matches over time: by hours when the period is short and by days when it is long, those of
   * whoever asked for it. Steps with none are left out.
   */
  bucket: bucketSchema,
  utcOffset: utcOffsetSchema,
  overTime: z.array(z.object({ t: utcTimestampSchema, count })),
  /** The newest first. */
  found: z.array(huntMatchSchema).max(MAX_HUNT_FOUND),
  startedBy: z.string(),
  startedAt: utcTimestampSchema,
  endedAt: utcTimestampSchema.nullable(),
});
export type Hunt = z.infer<typeof huntSchema>;

/** `GET /api/rules/:id/hunt`: null when the rule has had none. */
export const huntResponseSchema = z.object({ hunt: huntSchema.nullable() });
export type HuntResponse = z.infer<typeof huntResponseSchema>;
