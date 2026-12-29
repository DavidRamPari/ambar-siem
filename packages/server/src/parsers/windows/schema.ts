/**
 * The four JSON shapes a Windows event may take (ARCHITECTURE §4.4), validated with zod:
 *
 * - nested, as Windows event exports and SigmaHQ's regression samples write it:
 *   `{"Event": {"System": {"Provider": {"#attributes": {"Name": "..."}}, "EventID": 4625,
 *   "Channel": "Security", "Computer": "...", "TimeCreated": {"#attributes":
 *   {"SystemTime": "..."}}}, "EventData": {...}}}`, with `UserData` instead of
 *   `EventData` for some events;
 * - flat: `{"EventID": 1, "Computer": "...", "Channel": "...", "UtcTime": "...", ...}`;
 * - Winlogbeat's: `{"@timestamp": "...", "winlog": {"event_id": "4625", "channel":
 *   "Security", "provider_name": "...", "computer_name": "...", "event_data": {...}}}`;
 * - Fluent Bit's (its `winevtlog` input): flat like the second, with the event data in
 *   `EventData` (`event_data_as_map`) or, without names, in `StringInserts`:
 *   `{"ProviderName": "...", "ProviderGuid": "{...}", "EventID": 4625, "Keywords":
 *   "0x8010000000000000", "TimeCreated": "2026-10-21 09:03:12 -0500", "EventRecordID":
 *   1234, "Channel": "Security", "Computer": "...", "UserID": "...", "Message": "...",
 *   "EventData": {...}}`.
 *
 * Only the envelope is typed; event data stays a record of unknown values and is turned
 * into fields in `fields.ts`. zod's records drop `__proto__` keys, so attacker-chosen
 * keys cannot reach an object's prototype.
 */
import { z } from 'zod';

const MAX_EVENT_ID = 65_535;

/**
 * `1`, `"1"` or, in some XML-to-JSON converters, `{"#text": "1", "#attributes": {...}}`.
 */
const eventIdValueSchema = z.union([
  z.number().int().min(0).max(MAX_EVENT_ID),
  z
    .string()
    .regex(/^\d{1,5}$/)
    .transform(Number)
    .pipe(z.number().max(MAX_EVENT_ID)),
]);
export const eventIdSchema = z.union([
  eventIdValueSchema,
  z.object({ '#text': eventIdValueSchema }).transform((value) => value['#text']),
]);

export const dataSchema = z.record(z.string(), z.unknown());
export type EventDataRecord = z.infer<typeof dataSchema>;

/** `2` is an error. A number in most exports and a text in some; anything else says nothing. */
const levelSchema = z
  .union([
    z.number().int().min(0).max(255),
    z
      .string()
      .regex(/^\d{1,3}$/)
      .transform(Number),
  ])
  .optional()
  .catch(undefined);

const attributesOf = <T extends z.ZodType>(attributes: T) =>
  z.object({ '#attributes': attributes.optional() }).nullish();

/**
 * An element with nothing in it is `null` for whoever reads a log, the reader of the upload page
 * among them. A trace of ETW that was saved as a log has its channel so, and such an event is one
 * that says less, not a line that is no event (review of 0.4.4, R02). Anything else that is not a
 * text says nothing either: what an event is not is told by its event ID, its data and its time.
 */
const text = z.string().nullish().catch(undefined);

/**
 * The keywords of an event: `0x8010000000000000`, or the same as a number with a sign, which is how
 * NXLog writes it (`-9218868437227405312`). Until the review of 0.4.4 a number there refused the
 * whole record, with a reason that named its event ID (R03).
 */
const keywordsSchema = z.union([
  z.string(),
  // Not `int()`, which takes only what a number of JavaScript has to the unit, and a mask does not
  // fit in that: the bits that say how an audit ended are among the ones that it does keep.
  z
    .number()
    .refine(Number.isInteger)
    .transform((mask) => `0x${BigInt.asUintN(64, BigInt(mask)).toString(16)}`),
]);
const keywords = keywordsSchema.nullish().catch(undefined);

export const nestedEventSchema = z.object({
  Event: z.object({
    System: z.object({
      Provider: attributesOf(z.object({ Name: z.string().optional() })),
      EventID: eventIdSchema,
      Channel: text,
      Computer: text,
      Level: levelSchema,
      /** A bit mask in hexadecimal: `0x8010000000000000` is an audit failure. */
      Keywords: keywords,
      TimeCreated: attributesOf(z.object({ SystemTime: z.string().optional() })),
    }),
    // Events without data carry `null` or an empty element in some exports.
    EventData: dataSchema.nullish(),
    UserData: dataSchema.nullish(),
  }),
});
export type NestedEvent = z.infer<typeof nestedEventSchema>;

/** The flat shape's envelope; every key of the object (these included) is event data. */
export const flatEnvelopeSchema = z.object({
  EventID: eventIdSchema,
  Computer: text,
  TimeCreated: text,
  ProviderName: text,
  Channel: text,
  Level: levelSchema,
  Keywords: keywords,
});
export type FlatEnvelope = z.infer<typeof flatEnvelopeSchema>;

/**
 * Winlogbeat's event (`winlog.*`, ECS `@timestamp`). Winlogbeat 7 writes `event_id` as a
 * number, 8 as a string; `keywords` are names (`Audit Failure`), not the bit mask.
 */
export const winlogbeatEventSchema = z.object({
  '@timestamp': z.string().optional(),
  /** The name of the level, in small letters. A level of 0 is `information` too. */
  log: z
    .object({ level: z.string().optional().catch(undefined) })
    .optional()
    .catch(undefined),
  winlog: z.object({
    event_id: eventIdSchema,
    channel: text,
    provider_name: text,
    computer_name: text,
    keywords: z.array(z.string()).nullish().catch(undefined),
    time_created: text,
    event_data: dataSchema.nullish(),
    user_data: dataSchema.nullish(),
  }),
});
export type WinlogbeatEvent = z.infer<typeof winlogbeatEventSchema>;

/**
 * Fluent Bit's record (`winevtlog`): the flat envelope plus `EventData`, a map of the
 * event's named data (`event_data_as_map`), or `StringInserts`, the same values without
 * their names. `TimeCreated` is local time with its offset, to the second.
 */
export const fluentBitEventSchema = flatEnvelopeSchema.extend({
  /** `0x` text, or the integer 0 that `pack.c` writes when the event has no keywords. */
  Keywords: z
    .union([z.literal(0).transform(() => undefined), keywordsSchema])
    .nullish()
    .catch(undefined),
  EventData: dataSchema.nullish(),
  StringInserts: z.array(z.unknown()).nullish(),
});
export type FluentBitEvent = z.infer<typeof fluentBitEventSchema>;

/**
 * Whether a flat record came from Fluent Bit: its envelope always carries `ProviderGuid`
 * and `EventRecordID`, and its data is nested under `EventData` or `StringInserts`
 * instead of beside the envelope.
 */
export function isFluentBitRecord(value: Readonly<Record<string, unknown>>): boolean {
  return (
    Object.hasOwn(value, 'EventData') ||
    Object.hasOwn(value, 'StringInserts') ||
    (Object.hasOwn(value, 'ProviderGuid') && Object.hasOwn(value, 'EventRecordID'))
  );
}
