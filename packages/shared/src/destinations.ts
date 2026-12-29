/**
 * Notifications (S34, ARCHITECTURE §7.4 and §9): the places where Ámbar tells people about new
 * alerts and cases, what it tells each one, and when.
 */
import { z } from 'zod';
import { levelSchema } from './alerts.js';
import { jsonSchema, utcTimestampSchema } from './events.js';
import { hostNameSchema } from './hosts.js';

export const DESTINATION_KINDS = ['email', 'slack', 'teams', 'telegram', 'webhook'] as const;
export const destinationKindSchema = z.enum(DESTINATION_KINDS);
export type DestinationKind = z.infer<typeof destinationKindSchema>;

export const MAX_DESTINATIONS = 20;
export const MAX_DESTINATION_NAME_LENGTH = 100;
export const MAX_RECIPIENTS = 20;

/** In which language the messages of a destination are written. */
export const messageLanguageSchema = z.enum(['en', 'es']);
export type MessageLanguage = z.infer<typeof messageLanguageSchema>;

// ---------------------------------------------------------------------------
// What is told, and when
// ---------------------------------------------------------------------------

export const timeOfDaySchema = z
  .string()
  .regex(/^(?:[01]\d|2[0-3]):[0-5]\d$/, 'a time such as 08:30');

/** A time zone that this machine knows, by its name in the IANA list. */
export const timeZoneSchema = z
  .string()
  .max(64)
  .refine((name) => {
    try {
      return new Intl.DateTimeFormat('en', { timeZone: name }).resolvedOptions().timeZone !== '';
    } catch {
      return false;
    }
  }, 'a time zone such as America/Lima');

/** The hours in which somebody works, in the time zone of the rules. */
export const workingHoursSchema = z
  .strictObject({
    /** 1 is Monday and 7 is Sunday. */
    days: z
      .array(z.int().min(1).max(7))
      .min(1)
      .transform((days) => [...new Set(days)].toSorted((a, b) => a - b)),
    from: timeOfDaySchema,
    to: timeOfDaySchema,
    /** The least level that is told outside of them; null for none. */
    outside: levelSchema.nullable(),
  })
  .refine(({ from, to }) => from < to, { message: 'has to end after it begins', path: ['to'] });
export type WorkingHours = z.infer<typeof workingHoursSchema>;

/**
 * What a destination is told. An alert that is not told outside of the working hours is told
 * when they begin, with the others of that time, if it is still new.
 */
export const destinationRulesSchema = z
  .strictObject({
    /** The least level of a new alert; null for no alert. */
    level: levelSchema.nullable(),
    /** Null when every hour is the same. */
    hours: workingHoursSchema.nullable(),
    /** When a case is opened, given to somebody, closed or opened again. */
    cases: z.boolean(),
    /** At what time it gets a summary; null for never. */
    summaryAt: timeOfDaySchema.nullable(),
    /** Of the last 24 hours, every day; or of the week that ended, on Mondays (S35). */
    summaryOf: z.enum(['day', 'week']).default('day'),
    timeZone: timeZoneSchema,
  })
  .refine(({ level, cases, summaryAt }) => level !== null || cases || summaryAt !== null, {
    message: 'say what it is told',
  });
export type DestinationRules = z.infer<typeof destinationRulesSchema>;
export type DestinationRulesInput = z.input<typeof destinationRulesSchema>;

// ---------------------------------------------------------------------------
// Each kind: what is shown of it, and what is only ever written
// ---------------------------------------------------------------------------

/** An address as mail servers take it, without a name or anything that could be a header. */
export const emailAddressSchema = z.email().max(254);

/**
 * The name or the address of the mail server. Never the address where whoever hosts the machine
 * answers, such as 169.254.169.254, however it is written.
 */
const mailHostSchema = hostNameSchema.refine((host) => {
  // A system takes one number, or hexadecimal, for an address, as a URL does: it is read as one.
  const read = URL.canParse(`http://${host}`) ? new URL(`http://${host}`).hostname : host;
  return !OF_THE_HOSTING.some((address) => address.test(read));
}, 'must not be an address of whoever hosts this machine');

export const emailSettingsSchema = z.strictObject({
  host: mailHostSchema,
  port: z.int().min(1).max(65_535),
  /** `tls` from the first byte (465), or `starttls`, which is asked for and not optional (587). */
  security: z.enum(['tls', 'starttls']),
  /** Empty for a server that does not ask who sends. */
  username: z
    .string()
    .trim()
    .max(254)
    .regex(/^[^\p{Cc}]*$/u, 'must not contain control characters'),
  from: emailAddressSchema,
  to: z
    .array(emailAddressSchema)
    .min(1)
    .max(MAX_RECIPIENTS)
    .transform((to) => [...new Set(to)]),
});
export type EmailSettings = z.infer<typeof emailSettingsSchema>;

export const telegramSettingsSchema = z.strictObject({
  /** The number of a chat, which is negative for a group, or the @name of a channel. */
  chatId: z
    .string()
    .trim()
    .regex(/^(?:-?\d{1,20}|@[A-Za-z]\w{4,31})$/, 'a number, or the @name of a channel'),
});
export type TelegramSettings = z.infer<typeof telegramSettingsSchema>;

const nothingSchema = z.strictObject({});

/** An https address whose host is one of these or under it. */
const addressOf = (hosts: readonly string[], message: string) =>
  z
    .string()
    .trim()
    .max(2048)
    .refine((text) => {
      const url = URL.canParse(text) ? new URL(text) : undefined;
      if (url === undefined || url.protocol !== 'https:') return false;
      if (url.username !== '' || url.password !== '' || url.port !== '') return false;
      return hosts.some((host) => url.hostname === host || url.hostname.endsWith(`.${host}`));
    }, message);

/** The addresses of Slack's incoming webhooks: whoever has one can write in the channel. */
export const slackCredentialsSchema = z.strictObject({
  url: addressOf(['hooks.slack.com', 'hooks.slack-gov.com'], 'https://hooks.slack.com/services/…'),
});

/** Those of a flow of the Workflows app of Teams, which took the place of its connectors. */
export const teamsCredentialsSchema = z.strictObject({
  url: addressOf(
    ['powerplatform.com', 'logic.azure.com', 'powerplatform.microsoft.us', 'logic.azure.us'],
    'https://….environment.api.powerplatform.com/…',
  ),
});

/** What @BotFather gives. */
export const telegramCredentialsSchema = z.strictObject({
  token: z
    .string()
    .trim()
    .regex(/^\d{5,16}:[A-Za-z0-9_-]{20,100}$/, '123456789:AA…'),
});

export const emailCredentialsSchema = z.strictObject({
  /** Empty when the server does not ask for one. */
  password: z.string().max(1024),
});

/** Whether an address of the internet protocol is of this machine or of a private network. */
function isPrivateHost(host: string): boolean {
  if (host === 'localhost' || host === '[::1]' || /^\[f[cd][0-9a-f]{2}:/.test(host)) return true;
  const [a = 0, b = 0] = /^\d+(?:\.\d+){3}$/.test(host) ? host.split('.').map(Number) : [];
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

/** The addresses with which a machine speaks with whoever hosts it, as `URL` writes them. */
const OF_THE_HOSTING = [
  /^169\.254\./,
  /^\[fe[89ab][0-9a-f]:/,
  // The first ones inside an address of IPv6.
  /^\[::ffff:a9fe:/,
  // The same service in AWS, which has it among the private addresses of IPv6.
  /^\[fd00:ec2::/,
];

/**
 * An address that takes a POST: `https`, or `http` for a program in this machine or in the
 * network of the house, where there are no certificates. Never one of whoever hosts it,
 * 169.254.169.254 among them.
 */
export const webhookAddressSchema = z
  .string()
  .trim()
  .max(2048)
  .refine((text) => {
    const url = URL.canParse(text) ? new URL(text) : undefined;
    if (url === undefined || url.username !== '' || url.password !== '') return false;
    const host = url.hostname;
    if (OF_THE_HOSTING.some((address) => address.test(host))) return false;
    return url.protocol === 'https:' || (url.protocol === 'http:' && isPrivateHost(host));
  }, 'https://…, or http://… in a private network');

export const webhookCredentialsSchema = z.strictObject({ url: webhookAddressSchema });

const kindOf = <K extends DestinationKind, S extends z.ZodType, C extends z.ZodType>(
  kind: K,
  settings: S,
  credentials: C,
) => ({ kind: z.literal(kind), settings, credentials });

const KINDS = {
  email: kindOf('email', emailSettingsSchema, emailCredentialsSchema),
  slack: kindOf('slack', nothingSchema, slackCredentialsSchema),
  teams: kindOf('teams', nothingSchema, teamsCredentialsSchema),
  telegram: kindOf('telegram', telegramSettingsSchema, telegramCredentialsSchema),
  webhook: kindOf('webhook', nothingSchema, webhookCredentialsSchema),
} as const;

const nameSchema = z
  .string()
  .trim()
  .min(1)
  .max(MAX_DESTINATION_NAME_LENGTH)
  .regex(/^[^\p{Cc}\p{Cf}]+$/u, 'must not contain control characters');

/** Where the links of the messages lead: the address with which people open the dashboard. */
const dashboardUrlSchema = z
  .string()
  .trim()
  .max(2048)
  .refine((text) => {
    const url = URL.canParse(text) ? new URL(text) : undefined;
    return (
      url !== undefined &&
      ['https:', 'http:'].includes(url.protocol) &&
      url.username === '' &&
      url.password === '' &&
      url.search === '' &&
      url.hash === ''
    );
  }, 'https://ambar.example.org')
  .transform((text) => new URL(text).href.replace(/(?<!\/)\/+$/, ''));

const common = {
  name: nameSchema,
  language: messageLanguageSchema,
  rules: destinationRulesSchema,
  dashboardUrl: dashboardUrlSchema.nullable(),
};

/** `POST /api/destinations`. */
export const destinationCreateBodySchema = z.discriminatedUnion('kind', [
  z.strictObject({ ...common, ...KINDS.email }),
  z.strictObject({ ...common, ...KINDS.slack }),
  z.strictObject({ ...common, ...KINDS.teams }),
  z.strictObject({ ...common, ...KINDS.telegram }),
  z.strictObject({ ...common, ...KINDS.webhook }),
]);
export type DestinationCreateBody = z.input<typeof destinationCreateBodySchema>;

const changes = {
  name: nameSchema.optional(),
  enabled: z.boolean().optional(),
  language: messageLanguageSchema.optional(),
  rules: destinationRulesSchema.optional(),
  dashboardUrl: dashboardUrlSchema.nullable().optional(),
};
const changesOf = <K extends DestinationKind>(kind: K) =>
  z.strictObject({
    ...changes,
    kind: KINDS[kind].kind,
    settings: KINDS[kind].settings.optional(),
    credentials: KINDS[kind].credentials.optional(),
  });

/**
 * `PATCH /api/destinations/:id`. `kind` is the one that it has, and says how the rest is read;
 * a destination does not become one of another kind.
 */
export const destinationUpdateBodySchema = z
  .discriminatedUnion('kind', [
    changesOf('email'),
    changesOf('slack'),
    changesOf('teams'),
    changesOf('telegram'),
    changesOf('webhook'),
  ])
  .refine(
    ({ kind: _, ...body }) => Object.values(body).some((value) => value !== undefined),
    'say what changes',
  );
export type DestinationUpdateBody = z.input<typeof destinationUpdateBodySchema>;

// ---------------------------------------------------------------------------
// How each one goes
// ---------------------------------------------------------------------------

/**
 * Why a message did not go out:
 * - `unreachable`: nobody answered, or not in time;
 * - `certificate`: the other side is not who it says;
 * - `refused`: it does not take the message as it is;
 * - `not_allowed`: it does not take the password, the token or the sender;
 * - `gone`: the address, the chat or the mailbox is not there any more;
 * - `busy`: it asks to wait;
 * - `failing`: something broke on the other side;
 * - `unreadable`: the secret cannot be read with this SESSION_SECRET.
 */
export const DELIVERY_ERRORS = [
  'unreachable',
  'certificate',
  'refused',
  'not_allowed',
  'gone',
  'busy',
  'failing',
  'unreadable',
  'internal',
] as const;
export const deliveryErrorSchema = z.object({
  code: z.enum(DELIVERY_ERRORS),
  /** The status of the answer, of HTTP or of SMTP, when there was one. */
  status: z.int().nullable(),
  at: utcTimestampSchema,
});
export type DeliveryErrorCode = (typeof DELIVERY_ERRORS)[number];
export type DeliveryError = z.infer<typeof deliveryErrorSchema>;

const shown = {
  id: z.uuid(),
  name: z.string().min(1),
  enabled: z.boolean(),
  language: messageLanguageSchema,
  rules: destinationRulesSchema,
  dashboardUrl: z.string().nullable(),
  /** The host that gets the messages: all that is shown of an address that is a secret. */
  host: z.string(),
  /** What is still to be told, also what waits for the working hours. */
  waiting: z.int().nonnegative(),
  lastSentAt: utcTimestampSchema.nullable(),
  /** Whether it took a message or a test since somebody wrote where it is and how to get in (S54). */
  proven: z.boolean(),
  /** Since when nothing goes out, and why; null when the last message or test did. */
  failingSince: utcTimestampSchema.nullable(),
  error: deliveryErrorSchema.nullable(),
  /** When it is tried again. */
  nextAttemptAt: utcTimestampSchema.nullable(),
  createdAt: utcTimestampSchema,
  updatedAt: utcTimestampSchema,
};

export const destinationSchema = z.discriminatedUnion('kind', [
  z.object({ ...shown, kind: KINDS.email.kind, settings: emailSettingsSchema }),
  z.object({ ...shown, kind: KINDS.slack.kind, settings: nothingSchema }),
  z.object({ ...shown, kind: KINDS.teams.kind, settings: nothingSchema }),
  z.object({ ...shown, kind: KINDS.telegram.kind, settings: telegramSettingsSchema }),
  z.object({ ...shown, kind: KINDS.webhook.kind, settings: nothingSchema }),
]);
export type Destination = z.infer<typeof destinationSchema>;

export const destinationListSchema = z.object({
  items: z.array(destinationSchema),
  /** How many another version wrote that this one cannot read: they are told nothing. */
  unreadable: z.int().nonnegative(),
});
export type DestinationList = z.infer<typeof destinationListSchema>;

/**
 * What adding or changing one answers. The key that signs the messages of a webhook is made by
 * the server and shown once: null when it was not made now.
 */
export const destinationCreatedSchema = z.object({
  destination: destinationSchema,
  signingSecret: z.string().startsWith('whsec_').nullable(),
});
export type DestinationCreated = z.infer<typeof destinationCreatedSchema>;

/** `POST /api/destinations/:id/test`: whether a message of trial went out. */
export const destinationTestSchema = z.object({
  ok: z.boolean(),
  error: deliveryErrorSchema.nullable(),
});
export type DestinationTest = z.infer<typeof destinationTestSchema>;

/** `GET /api/destinations/:id/messages`: the last ones, the newest first. */
export const destinationMessagesSchema = z.object({
  items: z.array(
    z.object({
      id: z.uuid(),
      /** Its first line, in the language of the destination. */
      title: z.string(),
      createdAt: utcTimestampSchema,
      /** Null while it has not gone out. */
      sentAt: utcTimestampSchema.nullable(),
    }),
  ),
});
export type DestinationMessages = z.infer<typeof destinationMessagesSchema>;

/** Why a destination cannot be added or changed so, in the `path` of the errors of a `409`. */
export const DESTINATION_CONFLICTS = ['name-taken', 'too-many', 'other-kind'] as const;
export type DestinationConflict = (typeof DESTINATION_CONFLICTS)[number];

// ---------------------------------------------------------------------------
// What a webhook gets
// ---------------------------------------------------------------------------

/**
 * The body of a webhook, in the shape that the Standard Webhooks specification recommends.
 * The three headers of that specification say its id, its time and its signature.
 */
export const webhookBodySchema = z.object({
  type: z.enum(['alerts.new', 'cases.changed', 'summary', 'summary.week', 'test']),
  timestamp: utcTimestampSchema,
  /** What each type says; the messages of a chat say the same in words. */
  data: z.record(z.string(), jsonSchema),
});
export type WebhookBody = z.infer<typeof webhookBodySchema>;
