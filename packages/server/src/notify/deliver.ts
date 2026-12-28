/**
 * How each kind of destination gets a message (S34). What it says was written by others in
 * part, such as the name of a host, so each kind is told to take it as text: nothing in it is
 * a format, a mention of everybody or a link.
 */
import {
  emailCredentialsSchema,
  slackCredentialsSchema,
  teamsCredentialsSchema,
  telegramCredentialsSchema,
  webhookBodySchema,
  type DestinationKind,
  type EmailSettings,
  type TelegramSettings,
  type WebhookBody,
} from '@centinela/shared';
import { z } from 'zod';
import type { Fetch } from '../connectors/http.js';
import { withoutNames, type Content } from './content.js';
import { DeliveryFailure } from './failure.js';
import { failureOf, postMessage, postOrFail } from './http.js';
import { sendMail, type SmtpOptions } from './smtp.js';
import { markedText, shortText, splitNames, textOf, type Reader, type Text } from './text.js';
import { postSigned, storedWebhookSchema } from './webhook.js';

/** What is only written: it is sealed in the database and never shown. */
export type Credentials =
  | { kind: 'email'; settings: EmailSettings; credentials: z.infer<typeof emailCredentialsSchema> }
  | { kind: 'slack'; credentials: z.infer<typeof slackCredentialsSchema> }
  | { kind: 'teams'; credentials: z.infer<typeof teamsCredentialsSchema> }
  | {
      kind: 'telegram';
      settings: TelegramSettings;
      credentials: z.infer<typeof telegramCredentialsSchema>;
    }
  | { kind: 'webhook'; credentials: z.infer<typeof storedWebhookSchema> };

export const CREDENTIALS_SCHEMAS = {
  email: emailCredentialsSchema,
  slack: slackCredentialsSchema,
  teams: teamsCredentialsSchema,
  telegram: telegramCredentialsSchema,
  webhook: storedWebhookSchema,
} satisfies Record<DestinationKind, z.ZodType>;

export interface OutgoingMessage {
  id: string;
  content: Content;
  createdAt: Date;
  /** The destination did not take it as it is: only that there is something is said. */
  short: boolean;
}

export interface DeliverOptions {
  to: Credentials;
  message: OutgoingMessage;
  reader: Reader;
  now: Date;
  fetch: Fetch;
  /** Sends a mail; the tests put another one. */
  mail?: (options: SmtpOptions) => Promise<void>;
  signal?: AbortSignal | undefined;
}

const TELEGRAM_MAX_CHARS = 4096;
const SLACK_MAX_TITLE = 150;
const SLACK_MAX_TEXT = 3000;

/** At most `max` places, with a mark where it was cut, and never half of a letter that takes two. */
function cut(text: string, max: number): string {
  if (text.length <= max) return text;
  const kept = text.slice(0, max - 1);
  // The first half of a pair whose other half was cut away: alone it is no text, and a service
  // may refuse the message for it.
  return `${/[\ud800-\udbff]$/.test(kept) ? kept.slice(0, -1) : kept}…`;
}

/** The whole message as text, for what has no more than text. */
function plain({ title, lines, link }: Text): string {
  return [
    title,
    ...(lines.length > 0 ? ['', ...lines] : []),
    ...(link ? ['', `${link.label}: ${link.url}`] : []),
  ].join('\n');
}

/** Slack's own marks: without them there is no link, no mention and no format in a text. */
const slackText = (text: string) =>
  text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');

function slackBody({ title, lines, link }: Text): unknown {
  const plainText = (text: string) => ({ type: 'plain_text', text, emoji: false });
  return {
    // For the notification of the phone, where there are no blocks.
    text: slackText(title),
    blocks: [
      { type: 'header', text: plainText(cut(title, SLACK_MAX_TITLE)) },
      ...(lines.length > 0
        ? [{ type: 'section', text: plainText(cut(lines.join('\n'), SLACK_MAX_TEXT)) }]
        : []),
      ...(link
        ? [{ type: 'section', text: { type: 'mrkdwn', text: `<${link.url}|${link.label}>` } }]
        : []),
    ],
  };
}

/** A card for the Workflows app. `RichTextBlock` has no marks of format, as `TextBlock` does. */
function teamsBody({ title, lines, link }: Text): unknown {
  const block = (text: string, more: object = {}) => ({
    type: 'RichTextBlock',
    inlines: [{ type: 'TextRun', text, ...more }],
  });
  return {
    type: 'message',
    attachments: [
      {
        contentType: 'application/vnd.microsoft.card.adaptive',
        contentUrl: null,
        content: {
          $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
          type: 'AdaptiveCard',
          version: '1.4',
          body: [
            block(title, { weight: 'Bolder', size: 'Medium' }),
            ...lines.map((line) => block(line)),
          ],
          ...(link
            ? { actions: [{ type: 'Action.OpenUrl', title: link.label, url: link.url }] }
            : {}),
        },
      },
    ],
  };
}

/** What Telegram answers, good or bad. */
const telegramAnswerSchema = z.object({
  ok: z.boolean(),
  description: z.string().optional(),
  parameters: z.object({ retry_after: z.number().positive().optional() }).optional(),
});

async function toTelegram(
  { settings, credentials }: Extract<Credentials, { kind: 'telegram' }>,
  text: Text,
  options: DeliverOptions,
): Promise<void> {
  const { text: whole, names } = splitNames(plain(text));
  const sent = cut(whole, TELEGRAM_MAX_CHARS);
  const answer = await postMessage({
    ...options,
    url: `https://api.telegram.org/bot${credentials.token}/sendMessage`,
    // Without `parse_mode` it is text, whatever it has. Telegram still makes a link of what looks
    // like an address and a mention of `@name`, but not in what is said to be code.
    body: JSON.stringify({
      chat_id: settings.chatId,
      text: sent,
      entities: names
        .filter(({ offset }) => offset < sent.length)
        .map(({ offset, length }) => {
          return { type: 'code', offset, length: Math.min(length, sent.length - offset) };
        }),
      link_preview_options: { is_disabled: true },
    }),
  });
  if (answer.ok) return;
  let said: z.infer<typeof telegramAnswerSchema> | undefined;
  try {
    said = telegramAnswerSchema.safeParse(JSON.parse(answer.text)).data;
  } catch {
    said = undefined;
  }
  // A token that is not of any bot is a page that is not there.
  if (answer.status === 404) throw failureOf(answer, 'not_allowed');
  if (answer.status === 400 && /chat not found/i.test(said?.description ?? '')) {
    throw failureOf(answer, 'gone');
  }
  const wait = said?.parameters?.retry_after;
  throw failureOf(wait === undefined ? answer : { ...answer, retryAfterMs: wait * 1000 });
}

const WEBHOOK_TYPES = {
  alerts: 'alerts.new',
  cases: 'cases.changed',
  summary: 'summary',
  week: 'summary.week',
  test: 'test',
} as const satisfies Record<Content['kind'], WebhookBody['type']>;

/** The body of a webhook: what the message says, without words of any language. */
function webhookBody(
  { content, createdAt, short }: OutgoingMessage,
  { dashboardUrl }: Reader,
): WebhookBody {
  const { kind: _kind, ...data } = short ? withoutNames(content) : content;
  return {
    type: WEBHOOK_TYPES[content.kind],
    timestamp: createdAt.toISOString(),
    data: webhookBodySchema.shape.data.parse({
      ...data,
      ...(short && { namesLeftOut: true }),
      dashboardUrl,
    }),
  };
}

/** Takes a message to a destination, or throws a `DeliveryFailure`. */
export async function deliver(options: DeliverOptions): Promise<void> {
  const { to, message, reader, now } = options;
  const { createdAt } = message;
  const text = message.short ? shortText(reader) : textOf(message.content, reader, createdAt);
  switch (to.kind) {
    case 'email':
      return (options.mail ?? sendMail)({
        settings: to.settings,
        password: to.credentials.password,
        mail: { id: message.id, subject: `[Ámbar] ${text.title}`, text: plain(text), date: now },
        signal: options.signal,
      });
    case 'slack':
      return postOrFail({
        ...options,
        url: to.credentials.url,
        body: JSON.stringify(slackBody(text)),
      });
    case 'teams':
      return postOrFail({
        ...options,
        url: to.credentials.url,
        body: JSON.stringify(teamsBody(text)),
      });
    case 'telegram':
      return toTelegram(
        to,
        message.short ? text : markedText(message.content, reader, createdAt),
        options,
      );
    case 'webhook':
      return postSigned(to.credentials, `msg_${message.id}`, {
        ...options,
        body: JSON.stringify(webhookBody(message, reader)),
      });
    default: {
      const other: never = to;
      throw new DeliveryFailure('internal', null, Number(other));
    }
  }
}
