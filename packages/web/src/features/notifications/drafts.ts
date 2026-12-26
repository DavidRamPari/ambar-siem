/** What somebody writes of a destination (S34), and what of it can be sent to the server. */
import {
  LEVELS,
  destinationCreateBodySchema,
  destinationUpdateBodySchema,
  type Destination,
  type DestinationCreateBody,
  type DestinationKind,
  type DestinationUpdateBody,
  type Level,
  type MessageLanguage,
} from '@centinela/shared';
import type { z } from 'zod';
import { ownTimeZone } from '../../lib/time-zone';

/** Everything as it is in the form; each kind uses its own part. */
export interface Draft {
  name: string;
  language: MessageLanguage;
  dashboardUrl: string;
  // Email
  host: string;
  port: string;
  security: 'tls' | 'starttls';
  username: string;
  password: string;
  from: string;
  to: string;
  // Slack, Teams and webhook
  url: string;
  // Telegram
  token: string;
  chatId: string;
  // What it is told
  level: Level | 'none';
  cases: boolean;
  summary: 'none' | 'day' | 'week';
  summaryAt: string;
  // When
  working: boolean;
  days: number[];
  begins: string;
  ends: string;
  outside: Level | 'none';
  timeZone: string;
}

/** What can be wrong in a draft, in the order in which it is written. */
const FIELDS = [
  'name',
  'host',
  'port',
  'username',
  'password',
  'from',
  'to',
  'url',
  'token',
  'chatId',
  'told',
  'summaryAt',
  'days',
  'hours',
  'timeZone',
  'dashboardUrl',
] as const;
export type Field = (typeof FIELDS)[number];

const WEEK_DAYS = [1, 2, 3, 4, 5];

export const emptyDraft = (language: MessageLanguage): Draft => ({
  name: '',
  language,
  // The address with which this page was opened is the one that the others use.
  dashboardUrl: window.location.origin,
  host: '',
  port: '587',
  security: 'starttls',
  username: '',
  password: '',
  from: '',
  to: '',
  url: '',
  token: '',
  chatId: '',
  level: 'high',
  cases: true,
  summary: 'none',
  summaryAt: '08:00',
  working: false,
  days: WEEK_DAYS,
  begins: '09:00',
  ends: '18:00',
  outside: 'critical',
  timeZone: ownTimeZone(),
});

/** One that there is, whose secrets are not known here. */
export function draftOf(destination: Destination): Draft {
  const { name, language, dashboardUrl, rules, kind, settings } = destination;
  const { level, cases, summaryAt, summaryOf, hours, timeZone } = rules;
  const empty = emptyDraft(language);
  return {
    ...empty,
    name,
    dashboardUrl: dashboardUrl ?? '',
    ...(kind === 'email' && {
      ...settings,
      port: String(settings.port),
      to: settings.to.join('\n'),
    }),
    ...(kind === 'telegram' && settings),
    level: level ?? 'none',
    cases,
    summary: summaryAt === null ? 'none' : summaryOf,
    summaryAt: summaryAt ?? empty.summaryAt,
    working: hours !== null,
    ...(hours !== null && {
      days: hours.days,
      begins: hours.from,
      ends: hours.to,
      outside: hours.outside ?? 'none',
    }),
    timeZone,
  };
}

const levelOf = (level: Level | 'none') => (level === 'none' ? null : level);

/** The levels that a destination is told, the highest first. */
export const levelsFrom = (level: Level | 'none'): Level[] =>
  level === 'none' ? [] : LEVELS.slice(LEVELS.indexOf(level)).toReversed();

/** The alerts that do not wait for the working hours: never some that it is not told. */
export const outsideOf = ({ level, outside }: Pick<Draft, 'level' | 'outside'>): Level | 'none' =>
  outside === 'none' || levelsFrom(level).includes(outside) ? outside : level;

function rulesOf(draft: Draft) {
  const { level, cases, summary, summaryAt, working, days, begins, ends, timeZone } = draft;
  return {
    level: levelOf(level),
    cases,
    summaryAt: summary === 'none' ? null : summaryAt,
    ...(summary !== 'none' && { summaryOf: summary }),
    hours: working ? { days, from: begins, to: ends, outside: levelOf(outsideOf(draft)) } : null,
    timeZone,
  };
}

function settingsOf(kind: DestinationKind, draft: Draft) {
  if (kind === 'telegram') return { chatId: draft.chatId };
  if (kind !== 'email') return {};
  const { host, port, security, username, from, to } = draft;
  const addresses = to.split(/[\s,;]+/).filter((address) => address !== '');
  return { host, port: Number(port), security, username, from: from.trim(), to: addresses };
}

/** What can be used to send, or undefined when nothing was written. */
function credentialsOf(kind: DestinationKind, { url, token, password }: Draft) {
  if (kind === 'email') return password === '' ? undefined : { password };
  if (kind === 'telegram') return token.trim() === '' ? undefined : { token };
  return url.trim() === '' ? undefined : { url };
}

const SECRET_OF: Readonly<Record<DestinationKind, Field>> = {
  email: 'password',
  slack: 'url',
  teams: 'url',
  telegram: 'token',
  webhook: 'url',
};

/** The field that a schema speaks of. */
function fieldOf([first, second, third]: readonly PropertyKey[]): Field {
  let name = first;
  if (first === 'settings' || first === 'credentials') name = second;
  else if (first === 'rules' && second === 'hours') name = third === 'days' ? 'days' : 'hours';
  else if (first === 'rules') name = second;
  return FIELDS.find((field) => field === name) ?? 'told';
}

/** What can be sent, or the first field that has to be put right. */
export type Read<T> = { body: T; invalid?: undefined } | { body?: undefined; invalid: Field };

function read<T>(
  schema: z.ZodType<unknown, T>,
  value: unknown,
  missing: readonly Field[],
): Read<T> {
  const parsed = schema.safeParse(value);
  const wrong = parsed.success ? [] : parsed.error.issues.map(({ path }) => fieldOf(path));
  const invalid = FIELDS.find((field) => wrong.includes(field) || missing.includes(field));
  return invalid === undefined ? { body: value as T } : { invalid };
}

const common = (kind: DestinationKind, draft: Draft) => ({
  kind,
  name: draft.name,
  language: draft.language,
  rules: rulesOf(draft),
  dashboardUrl: draft.dashboardUrl.trim() === '' ? null : draft.dashboardUrl,
  settings: settingsOf(kind, draft),
});

/** What a new one is made with. */
export function newBodyOf(kind: DestinationKind, draft: Draft): Read<DestinationCreateBody> {
  const written = credentialsOf(kind, draft);
  // Only a mail server may let somebody send without saying who they are.
  const needed = written === undefined && (kind !== 'email' || draft.username.trim() !== '');
  return read<DestinationCreateBody>(
    destinationCreateBodySchema,
    { ...common(kind, draft), credentials: written ?? { password: '' } },
    needed ? [SECRET_OF[kind]] : [],
  );
}

/**
 * The same for one that there is: when no secret is written, it keeps the one that it has. The
 * password of a mail server is the exception when the server is another one than `before`: it
 * was written for that one and the server does not take it to another, so it is asked for again,
 * and a server that asks for no user gets none.
 */
export function changesOf(
  kind: DestinationKind,
  draft: Draft,
  before?: Destination,
): Read<DestinationUpdateBody> {
  const written = credentialsOf(kind, draft);
  const sameHost = (host: string) => host.toLowerCase() === draft.host.trim().toLowerCase();
  const moved =
    written === undefined && before?.kind === 'email' && !sameHost(before.settings.host);
  const forgotten = moved && draft.username.trim() === '';
  const credentials = forgotten ? { password: '' } : written;
  return read<DestinationUpdateBody>(
    destinationUpdateBodySchema,
    { ...common(kind, draft), ...(credentials && { credentials }) },
    moved && !forgotten ? ['password'] : [],
  );
}
