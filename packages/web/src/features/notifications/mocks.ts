/**
 * MSW handlers for the notifications (S34), used in tests, with VITE_USE_MOCKS=true and in the
 * demo on the web, where nothing is sent to anybody. Bodies are validated with the shared schemas
 * and refused as the server does; like the server, it never answers with a secret but the key of
 * the signatures, once.
 */
import {
  MAX_DESTINATIONS,
  destinationCreateBodySchema,
  destinationUpdateBodySchema,
  uuidParamsSchema,
  type AuditAction,
  type AuditEntry,
  type Destination,
  type DestinationConflict,
  type DestinationCreated,
  type DestinationMessages,
  type DestinationRules,
  type DestinationTest,
} from '@centinela/shared';
import { HttpResponse, http, type PathParams } from 'msw';
import { jsonBody, problem, validationProblem } from '../../mocks/respond';
import { audit, mockActor, mockSignedIn } from '../auth/mocks';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const SECRET = `whsec_${'bW9jaw'.repeat(7)}bQ==`;

const uuid = (n: number) => `01930f6e-8a4b-7c2d-9e1f-de57${n.toString(16).padStart(8, '0')}`;

const RULES: DestinationRules = {
  level: 'high',
  hours: null,
  cases: false,
  summaryAt: null,
  summaryOf: 'day',
  timeZone: 'America/Lima',
};
const NEW = {
  enabled: true,
  language: 'es',
  dashboardUrl: 'https://ambar.example.org',
  waiting: 0,
  lastSentAt: null,
  proven: false,
  failingSince: null,
  error: null,
  nextAttemptAt: null,
} as const;

type Message = DestinationMessages['items'][number];

/** Four of them: a channel, a phone, a mailbox that gets the summary, and one that fails. */
function first(now = Date.now()): { destinations: Destination[]; messages: [string, Message[]][] } {
  const at = (ago: number) => new Date(now - ago).toISOString();
  const made = { createdAt: at(30 * DAY), updatedAt: at(30 * DAY) };
  const sent = (n: number, title: string, ago: number): Message => ({
    id: uuid(n),
    title,
    createdAt: at(ago + 10_000),
    sentAt: at(ago),
  });
  const destinations: Destination[] = [
    {
      ...NEW,
      ...made,
      id: uuid(1),
      kind: 'slack',
      name: 'Security channel',
      settings: {},
      host: 'hooks.slack.com',
      rules: { ...RULES, cases: true },
      lastSentAt: at(12 * MINUTE),
      proven: true,
    },
    {
      ...NEW,
      ...made,
      id: uuid(2),
      kind: 'telegram',
      name: 'On call',
      settings: { chatId: '-1001234567890' },
      host: 'api.telegram.org',
      rules: { ...RULES, level: 'critical' },
      lastSentAt: at(9 * HOUR),
      proven: true,
    },
    {
      ...NEW,
      ...made,
      id: uuid(3),
      kind: 'email',
      name: 'IT manager',
      settings: {
        host: 'smtp.example.org',
        port: 587,
        security: 'starttls',
        username: 'ambar@example.org',
        from: 'ambar@example.org',
        to: ['it.manager@example.org'],
      },
      host: 'smtp.example.org',
      rules: { ...RULES, level: null, summaryAt: '08:00' },
      lastSentAt: at(6 * HOUR),
      proven: true,
    },
    {
      ...NEW,
      ...made,
      id: uuid(4),
      kind: 'webhook',
      name: 'Tickets',
      settings: {},
      host: 'tickets.example.org',
      rules: {
        ...RULES,
        level: 'medium',
        hours: { days: [1, 2, 3, 4, 5], from: '09:00', to: '18:00', outside: 'critical' },
      },
      waiting: 3,
      lastSentAt: at(2 * HOUR),
      proven: true,
      failingSince: at(50 * MINUTE),
      error: { code: 'failing', status: 503, at: at(4 * MINUTE) },
      nextAttemptAt: at(-16 * MINUTE),
    },
  ];
  const [channel, phone, mailbox, tickets] = destinations.map(({ id }) => id);
  return {
    destinations,
    messages: [
      [
        channel ?? '',
        [
          sent(11, 'Alerta alta en web-02', 12 * MINUTE),
          sent(12, 'admin dejó a ana.torres a cargo del caso 2', 3 * HOUR),
          sent(13, '5 alertas nuevas, 1 de ellas crítica', 9 * HOUR),
        ],
      ],
      [phone ?? '', [sent(21, 'Alerta crítica en bastion-01', 9 * HOUR)]],
      [mailbox ?? '', [sent(31, 'Las últimas 24 horas', 6 * HOUR)]],
      [
        tickets ?? '',
        [
          { ...sent(41, '2 alertas nuevas', 50 * MINUTE), sentAt: null },
          sent(42, 'Alerta media en web-01', 2 * HOUR),
        ],
      ],
    ],
  };
}

let state: { destinations: Destination[]; messages: Map<string, Message[]> } | undefined;
let unreadable = 0;
let answer: DestinationTest['error'] | undefined;
let made = 1000;

export function resetNotificationsMock(): void {
  state = undefined;
  unreadable = 0;
  answer = undefined;
  made = 1000;
}

function current() {
  if (state === undefined) {
    const { destinations, messages } = first();
    state = { destinations, messages: new Map(messages) };
  }
  return state;
}

export const mockDestinations = (): readonly Destination[] => current().destinations;

/** Tests put other destinations in their place, also some that the server cannot read. */
export function setDestinations(destinations: Destination[], cannotRead = 0): void {
  current().destinations = destinations;
  unreadable = cannotRead;
}

/** Tests make every trial fail so, or work with null. */
export function setTestAnswer(error: DestinationTest['error']): void {
  answer = error;
}

const note = (action: AuditAction, target: string, details: AuditEntry['details']) =>
  audit({ actor: mockActor(), action, target, details });

const conflict = (reason: DestinationConflict) =>
  problem(409, 'Conflict', 'The destination cannot be so', [{ path: reason, message: reason }]);

const taken = (name: string, besides?: string) =>
  current().destinations.some(
    (other) => other.id !== besides && other.name.toLowerCase() === name.toLowerCase(),
  );

function find(params: PathParams): Destination | ReturnType<typeof problem> {
  const parsed = uuidParamsSchema.safeParse(params);
  if (!parsed.success) return validationProblem(parsed.error);
  const found = current().destinations.find(({ id }) => id === parsed.data.id);
  return found ?? problem(404, 'Not Found', 'Destination not found');
}

function put(destination: Destination): void {
  const { destinations } = current();
  const others = destinations.filter(({ id }) => id !== destination.id);
  current().destinations = [...others, destination].toSorted((a, b) =>
    a.name.localeCompare(b.name),
  );
}

const hostOf = (kind: Destination['kind'], settings: object, credentials: object): string => {
  if ('host' in settings) return String(settings.host);
  if (kind === 'telegram') return 'api.telegram.org';
  return 'url' in credentials ? new URL(String(credentials.url)).host : '';
};

export function createNotificationsHandlers() {
  return [
    http.get('/api/destinations', () =>
      mockSignedIn()
        ? HttpResponse.json({ items: current().destinations, unreadable })
        : problem(401, 'Unauthorized', 'Sign in to continue'),
    ),

    http.post('/api/destinations', async ({ request }) => {
      const body = destinationCreateBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const { credentials, ...written } = body.data;
      if (current().destinations.length >= MAX_DESTINATIONS) return conflict('too-many');
      if (taken(written.name)) return conflict('name-taken');
      made += 1;
      const at = new Date().toISOString();
      const destination: Destination = {
        ...NEW,
        ...written,
        id: uuid(made),
        host: hostOf(written.kind, written.settings, credentials),
        createdAt: at,
        updatedAt: at,
      };
      put(destination);
      note('destination.create', destination.id, { kind: written.kind, name: written.name });
      const signingSecret = written.kind === 'webhook' ? SECRET : null;
      return HttpResponse.json<DestinationCreated>({ destination, signingSecret }, { status: 201 });
    }),

    http.patch('/api/destinations/:id', async ({ params, request }) => {
      const found = find(params);
      if (found instanceof HttpResponse) return found;
      const body = destinationUpdateBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const { credentials, ...written } = body.data;
      if (written.kind !== found.kind) return conflict('other-kind');
      if (written.name !== undefined && taken(written.name, found.id))
        return conflict('name-taken');
      const settings = written.settings ?? found.settings;
      const changed = {
        ...found,
        ...Object.fromEntries(Object.entries(written).filter(([, value]) => value !== undefined)),
        settings,
        host: hostOf(found.kind, settings, credentials ?? {}) || found.host,
        // It is tried again as if nothing had failed, and somewhere else it has to be proven.
        proven: found.proven && credentials === undefined && settings === found.settings,
        failingSince: null,
        error: null,
        nextAttemptAt: null,
        updatedAt: new Date().toISOString(),
      } as Destination;
      put(changed.enabled ? changed : { ...changed, waiting: 0 });
      note('destination.update', found.id, { kind: found.kind, name: changed.name });
      return HttpResponse.json<DestinationCreated>({ destination: changed, signingSecret: null });
    }),

    http.delete('/api/destinations/:id', ({ params }) => {
      const found = find(params);
      if (found instanceof HttpResponse) return found;
      current().destinations = current().destinations.filter(({ id }) => id !== found.id);
      note('destination.delete', found.id, { kind: found.kind, name: found.name });
      return new HttpResponse(null, { status: 204 });
    }),

    http.post('/api/destinations/:id/test', ({ params }) => {
      const found = find(params);
      if (found instanceof HttpResponse) return found;
      const error = answer === undefined ? found.error : answer;
      put(
        error === null
          ? { ...found, proven: true, failingSince: null, error: null, nextAttemptAt: null }
          : { ...found, failingSince: found.failingSince ?? new Date().toISOString(), error },
      );
      note('destination.test', found.id, { name: found.name, ok: error === null });
      return HttpResponse.json<DestinationTest>({ ok: error === null, error });
    }),

    http.get('/api/destinations/:id/messages', ({ params }) => {
      const found = find(params);
      if (found instanceof HttpResponse) return found;
      const items = current().messages.get(found.id) ?? [];
      return HttpResponse.json<DestinationMessages>({ items });
    }),
  ];
}
