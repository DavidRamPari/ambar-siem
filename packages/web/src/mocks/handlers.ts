/**
 * MSW handlers used in tests and when VITE_USE_MOCKS=true. They validate requests with the
 * shared schemas, exactly like the server, so the UI cannot rely on a lenient mock: invalid
 * input gets the same `400` problem+json the real API returns.
 */
import {
  alertBulkBodySchema,
  alertHistogramQuerySchema,
  alertPatchBodySchema,
  alertsQuerySchema,
  attackQuerySchema,
  uploadQuerySchema,
  inShortQuerySchema,
  playbookQuerySchema,
  ruleIdParamsSchema,
  rulePatchBodySchema,
  rulesQuerySchema,
  statsOverviewQuerySchema,
  uuidParamsSchema,
  type HealthResponse,
  type RecognizedLog,
  type SourceType,
  type InShortResponse,
  type UploadSummary,
} from '@centinela/shared';
import { http, HttpResponse } from 'msw';
import { createArchiveHandlers, resetArchiveMock } from '../features/archive/mocks';
import { MOCK_COVERAGE, mockWaits } from '../features/attack/mocks';
import { mockRoles } from '../features/auth/account-mocks';
import { createAuthHandlers, resetAuthMock } from '../features/auth/mocks';
import { createCasesHandlers, resetCasesMock } from '../features/cases/mocks';
import { createConnectorsHandlers, resetConnectorsMock } from '../features/connectors/mocks';
import { createEntitiesHandlers, resetEntitiesMock } from '../features/entities/mocks';
import { createEventsHandlers, resetEventsMock } from '../features/events/mocks';
import { createHealthHandlers, resetHealthMock } from '../features/health/mocks';
import { createHostsHandlers, resetHostsMock } from '../features/hosts/mocks';
import { createExceptionsHandlers, resetExceptionsMock } from '../features/exceptions/mocks';
import {
  createOwnRulesHandlers,
  mockOwnInfo,
  resetOwnRulesMock,
} from '../features/rules/editor/mocks';
import { createHuntHandlers, resetHuntsMock } from '../features/rules/hunt-mocks';
import {
  createNotificationsHandlers,
  resetNotificationsMock,
} from '../features/notifications/mocks';
import { createReportsHandlers } from '../features/reports/mocks';
import { createResponseHandlers, resetActionsMock } from '../features/response/mocks';
import { createThreatsHandlers, resetThreatsMock } from '../features/threats/mocks';
import { mockPlaybook } from '../features/alerts/playbook/mock';
import { withStatus } from '../api/optimistic';
import { createMockDb, type MockDb } from './fixtures/build';
import { jsonBody, problem, queryObject, validationProblem } from './respond';
import {
  alertDetail,
  alertHistogram,
  attackMatrix,
  listAlerts,
  listRules,
  overviewStats,
} from './queries';

export const MAX_UPLOAD_BYTES = 5 * 1024 * 1024;

/** What a line of some logs looks like, for the mock to say which one a file is (S72). */
const LOOKS: ReadonlyArray<readonly [SourceType, RegExp]> = [
  ['sysmon', /^\{.*Microsoft-Windows-Sysmon/],
  ['windows_event', /^\{.*"(EventID|event_id)"/],
  ['m365_audit', /^\{.*"Workload"/],
  ['journald', /^\{.*"__REALTIME_TIMESTAMP"/],
  ['nginx_access', /^\S+ \S+ \S+ \[[^\]]+\] "/],
  ['syslog', /^<\d+>/],
  ['linux_auth', /^(\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} [ \d]\d [\d:]{8}) \S+ [^:]+: /],
];

/** When the lines that carry a whole date were. */
function periodOf(lines: readonly string[]): UploadSummary['period'] {
  const times = lines
    .map((line) => Date.parse(/\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-]\d\d:\d\d)/.exec(line)?.[0] ?? ''))
    .filter((time) => !Number.isNaN(time))
    .sort((a, b) => a - b);
  const [first, last] = [times[0], times.at(-1)];
  return first === undefined || last === undefined
    ? null
    : { from: new Date(first).toISOString(), to: new Date(last).toISOString() };
}

export function mockRecognize(text: string): RecognizedLog {
  const lines = text.split('\n').filter((line) => line.trim() !== '');
  const [source] =
    LOOKS.find(([, look]) => 2 * lines.filter((line) => look.test(line)).length > lines.length) ??
    [];
  return source === undefined
    ? { source: null, lines: lines.length, read: 0, from: null }
    : {
        source,
        lines: lines.length,
        read: lines.length,
        from: periodOf(lines)?.from ?? null,
      };
}

/** Mock "parser": counts lines that look like the chosen source, rejects the rest. */
export function mockIngest(source: string, text: string): UploadSummary {
  const started = performance.now();
  const lines = text.split('\n');
  const looksValid =
    source === 'linux_auth'
      ? (line: string) => /^\S+\s+\S+\s+\S+[^:]*:/.test(line)
      : source === 'sysmon' ||
          source === 'windows_event' ||
          source === 'journald' ||
          source === 'm365_audit'
        ? (line: string) => line.trimStart().startsWith('{')
        : source === 'syslog' || source === 'fortigate'
          ? (line: string) => /^\s*[<{]/.test(line)
          : source === 'mikrotik'
            ? (line: string) => line.trim() !== ''
            : source === 'sysmon_linux'
              ? (line: string) => line.includes('<Event>')
              : (line: string) => /^\S+ \S+ \S+ \[[^\]]+\] "/.test(line);
  const taken: string[] = [];
  let rejected = 0;
  const rejections: UploadSummary['rejections'] = [];
  lines.forEach((raw, index) => {
    const line = raw.replace(/\r$/, '');
    if (line.trim() === '') return;
    if (looksValid(line)) {
      taken.push(line);
    } else {
      rejected += 1;
      if (rejections.length < 20) {
        rejections.push({
          line: index + 1,
          reason: source === 'linux_auth' ? 'not a syslog line' : 'not an access log line',
        });
      }
    }
  });
  return {
    accepted: taken.length,
    rejected,
    rejections,
    alertsCreated: 0,
    alertsUpdated: 0,
    durationMs: Math.round((performance.now() - started) * 100) / 100,
    pending: 0,
    late: 0,
    period: periodOf(taken),
    repeated: 0,
    began: null,
  };
}

export function createHandlers(getDb: () => MockDb) {
  return [
    mockRoles,
    ...createAuthHandlers(),
    ...createCasesHandlers(getDb),
    ...createReportsHandlers(getDb),
    ...createResponseHandlers(getDb),
    ...createHostsHandlers(),
    ...createHealthHandlers(getDb),
    ...createEntitiesHandlers(getDb),
    // Before the rule of an id: `new` is not one.
    ...createOwnRulesHandlers(getDb),
    ...createHuntHandlers(getDb),
    ...createExceptionsHandlers(getDb),
    ...createArchiveHandlers(),
    ...createConnectorsHandlers(),
    ...createNotificationsHandlers(),

    http.get('/api/health', () =>
      HttpResponse.json<HealthResponse>({ status: 'ok', db: 'ok', version: '0.1.0-mock' }),
    ),

    // What a list found is asked of the events, and only it knows.
    ...createThreatsHandlers(),
    ...createEventsHandlers(getDb),

    http.get('/api/alerts', ({ request }) => {
      const query = alertsQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      return HttpResponse.json(listAlerts(getDb(), query.data));
    }),

    // Before the one of an id.
    http.get('/api/alerts/histogram', ({ request }) => {
      const query = alertHistogramQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      return HttpResponse.json(alertHistogram(getDb(), query.data));
    }),

    http.post('/api/alerts/bulk', async ({ request }) => {
      const body = alertBulkBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const now = new Date().toISOString();
      let updated = 0;
      for (const alert of getDb().alerts) {
        if (!body.data.ids.includes(alert.id)) continue;
        Object.assign(alert, withStatus(alert, body.data), { updatedAt: now });
        updated += 1;
      }
      return HttpResponse.json({ updated });
    }),

    http.get('/api/alerts/:id', ({ params }) => {
      const parsed = uuidParamsSchema.safeParse(params);
      if (!parsed.success) return validationProblem(parsed.error);
      const detail = alertDetail(getDb(), parsed.data.id);
      return detail ? HttpResponse.json(detail) : problem(404, 'Not Found', 'No such alert.');
    }),

    http.patch('/api/alerts/:id', async ({ params, request }) => {
      const parsed = uuidParamsSchema.safeParse(params);
      if (!parsed.success) return validationProblem(parsed.error);
      const body = alertPatchBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const alert = getDb().alerts.find((a) => a.id === parsed.data.id);
      if (!alert) return problem(404, 'Not Found', 'No such alert.');
      Object.assign(alert, withStatus(alert, body.data), { updatedAt: new Date().toISOString() });
      if (body.data.note !== undefined) alert.note = body.data.note;
      return HttpResponse.json(alert);
    }),

    http.get('/api/rules', ({ request }) => {
      const query = rulesQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      return HttpResponse.json(listRules(getDb(), query.data));
    }),

    http.get('/api/rules/:id', ({ params }) => {
      const parsed = ruleIdParamsSchema.safeParse(params);
      if (!parsed.success) return validationProblem(parsed.error);
      const db = getDb();
      const rule = db.rules.find((r) => r.id === parsed.data.id);
      if (!rule) return problem(404, 'Not Found', 'No such rule.');
      return HttpResponse.json({
        rule,
        source: db.ruleSources.get(rule.id) ?? '',
        waiting: mockWaits(rule),
        own: mockOwnInfo(rule.id),
      });
    }),

    http.get('/api/rules/:id/playbook', ({ params, request }) => {
      const parsed = ruleIdParamsSchema.safeParse(params);
      if (!parsed.success) return validationProblem(parsed.error);
      const query = playbookQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      const rule = getDb().rules.find((r) => r.id === parsed.data.id);
      if (!rule) return problem(404, 'Not Found', 'Rule not found');
      const playbook = mockPlaybook(rule, query.data.lang);
      return playbook
        ? HttpResponse.json(playbook)
        : problem(404, 'Not Found', 'No playbook for this rule');
    }),

    http.get('/api/playbooks/in-short', ({ request }) => {
      const query = inShortQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      const items = query.data.rules.flatMap((ruleId) => {
        const rule = getDb().rules.find(({ id }) => id === ruleId);
        const playbook = rule && mockPlaybook(rule, query.data.lang);
        // Its first sentence, as the server gives it. The titles of the mock have no full stop.
        return playbook ? [{ ruleId, text: `${playbook.playbook.summary.split('. ')[0]}.` }] : [];
      });
      return HttpResponse.json({ items } satisfies InShortResponse);
    }),

    http.patch('/api/rules/:id', async ({ params, request }) => {
      const parsed = ruleIdParamsSchema.safeParse(params);
      if (!parsed.success) return validationProblem(parsed.error);
      const body = rulePatchBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const rule = getDb().rules.find((r) => r.id === parsed.data.id);
      if (!rule) return problem(404, 'Not Found', 'No such rule.');
      const { enabled, level } = body.data;
      if (enabled !== undefined) rule.enabled = enabled;
      if (level !== undefined) {
        const own = rule.authorLevel ?? rule.level;
        rule.level = level ?? own;
        if (rule.level === own) delete rule.authorLevel;
        else rule.authorLevel = own;
      }
      return HttpResponse.json(rule);
    }),

    http.get('/api/stats/overview', ({ request }) => {
      const query = statsOverviewQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      return HttpResponse.json(overviewStats(getDb(), query.data));
    }),

    http.get('/api/attack', ({ request }) => {
      const query = attackQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      return HttpResponse.json(attackMatrix(getDb(), query.data));
    }),

    http.get('/api/coverage', () => HttpResponse.json(MOCK_COVERAGE)),

    http.post('/api/ingest/recognize', async ({ request }) =>
      HttpResponse.json(mockRecognize(await request.text())),
    ),

    http.post('/api/ingest/upload', async ({ request }) => {
      const query = uploadQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      if (!(request.headers.get('content-type') ?? '').startsWith('text/plain')) {
        return problem(415, 'Unsupported Media Type', 'Send text/plain.');
      }
      const text = await request.text();
      if (new TextEncoder().encode(text).length > MAX_UPLOAD_BYTES) {
        return problem(413, 'Payload Too Large', 'The upload limit is 5 MB.');
      }
      return HttpResponse.json(mockIngest(query.data.source, text));
    }),
  ];
}

/** Shared mock database for the browser worker and tests; tests reset it after each case. */
let current: MockDb | undefined;

export function mockDb(): MockDb {
  current ??= createMockDb();
  return current;
}

/** Another one in its place, for the demo on the web. */
export function replaceMockDb(db: MockDb): void {
  current = db;
}

export function resetMockDb(): void {
  current = undefined;
  resetAuthMock();
  resetHostsMock();
  resetHealthMock();
  resetEntitiesMock();
  resetThreatsMock();
  resetOwnRulesMock();
  resetHuntsMock();
  resetExceptionsMock();
  resetArchiveMock();
  resetEventsMock();
  resetCasesMock();
  resetConnectorsMock();
  resetNotificationsMock();
  resetActionsMock();
}

export const handlers = createHandlers(mockDb);
