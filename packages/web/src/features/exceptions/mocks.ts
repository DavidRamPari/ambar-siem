/**
 * MSW handlers for exceptions and the noise (S26), used in tests and with VITE_USE_MOCKS=true.
 * There are three to begin with: one of a rule, one for every rule that is about to end and one
 * that somebody ended. What a new one would have done is worked out over the mock's alerts.
 */
import {
  EXCEPTION_REACH_DAYS,
  MAX_NOISE_RULES,
  exceptionBodySchema,
  exceptionPatchBodySchema,
  exceptionReachBodySchema,
  exceptionsQuerySchema,
  noiseQuerySchema,
  uuidParamsSchema,
  type Alert,
  type ExceptionCondition,
  type ExceptionReach,
  type ExceptionReachBody,
  type Noise,
  type RuleException,
} from '@centinela/shared';
import { http, HttpResponse } from 'msw';
import { HOSTILE, withMarkup, type MockDb } from '../../mocks/fixtures/build';
import { jsonBody, problem, queryObject, validationProblem } from '../../mocks/respond';
import { audit, MOCK_USERNAME, mockActor } from '../auth/mocks';

const DAY_MS = 24 * 60 * 60 * 1000;
const iso = (days: number) => new Date(Date.now() + days * DAY_MS).toISOString();
const id = (n: number) => `01a1c0de-0000-7000-8000-${n.toString(16).padStart(12, '0')}`;

/** Its id in the mock's rules. */
const NOT_IN_SUDOERS = 'b7b1255e-2d9d-4c62-ae0f-b373fd8a9212';

let exceptions: RuleException[] | undefined;
let nextId = 10;

const first = (): RuleException[] => [
  {
    id: id(1),
    ruleId: null,
    ruleTitle: null,
    conditions: [{ field: 'source.ip', kind: 'network', values: ['10.20.0.0/28'] }],
    reason: 'Escáner de vulnerabilidades de la oficina: corre cada lunes.',
    createdBy: MOCK_USERNAME,
    createdAt: iso(-27),
    until: iso(3),
    state: 'active',
    endedBy: null,
    endedAt: null,
    leftOut: 1_204,
    lastLeftOut: iso(-0.2),
  },
  {
    id: id(2),
    ruleId: NOT_IN_SUDOERS,
    ruleTitle: null,
    conditions: [
      { field: 'user.name', kind: 'is', values: ['practicante'] },
      { field: 'sudo.command', kind: 'starts', values: ['/usr/bin/apt '] },
    ],
    reason: 'Prácticas de administración de sistemas, hasta que acabe el ciclo.',
    createdBy: MOCK_USERNAME,
    createdAt: iso(-10),
    until: iso(80),
    state: 'active',
    endedBy: null,
    endedAt: null,
    leftOut: 0,
    lastLeftOut: null,
  },
  {
    id: id(3),
    ruleId: NOT_IN_SUDOERS,
    ruleTitle: null,
    conditions: [{ field: 'host.name', kind: 'is', values: ['db-01', 'db-02'] }],
    reason: withMarkup('Mudanza de las bases de datos.', HOSTILE.img),
    createdBy: 'ana',
    createdAt: iso(-60),
    until: iso(30),
    state: 'ended',
    endedBy: MOCK_USERNAME,
    endedAt: iso(-20),
    leftOut: 1,
    lastLeftOut: iso(-21),
  },
];

/** The exceptions that the mock has now (tests read and change them). */
export const mockExceptions = (): RuleException[] => (exceptions ??= first());

export function resetExceptionsMock(): void {
  exceptions = undefined;
  nextId = 10;
}

const bits = (address: string) =>
  address.split('.').reduce((all, part) => all * 256 + Number(part), 0);

function inNetwork(address: string, network: string): boolean {
  const [base = '', prefix = '32'] = network.split('/');
  const size = 2 ** (32 - Number(prefix));
  return Math.floor(bits(address) / size) === Math.floor(bits(base) / size);
}

function holds({ field, kind, values }: ExceptionCondition, says: Map<string, string>): boolean {
  const text = says.get(field.toLowerCase());
  if (text === undefined) return false;
  return values.some((value) => {
    const wanted = value.toLowerCase();
    switch (kind) {
      case 'is':
        return text === wanted;
      case 'starts':
        return text.startsWith(wanted);
      case 'ends':
        return text.endsWith(wanted);
      case 'contains':
        return text.includes(wanted);
      case 'network':
        return inNetwork(text, wanted);
    }
  });
}

/** What each of the events of an alert says or, for a correlation, what they have in common. */
function saidBy(db: MockDb, alert: Alert): Array<Map<string, string>> {
  if (alert.ruleType === 'correlation') {
    const pairs = (alert.groupKey ?? '').split(',').map((pair) => pair.split('='));
    return [new Map(pairs.map(([field = '', value = '']) => [field, value.toLowerCase()]))];
  }
  const ids = new Set(db.alertEvents.get(alert.id));
  return db.events
    .filter((event) => ids.has(event.id))
    .map(
      ({ fields, host, user, srcIp }) =>
        new Map(
          Object.entries({
            'host.name': host,
            'user.name': user,
            'source.ip': srcIp,
            ...fields,
          }).map(([field, value]) => [field.toLowerCase(), String(value).toLowerCase()]),
        ),
    );
}

function reachOf(
  db: MockDb,
  { ruleId, conditions, alertId }: ExceptionReachBody,
): { reach: ExceptionReach; open: Alert[] } {
  const alerts = db.alerts.filter(
    (alert) =>
      alert.ruleType !== 'system' &&
      (ruleId === null || alert.ruleId === ruleId) &&
      alert.lastSeen >= iso(-EXCEPTION_REACH_DAYS),
  );
  const kept = (alert: Alert) => saidBy(db, alert).length;
  const matching = alerts.filter((alert) => {
    const said = saidBy(db, alert);
    return said.length > 0 && said.every((says) => conditions.every((one) => holds(one, says)));
  });
  const whole = (alert: Alert) => alert.ruleType === 'correlation' || alert.count <= kept(alert);
  const covered = matching.filter(whole);
  const partly = matching.filter((alert) => !whole(alert));
  const own = alerts.find((alert) => alert.id === alertId && alert.status !== 'closed');
  const open = matching.filter(
    (alert) => alert.status !== 'closed' && (alert === own || whole(alert)),
  );
  return {
    reach: {
      alerts: alerts.length,
      looked: alerts.length,
      covered: covered.length,
      partly: {
        alerts: partly.length,
        events: partly.reduce((sum, { count }) => sum + count, 0),
        kept: partly.reduce((sum, alert) => sum + kept(alert), 0),
      },
      own: own === undefined ? null : matching.includes(own),
      open: open.length,
    },
    open,
  };
}

function grouped<T>(items: readonly T[], keyOf: (item: T) => string): Map<string, T[]> {
  const groups = new Map<string, T[]>();
  for (const item of items) {
    groups.set(keyOf(item), [...(groups.get(keyOf(item)) ?? []), item]);
  }
  return groups;
}

function noiseOf(db: MockDb, days: number): Noise {
  const alerts = db.alerts.filter(
    (alert) => alert.ruleType !== 'system' && alert.lastSeen >= iso(-days),
  );
  const byRule = grouped(alerts, (alert) => alert.ruleId);
  const several = [...byRule].filter(([, own]) => own.length > 1);
  const rules = several.map(([ruleId, own]): Noise['rules'][number] => {
    const rule = db.rules.find((r) => r.id === ruleId);
    const inForce = mockExceptions().filter((e) => e.ruleId === ruleId && e.state === 'active');
    const often = (['host', 'user', 'ip'] as const).flatMap((what) => {
      const values = own.flatMap((alert) => alert.entities[`${what}s`]);
      const counted = [...grouped(values, (value) => value)].map(
        ([value, all]) => [value, all.length] as const,
      );
      const [most] = counted.sort((a, b) => b[1] - a[1]);
      return most && most[1] * 2 > own.length ? [{ what, value: most[0], alerts: most[1] }] : [];
    });
    const closed = own.filter((alert) => alert.status === 'closed');
    return {
      id: ruleId,
      title: own[0]?.ruleTitle ?? '',
      type: own[0]?.ruleType === 'correlation' ? 'correlation' : 'sigma',
      level: rule?.level ?? null,
      enabled: rule?.enabled ?? false,
      alerts: own.length,
      matches: own.reduce((sum, alert) => sum + alert.count, 0),
      closed: closed.length,
      harmless: closed.filter((alert) => alert.resolution !== 'true_positive').length,
      often: often.sort((a, b) => b.alerts - a.alerts),
      exceptions: inForce.length,
      leftOut: inForce.reduce((sum, exception) => sum + exception.leftOut, 0),
    };
  });
  rules.sort((a, b) => b.alerts - a.alerts || b.matches - a.matches || (a.id < b.id ? -1 : 1));
  return {
    days,
    from: iso(-days),
    alerts: alerts.length,
    rules: rules.slice(0, MAX_NOISE_RULES),
  };
}

export function createExceptionsHandlers(getDb: () => MockDb) {
  const titleOf = (ruleId: string | null) =>
    getDb().rules.find((rule) => rule.id === ruleId)?.title ?? null;
  const told = (exception: RuleException): RuleException => ({
    ...exception,
    ruleTitle: titleOf(exception.ruleId),
  });
  const find = (params: unknown) => {
    const parsed = uuidParamsSchema.safeParse(params);
    return mockExceptions().find((exception) => exception.id === parsed.data?.id);
  };
  const gone = () => problem(404, 'Not Found', 'Exception not found');

  return [
    http.get('/api/exceptions', ({ request }) => {
      const query = exceptionsQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      const { ruleId, state } = query.data;
      const items = mockExceptions()
        .filter((exception) => (exception.state === 'active') === (state === 'active'))
        .filter(
          (exception) =>
            ruleId === undefined || exception.ruleId === null || exception.ruleId === ruleId,
        )
        .sort((a, b) => (a.until < b.until ? -1 : 1));
      return HttpResponse.json({ items: items.map(told) });
    }),

    http.post('/api/exceptions/reach', async ({ request }) => {
      const body = exceptionReachBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      return HttpResponse.json(reachOf(getDb(), body.data).reach);
    }),

    http.post('/api/exceptions', async ({ request }) => {
      const body = exceptionBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const { ruleId, conditions, reason, days, closeOpen, closeAs } = body.data;
      const open = closeOpen ? reachOf(getDb(), body.data).open : [];
      for (const alert of open) {
        alert.status = 'closed';
        alert.resolution = closeAs;
        alert.note ??= reason;
      }
      const exception: RuleException = {
        id: id((nextId += 1)),
        ruleId,
        ruleTitle: null,
        conditions,
        reason,
        createdBy: mockActor(),
        createdAt: iso(0),
        until: iso(days),
        state: 'active',
        endedBy: null,
        endedAt: null,
        leftOut: 0,
        lastLeftOut: null,
      };
      mockExceptions().push(exception);
      audit({
        actor: mockActor(),
        action: 'exception.create',
        target: exception.id,
        details: { rule: titleOf(ruleId), reason, until: exception.until },
      });
      return HttpResponse.json(
        { exception: told(exception), closed: open.length },
        { status: 201 },
      );
    }),

    http.patch('/api/exceptions/:id', async ({ params, request }) => {
      const body = exceptionPatchBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const exception = find(params);
      if (!exception) return gone();
      if (exception.state === 'ended') {
        return problem(409, 'Conflict', 'This exception was ended');
      }
      exception.reason = body.data.reason ?? exception.reason;
      if (body.data.days !== undefined) {
        exception.until = iso(body.data.days);
        exception.state = 'active';
      }
      return HttpResponse.json(told(exception));
    }),

    http.post('/api/exceptions/:id/end', ({ params }) => {
      const exception = find(params);
      if (!exception) return gone();
      if (exception.state !== 'ended') {
        exception.state = 'ended';
        exception.endedBy = mockActor();
        exception.endedAt = iso(0);
      }
      return HttpResponse.json(told(exception));
    }),

    http.get('/api/noise', ({ request }) => {
      const query = noiseQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      return HttpResponse.json(noiseOf(getDb(), query.data.days));
    }),
  ];
}
