/**
 * MSW handlers for hunts (S21), used in tests and with VITE_USE_MOCKS=true. A hunt finds the
 * events behind the alerts of its rule, and is a quarter further each time it is asked about.
 */
import {
  huntBodySchema,
  MAX_HUNT_FOUND,
  ruleIdParamsSchema,
  type Hunt,
  type HuntBody,
  type RuleMeta,
} from '@centinela/shared';
import { http, HttpResponse, type JsonBodyType, type PathParams } from 'msw';
import { BUCKET_MS } from '../../lib/time-range';
import type { MockDb } from '../../mocks/fixtures/build';
import { jsonBody, problem, validationProblem } from '../../mocks/respond';
import { audit, MOCK_USERNAME } from '../auth/mocks';

const hunts = new Map<string, Hunt>();

export function resetHuntsMock(): void {
  hunts.clear();
}

/** The hunts the mock has now, by rule (tests read and change them). */
export const mockHunts = () => hunts;

/** What a hunt has found on reaching `doneTo`. */
export function reach(db: MockDb, rule: RuleMeta, hunt: Hunt, doneTo: number): Hunt {
  const byId = new Map(db.events.map((event) => [event.id, event]));
  const alerts = db.alerts.filter((alert) => alert.ruleId === rule.id);
  const events = alerts
    .flatMap(({ id }) => db.alertEvents.get(id) ?? [])
    .flatMap((id) => byId.get(id) ?? [])
    .filter(({ ts }) => ts >= hunt.from && Date.parse(ts) <= doneTo)
    .sort((a, b) => (a.ts < b.ts ? 1 : -1));
  const counted = new Map<number, number>();
  const size = BUCKET_MS[hunt.bucket];
  const ahead = hunt.utcOffset * 60_000;
  for (const { ts } of events) {
    const step = Math.floor((Date.parse(ts) + ahead) / size) * size - ahead;
    counted.set(step, (counted.get(step) ?? 0) + 1);
  }
  const done = doneTo >= Date.parse(hunt.to);
  return {
    ...hunt,
    state: done ? 'done' : 'running',
    doneTo: new Date(doneTo).toISOString(),
    events: events.length * 3,
    matches: events.length,
    alerts: events.length === 0 ? 0 : alerts.length,
    firstMatch: events.at(-1)?.ts ?? null,
    lastMatch: events[0]?.ts ?? null,
    overTime: [...counted]
      .sort(([a], [b]) => a - b)
      .map(([ms, count]) => ({ t: new Date(ms).toISOString(), count })),
    found: events
      .slice(0, MAX_HUNT_FOUND)
      .map((event) => ({ t: event.ts, silentSince: null, events: 1, event })),
    endedAt: done ? new Date().toISOString() : null,
  };
}

export const newHunt = ({ from, to, utcOffset }: HuntBody): Hunt => ({
  from: new Date(from).toISOString(),
  to: new Date(to).toISOString(),
  state: 'running',
  doneTo: new Date(from).toISOString(),
  events: 0,
  matches: 0,
  alerts: 0,
  leftOut: 0,
  firstMatch: null,
  lastMatch: null,
  bucket: Date.parse(to) - Date.parse(from) > 3 * BUCKET_MS['1d'] ? '1d' : '1h',
  utcOffset,
  overTime: [],
  found: [],
  startedBy: MOCK_USERNAME,
  startedAt: new Date().toISOString(),
  endedAt: null,
});

export function createHuntHandlers(getDb: () => MockDb) {
  /** The rule of a request, or the answer that says why there is none. */
  function ruleOf(params: PathParams): RuleMeta | HttpResponse<JsonBodyType> {
    const parsed = ruleIdParamsSchema.safeParse(params);
    if (!parsed.success) return validationProblem(parsed.error);
    const rule = getDb().rules.find(({ id }) => id === parsed.data.id);
    return rule ?? problem(404, 'Not Found', 'Rule not found');
  }
  const lastOf = (rule: RuleMeta) => ({ hunt: hunts.get(rule.id) ?? null });
  const record = (action: 'hunt.start' | 'hunt.stop', { id, title }: RuleMeta) =>
    audit({ actor: MOCK_USERNAME, action, target: id, details: { title } });

  return [
    http.get('/api/rules/:id/hunt', ({ params }) => {
      const rule = ruleOf(params);
      if (rule instanceof HttpResponse) return rule;
      const hunt = hunts.get(rule.id);
      if (hunt?.state === 'running') {
        const [from, to, done] = [hunt.from, hunt.to, hunt.doneTo].map((iso) => Date.parse(iso));
        const next = Math.min(to ?? 0, (done ?? 0) + ((to ?? 0) - (from ?? 0)) / 4);
        hunts.set(rule.id, reach(getDb(), rule, hunt, next));
      }
      return HttpResponse.json(lastOf(rule));
    }),

    http.post('/api/rules/:id/hunt', async ({ params, request }) => {
      const rule = ruleOf(params);
      if (rule instanceof HttpResponse) return rule;
      const body = huntBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      if (!rule.supported) return problem(409, 'Conflict', 'The engine cannot run this rule');
      if ([...hunts.values()].some(({ state }) => state === 'running')) {
        return problem(409, 'Conflict', 'Another hunt is running');
      }
      hunts.set(rule.id, newHunt(body.data));
      record('hunt.start', rule);
      return HttpResponse.json(lastOf(rule), { status: 201 });
    }),

    http.post('/api/rules/:id/hunt/stop', ({ params }) => {
      const rule = ruleOf(params);
      if (rule instanceof HttpResponse) return rule;
      const hunt = hunts.get(rule.id);
      if (hunt?.state === 'running') {
        hunts.set(rule.id, { ...hunt, state: 'stopped', endedAt: new Date().toISOString() });
        record('hunt.stop', rule);
      }
      return HttpResponse.json(lastOf(rule));
    }),
  ];
}
