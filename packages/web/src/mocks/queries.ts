/**
 * In-memory implementations of the API queries over a MockDb, following ARCHITECTURE §9:
 * the same filters, keyset pagination (`ts|id` cursors, newest first) and response shapes
 * the server returns. Inputs are the already-validated query objects from the shared schemas.
 */
import { levelWeight } from '../lib/levels';
import {
  ALERT_STATUSES,
  LEVELS,
  hasInSpanishTitle,
  parseSearch,
  type Alert,
  type AlertConditions,
  type AlertHistogram,
  type AlertHistogramQuery,
  type AlertDetailResponse,
  type AlertsQuery,
  type AttackQuery,
  type AttackResponse,
  type EventHistogram,
  type EventHistogramQuery,
  type EventsQuery,
  type EventValues,
  type EventValuesQuery,
  type NormalizedEvent,
  type Page,
  type RuleListItem,
  type RulesQuery,
  type StatsOverviewQuery,
  type StatsOverviewResponse,
} from '@centinela/shared';
import { mockWaits } from '../features/attack/mocks';
import { mockCaseOf } from '../features/cases/mocks';
import { mockAbout } from '../features/entities/mocks';
import { mockThreats } from '../features/threats/mocks';
import { matchesSearch, valueOf } from './event-search';
import type { MockDb } from './fixtures/build';
import { mockMonitor } from './fixtures/monitors';
import { mockWhy } from './fixtures/why';

const DAY = 24 * 60 * 60 * 1000;
const BUCKET_MS = { '5m': 5 * 60 * 1000, '1h': 60 * 60 * 1000, '1d': DAY } as const;

export function encodeCursor(value: string): string {
  return btoa(value).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function decodeCursor(cursor: string): string | undefined {
  try {
    return atob(cursor.replace(/-/g, '+').replace(/_/g, '/'));
  } catch {
    return undefined;
  }
}

/** `from`/`to` with the server defaults: `to` = now, `from` = `to` − 24 h. */
export function resolveRange(query: { from?: string | undefined; to?: string | undefined }) {
  const to = query.to ? Date.parse(query.to) : Date.now();
  const from = query.from ? Date.parse(query.from) : to - DAY;
  return { from, to };
}

function inRange(iso: string, range: { from: number; to: number }): boolean {
  const t = Date.parse(iso);
  return t >= range.from && t <= range.to;
}

/** Keyset page over items sorted newest first by (`key`, id). */
function keysetPage<T extends { id: string }>(
  items: readonly T[],
  key: (item: T) => string,
  cursor: string | undefined,
  limit: number,
): Page<T> {
  let start = 0;
  if (cursor) {
    const [ts = '', id = ''] = (decodeCursor(cursor) ?? '').split('|');
    start = items.findIndex((item) => key(item) < ts || (key(item) === ts && item.id < id));
    if (start === -1) start = items.length;
  }
  const slice = items.slice(start, start + limit);
  const last = slice[slice.length - 1];
  const more = start + limit < items.length;
  return {
    items: slice,
    nextCursor: more && last ? encodeCursor(`${key(last)}|${last.id}`) : null,
  };
}

const lower = (value: string) => value.toLowerCase();

/** The events a query finds; the caller has checked that `q` has no mistake. */
function eventsFound(db: MockDb, query: Omit<EventsQuery, 'cursor' | 'limit'>): NormalizedEvent[] {
  const range = resolveRange(query);
  const parsed = parseSearch(query.q ?? '');
  return db.events.filter(
    (event) =>
      inRange(event.ts, range) &&
      (!query.source || event.source === query.source) &&
      (!query.host || lower(event.host) === lower(query.host)) &&
      (!query.user || event.user === query.user) &&
      (!query.ip || event.srcIp === query.ip) &&
      (!query.action || event.action === query.action) &&
      (!query.outcome || event.outcome === query.outcome) &&
      (!parsed.ok || matchesSearch(parsed.search, event)),
  );
}

export function listEvents(db: MockDb, query: EventsQuery): Page<NormalizedEvent> {
  return keysetPage(eventsFound(db, query), (event) => event.ts, query.cursor, query.limit);
}

export function eventValues(db: MockDb, query: EventValuesQuery): EventValues {
  const events = eventsFound(db, query);
  return {
    events: events.length,
    complete: true,
    fields: query.fields.map((field) => {
      const counts = new Map<string, number>();
      for (const event of events) {
        const value = valueOf(event, field);
        if (value !== undefined) counts.set(value, (counts.get(value) ?? 0) + 1);
      }
      const values = [...counts].map(([value, n]) => ({ value, events: n }));
      values.sort((a, b) => b.events - a.events || (a.value < b.value ? -1 : 1));
      return {
        field,
        events: values.reduce((sum, value) => sum + value.events, 0),
        different: values.length,
        values: values.slice(0, query.limit),
      };
    }),
  };
}

export function eventHistogram(db: MockDb, query: EventHistogramQuery): EventHistogram {
  const events = eventsFound(db, query);
  const times = events.map((event) => event.ts);
  const overTime = series(times, resolveRange(query), query);
  return { events: events.length, overTime };
}

/** When an alert is in a range, as the server says it (`alert-time.ts`); null when it is not. */
function timeIn(alert: Alert, range: { from: number; to: number }): string | null {
  return [alert.matchedAt, alert.lastSeen].find((time) => inRange(time, range)) ?? null;
}

function alertMatches(alert: Alert, query: AlertConditions): boolean {
  return (
    timeIn(alert, resolveRange(query)) !== null &&
    (!query.status || query.status.includes(alert.status)) &&
    (!query.level || query.level.includes(alert.level)) &&
    (!query.ruleId || alert.ruleId === query.ruleId) &&
    (!query.technique || alert.techniques.includes(query.technique)) &&
    (!query.host || (alert.host !== null && lower(alert.host) === lower(query.host))) &&
    (!query.ip || alert.entities.ips.includes(query.ip)) &&
    (!query.user || alert.entities.users.includes(query.user))
  );
}

export function listAlerts(db: MockDb, query: AlertsQuery): Page<Alert> {
  const range = resolveRange(query);
  // One digit, so the place of an alert among the others is the order of its text.
  const weight = ({ level }: Alert) => (query.sort === 'recent' ? '' : `${levelWeight(level)} `);
  const key = (alert: Alert) => `${weight(alert)}${timeIn(alert, range) ?? ''}`;
  const matches = db.alerts
    .filter((alert) => alertMatches(alert, query))
    .toSorted((a, b) => (key(a) < key(b) ? 1 : key(a) > key(b) ? -1 : 0));
  return keysetPage(matches, key, query.cursor, query.limit);
}

export function alertHistogram(db: MockDb, query: AlertHistogramQuery): AlertHistogram {
  const range = resolveRange(query);
  const matches = db.alerts.filter((alert) => alertMatches(alert, query));
  const times = matches.map((alert) => timeIn(alert, range) ?? alert.lastSeen);
  return { alerts: matches.length, overTime: series(times, range, query) };
}

export function alertDetail(db: MockDb, id: string) {
  const alert = db.alerts.find((a) => a.id === id);
  if (!alert) return undefined;
  const ids = db.alertEvents.get(id) ?? [];
  const events = ids
    .map((eventId) => db.events.find((event) => event.id === eventId))
    .filter((event): event is NormalizedEvent => event !== undefined)
    .slice(0, 100);
  const system = alert.ruleType === 'system';
  const rule = system ? null : (db.rules.find((r) => r.id === alert.ruleId) ?? null);
  const monitor = system ? mockMonitor(alert.ruleId) : null;
  const why = rule === null ? null : mockWhy(rule, db.rules, events);
  const detail: AlertDetailResponse = {
    alert,
    rule,
    monitor,
    events,
    why,
    ...mockAbout(db, alert),
    threats: mockThreats(alert.entities.ips),
    inCase: mockCaseOf(db, alert.id),
  };
  return detail;
}

export function listRules(db: MockDb, query: RulesQuery): Page<RuleListItem> {
  const q = query.q ? lower(query.q) : undefined;
  const matches = db.rules
    .filter(
      (rule) =>
        (!q ||
          [rule.title, rule.name ?? '', rule.description ?? '', rule.id, rule.path].some((text) =>
            lower(text).includes(q),
          ) ||
          hasInSpanishTitle(rule.id, q)) &&
        (!query.level || query.level.includes(rule.level)) &&
        (!query.technique || rule.techniques.includes(query.technique)) &&
        (!query.origin || rule.origin === query.origin) &&
        (query.supported === undefined || rule.supported === query.supported) &&
        (query.enabled === undefined || rule.enabled === query.enabled) &&
        (query.waiting === undefined || mockWaits(rule) === query.waiting),
    )
    .map((rule) => ({
      ...rule,
      matches: db.alerts.filter((alert) => alert.ruleId === rule.id).length,
      waiting: mockWaits(rule),
    }));
  // Rules are ordered by level and title; the cursor is an opaque offset.
  const offset = query.cursor ? Number((decodeCursor(query.cursor) ?? '').replace(/^o:/, '')) : 0;
  const start = Number.isInteger(offset) && offset > 0 ? offset : 0;
  const items = matches.slice(start, start + query.limit);
  const end = start + items.length;
  return { items, nextCursor: end < matches.length ? encodeCursor(`o:${end}`) : null };
}

function series(
  times: readonly string[],
  range: { from: number; to: number },
  steps: { bucket: keyof typeof BUCKET_MS; utcOffset: number },
) {
  const size = BUCKET_MS[steps.bucket];
  const ahead = steps.utcOffset * 60_000;
  const counts = new Map<number, number>();
  for (const iso of times) {
    const t = Date.parse(iso);
    if (t < range.from || t > range.to) continue;
    const bucket = Math.floor((t + ahead) / size) * size - ahead;
    counts.set(bucket, (counts.get(bucket) ?? 0) + 1);
  }
  return [...counts.entries()]
    .sort(([a], [b]) => a - b)
    .map(([t, count]) => ({ t: new Date(t).toISOString(), count }));
}

function top<T extends string>(values: ReadonlyArray<T | undefined>, limit = 10) {
  const counts = new Map<T, number>();
  for (const value of values) {
    if (value !== undefined) counts.set(value, (counts.get(value) ?? 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, limit);
}

export function overviewStats(db: MockDb, query: StatsOverviewQuery): StatsOverviewResponse {
  const range = resolveRange(query);
  const events = db.events.filter((event) => inRange(event.ts, range));
  const alerts = db.alerts.filter((alert) => timeIn(alert, range) !== null);
  const byLevel = Object.fromEntries(
    LEVELS.map((level) => [level, alerts.filter((a) => a.level === level).length]),
  ) as StatsOverviewResponse['alerts']['byLevel'];
  const byStatus = Object.fromEntries(
    ALERT_STATUSES.map((status) => [status, alerts.filter((a) => a.status === status).length]),
  ) as StatsOverviewResponse['alerts']['byStatus'];
  const rules = new Map(db.rules.map((rule) => [rule.id, rule]));
  return {
    events: events.length,
    alerts: { total: alerts.length, byLevel, byStatus },
    eventsOverTime: series(
      events.map((e) => e.ts),
      range,
      query,
    ),
    alertsOverTime: series(
      alerts.map((alert) => timeIn(alert, range) ?? alert.lastSeen),
      range,
      query,
    ),
    topSourceIps: top(events.map((e) => e.srcIp)).map(([ip, count]) => ({ ip, count })),
    topUsers: top(events.map((e) => e.user)).map(([user, count]) => ({ user, count })),
    topRules: top(alerts.map((a) => a.ruleId)).map(([ruleId, count]) => {
      const rule = rules.get(ruleId);
      return {
        ruleId,
        title: rule?.title ?? ruleId,
        level: rule?.level ?? 'informational',
        count,
      };
    }),
  };
}

/**
 * ATT&CK matrix: every technique of each tactic (sorted by name, as in the ATT&CK
 * Navigator), with sub-techniques listed after their parent only when they have rules or
 * alerts. Counts use the exact technique id.
 */
export function attackMatrix(db: MockDb, query: AttackQuery): AttackResponse {
  const range = resolveRange(query);
  const ruleCounts = new Map<string, number>();
  const waiting = new Map<string, number>();
  for (const rule of db.rules) {
    if (!rule.supported || !rule.enabled) continue;
    for (const id of rule.techniques) {
      ruleCounts.set(id, (ruleCounts.get(id) ?? 0) + 1);
      if (mockWaits(rule)) waiting.set(id, (waiting.get(id) ?? 0) + 1);
    }
  }
  const alertCounts = new Map<string, number>();
  for (const alert of db.alerts) {
    if (timeIn(alert, range) === null) continue;
    for (const id of alert.techniques) alertCounts.set(id, (alertCounts.get(id) ?? 0) + 1);
  }
  const entry = (technique: { id: string; name: string; url: string }) => ({
    id: technique.id,
    name: technique.name,
    url: technique.url,
    rules: ruleCounts.get(technique.id) ?? 0,
    waiting: waiting.get(technique.id) ?? 0,
    alerts: alertCounts.get(technique.id) ?? 0,
  });

  return {
    tactics: db.attack.tactics.map((tactic) => {
      const inTactic = db.attack.techniques.filter((t) => t.tactics.includes(tactic.shortname));
      const parents = inTactic
        .filter((t) => !t.subtechnique)
        .sort((a, b) => a.name.localeCompare(b.name));
      const techniques = parents.flatMap((parent) => [
        entry(parent),
        ...inTactic
          .filter((t) => t.subtechnique && t.id.startsWith(`${parent.id}.`))
          .filter((t) => ruleCounts.has(t.id) || alertCounts.has(t.id))
          .sort((a, b) => a.id.localeCompare(b.id))
          .map(entry),
      ]);
      return { id: tactic.id, shortname: tactic.shortname, name: tactic.name, techniques };
    }),
  };
}
