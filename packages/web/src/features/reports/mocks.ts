/**
 * MSW handlers for reports (S35), used in tests, with VITE_USE_MOCKS=true and in the demo on the
 * web. The report of a case is made from what the mock has of it. The mock has no past, so the
 * alerts of a week are the ones that there are, some of them and on other days each week.
 */
import {
  ENTITY_KINDS,
  LEVELS,
  MAX_REPORT_NAMES,
  MAX_REPORT_RULES,
  MAX_WEEK_RULES,
  addDays,
  evidenceFileName,
  playbookResponseSchema,
  reportQuerySchema,
  uuidParamsSchema,
  weekReportQuerySchema,
  type Alert,
  type CaseReport,
  type Detection,
  type Entity,
  type Evidence,
  type Explanation,
  type Involved,
  type LevelCounts,
  type NormalizedEvent,
  type PlaybookLanguage,
  type WeekReport,
} from '@centinela/shared';
import { http, HttpResponse } from 'msw';
import { levelWeight } from '../../lib/levels';
import type { MockDb } from '../../mocks/fixtures/build';
import { problem, queryObject, validationProblem } from '../../mocks/respond';
import { audit, mockActor, mockSignedIn } from '../auth/mocks';
import { mockCaseDetail, mockCases } from '../cases/mocks';
import { mockAbout } from '../entities/mocks';
import { mockExceptions } from '../exceptions/mocks';
import { mockHosts } from '../hosts/mocks';
import { mockThreats } from '../threats/mocks';

const DAY_MS = 24 * 60 * 60 * 1000;

/** The summary of the playbook of a rule, from whoever answers for it: the demo has real ones. */
async function explain(ruleId: string, lang: PlaybookLanguage): Promise<Explanation | null> {
  const url = new URL(`/api/rules/${ruleId}/playbook?lang=${lang}`, window.location.origin);
  const res = await window.fetch(url);
  if (!res.ok) return null;
  const { playbook } = playbookResponseSchema.parse(await res.json());
  return { text: playbook.summary, byAi: true };
}

const byRule = (alerts: readonly Alert[]): Alert[][] => {
  const rules = new Map<string, Alert[]>();
  for (const alert of alerts) rules.set(alert.ruleId, [...(rules.get(alert.ruleId) ?? []), alert]);
  return [...rules.values()].toSorted((a, b) => worst(b) - worst(a) || b.length - a.length);
};
const worst = (alerts: readonly Alert[]) =>
  Math.max(...alerts.map(({ level }) => levelWeight(level)));
const levelOf = (alerts: readonly Alert[]) => LEVELS[worst(alerts) - 1] ?? 'informational';

function eventsOf(db: MockDb, alerts: readonly Alert[]): NormalizedEvent[] {
  const ids = new Set(alerts.flatMap(({ id }) => db.alertEvents.get(id) ?? []));
  return db.events
    .filter(({ id }) => ids.has(id))
    .toSorted((a, b) => Date.parse(a.ts) - Date.parse(b.ts));
}

const fileOf = (events: readonly NormalizedEvent[]): string =>
  events.map((event) => `${JSON.stringify({ ...event, streamId: null })}\n`).join('');

async function describe(events: readonly NormalizedEvent[]): Promise<Evidence> {
  const bytes = new TextEncoder().encode(fileOf(events));
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  const sha256 = [...hash].map((byte) => byte.toString(16).padStart(2, '0')).join('');
  return { events: events.length, bytes: bytes.length, sha256, missing: 0 };
}

async function caseReport(
  db: MockDb,
  id: string,
  lang: PlaybookLanguage,
): Promise<CaseReport | undefined> {
  const detail = mockCaseDetail(db, id);
  if (detail === undefined) return undefined;
  const { alerts, entries } = detail;
  const rules = byRule(alerts);
  const detections = await Promise.all(
    rules.slice(0, MAX_REPORT_RULES).map(async (own): Promise<Detection[]> => {
      const [first] = own;
      if (first === undefined) return [];
      const events = eventsOf(db, own);
      return [
        {
          ruleId: first.ruleId,
          title: first.ruleTitle,
          level: levelOf(own),
          alerts: own.length,
          matches: own.reduce((total, { count }) => total + count, 0),
          kept: events.length,
          firstSeen: own.map(({ firstSeen }) => firstSeen).toSorted()[0] ?? first.firstSeen,
          lastSeen:
            own
              .map(({ lastSeen }) => lastSeen)
              .toSorted()
              .at(-1) ?? first.lastSeen,
          hosts: [...new Set(own.flatMap(({ host }) => host ?? []))],
          techniques: [...new Set(own.flatMap(({ techniques }) => techniques))],
          tactics: [...new Set(own.flatMap(({ tactics }) => tactics))],
          author: first.author,
          url: first.ruleUrl,
          license: first.license,
          explained: await explain(first.ruleId, lang),
          events: events.filter((_, i) => i < 2 || i === events.length - 1),
        },
      ];
    }),
  );
  const about = new Map<string, Entity & Pick<Involved, 'alerts'>>();
  for (const alert of alerts) {
    for (const one of mockAbout(db, alert).about) {
      const key = `${one.kind} ${one.name}`;
      about.set(key, { ...one, alerts: (about.get(key)?.alerts ?? 0) + 1 });
    }
  }
  const of = (kind: Entity['kind']) => [...about.values()].filter((one) => one.kind === kind);
  return {
    at: new Date().toISOString(),
    case: detail.case,
    alerts,
    entries,
    detections: detections.flat(),
    moreRules: Math.max(rules.length - MAX_REPORT_RULES, 0),
    involved: {
      items: ENTITY_KINDS.flatMap((kind) =>
        of(kind)
          .toSorted((a, b) => b.alerts - a.alerts)
          .slice(0, MAX_REPORT_NAMES)
          .map(({ name, importance, owner, address, alerts: count }) => ({
            kind,
            name,
            importance,
            owner,
            address,
            alerts: count,
          })),
      ),
      more: { host: 0, user: 0, address: 0 },
      countries: alerts.map((alert) => mockAbout(db, alert).countries).find(Boolean) ?? null,
      threats: mockThreats(of('address').map(({ name }) => name)),
    },
    evidence: await describe(eventsOf(db, alerts)),
  };
}

const noCounts = (): LevelCounts => ({
  informational: 0,
  low: 0,
  medium: 0,
  high: 0,
  critical: 0,
});
const countsOf = (alerts: readonly Alert[]): LevelCounts => {
  const counts = noCounts();
  for (const { level } of alerts) counts[level] += 1;
  return counts;
};

/** Which week it is, counted from one that is past, so that each one is different. */
const placeOf = (week: string) => Math.round(Date.parse(`${week}T00:00:00Z`) / DAY_MS / 7);
/** Some of the alerts there are, on some day of the week: the same ones each time. */
function alertsOfWeek(db: MockDb, week: string): { alert: Alert; day: number }[] {
  const place = placeOf(week);
  return db.alerts.flatMap((alert, i) =>
    (i * 7 + place * 3) % 5 < 2 ? [] : [{ alert, day: (i * 5 + place) % 7 }],
  );
}

async function weekReport(
  db: MockDb,
  week: string,
  timeZone: string,
  lang: PlaybookLanguage,
): Promise<WeekReport> {
  const now = Date.now();
  const from = Date.parse(`${week}T00:00:00Z`) + new Date().getTimezoneOffset() * 60_000;
  const to = from + 7 * DAY_MS;
  const raised = alertsOfWeek(db, week).filter(({ day }) => from + day * DAY_MS <= now);
  const alerts = raised.map(({ alert }) => alert);
  const past = now >= to;
  // Of a week that is over, almost everything has been looked at.
  const isOpen = (i: number) => !past || i % 9 === 4;
  const ended = (i: number) => (['false_positive', 'benign', 'true_positive'] as const)[i % 3];
  const how = (resolution: ReturnType<typeof ended>) =>
    alerts.filter((_, i) => !isOpen(i) && ended(i) === resolution).length;
  const rules = byRule(alerts);
  const cases = mockCases(db).toSorted((a, b) => (a.level === b.level ? b.number - a.number : 0));
  const silent = mockHosts().filter(({ status }) => status === 'silent');
  const open = mockCases(db).filter(({ state }) => state === 'open');
  const exceptions = mockExceptions().filter(({ state }) => state === 'active');
  return {
    at: new Date(now).toISOString(),
    week,
    timeZone,
    from: new Date(from).toISOString(),
    to: new Date(to).toISOString(),
    alerts: {
      byLevel: countsOf(alerts),
      before: countsOf(alertsOfWeek(db, addDays(week, -7)).map(({ alert }) => alert)),
      byDay: [0, 1, 2, 3, 4, 5, 6].map((day) => ({
        day: addDays(week, day),
        byLevel: countsOf(raised.filter((one) => one.day === day).map(({ alert }) => alert)),
      })),
      outcome: {
        open: alerts.filter((_, i) => isOpen(i)).length,
        openSevere: alerts.filter(({ level }, i) => isOpen(i) && levelWeight(level) >= 4).length,
        truePositive: how('true_positive'),
        falsePositive: how('false_positive'),
        benign: how('benign'),
      },
    },
    cases: {
      opened: cases.length,
      closed: cases.length - open.length,
      toOpen: 26 * 60,
      toClose: cases.length > open.length ? 109 * 60 : null,
      items: cases,
      total: cases.length,
    },
    rules: await Promise.all(
      rules.slice(0, MAX_WEEK_RULES).flatMap((own) => {
        const [first] = own;
        if (first === undefined) return [];
        const { ruleId, ruleTitle: title, author, ruleUrl: url, license } = first;
        return explain(ruleId, lang).then((explained) => ({
          ruleId,
          title,
          level: levelOf(own),
          alerts: own.length,
          hosts: new Set(own.flatMap(({ host }) => host ?? [])).size,
          falsePositives: Math.floor(own.length / 3),
          author,
          url,
          license,
          explained,
        }));
      }),
    ),
    moreRules: Math.max(rules.length - MAX_WEEK_RULES, 0),
    watched: {
      hosts: mockHosts().filter(({ lastSeenAt }) => lastSeenAt !== null).length,
      events: db.events.length * 7,
    },
    exceptions: {
      items: exceptions.slice(0, 1).map(({ id, ruleTitle, reason, createdBy, until }) => ({
        id,
        rule: ruleTitle,
        reason,
        createdBy,
        until,
      })),
      added: Math.min(exceptions.length, 1),
      inForce: exceptions.length,
    },
    pending:
      now - to >= 7 * DAY_MS
        ? null
        : {
            unseen: countsOf(db.alerts.filter(({ status }) => status === 'new')),
            openCases: open.length,
            casesWithoutOwner: open.filter(({ owner }) => owner === null).length,
            silentHosts: {
              items: silent.map(({ name, lastSeenAt }) => ({ name, lastSeenAt })),
              total: silent.length,
            },
          },
  };
}

const unauthorized = () => problem(401, 'Unauthorized', 'Sign in to continue');

export function createReportsHandlers(getDb: () => MockDb) {
  return [
    http.get('/api/cases/:id/report', async ({ params, request }) => {
      if (!mockSignedIn()) return unauthorized();
      const path = uuidParamsSchema.safeParse(params);
      if (!path.success) return validationProblem(path.error);
      const query = reportQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      const report = await caseReport(getDb(), path.data.id, query.data.lang);
      return report ? HttpResponse.json(report) : problem(404, 'Not Found', 'Case not found');
    }),

    http.get('/api/cases/:id/evidence', async ({ params }) => {
      if (!mockSignedIn()) return unauthorized();
      const path = uuidParamsSchema.safeParse(params);
      if (!path.success) return validationProblem(path.error);
      const db = getDb();
      const detail = mockCaseDetail(db, path.data.id);
      if (detail === undefined) return problem(404, 'Not Found', 'Case not found');
      const events = eventsOf(db, detail.alerts);
      const { number, id: target } = detail.case;
      const details = { number, ...(await describe(events)) };
      audit({ actor: mockActor(), action: 'case.evidence', target, details });
      return new HttpResponse(fileOf(events), {
        headers: {
          'Content-Type': 'application/x-ndjson; charset=utf-8',
          'Content-Disposition': `attachment; filename="${evidenceFileName(number)}"`,
        },
      });
    }),

    http.get('/api/reports/week', async ({ request }) => {
      if (!mockSignedIn()) return unauthorized();
      const query = weekReportQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      const { week, timeZone, lang } = query.data;
      return HttpResponse.json(await weekReport(getDb(), week, timeZone, lang));
    }),
  ];
}
