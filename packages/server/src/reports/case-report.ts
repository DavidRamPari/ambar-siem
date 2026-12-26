/**
 * The report of a case (S35, ARCHITECTURE §7.5): what the case has, put together by the rule that
 * found each thing and by who it is about, with some events as they were written and what the file
 * with all of them is. It is made each time that somebody asks for it, and nothing of it is kept.
 */
import {
  ENTITY_KINDS,
  LEVELS,
  MAX_REPORT_NAMES,
  MAX_REPORT_RULES,
  REPORT_FIRST_EVENTS,
  REPORT_LAST_EVENTS,
  normalizedEventSchema,
  type Alert,
  type Case,
  type CaseReport,
  type Detection,
  type EntityKind,
  type PlaybookLanguage,
} from '@centinela/shared';
import { addressFacts } from '../context/addresses.js';
import { NO_COUNTRIES } from '../context/countries.js';
import { alertsOfCase, entriesOfCase } from '../db/cases.js';
import { findEntities, namesOf, type EntityName } from '../db/entities.js';
import { eventsKeptBy, readKept, type KeptEvent } from '../db/evidence.js';
import type { RunSearch } from '../db/search-reader.js';
import type { AppDeps } from '../deps.js';
import { differentValues, valuesOf, type EventValue } from '../indicators/values.js';
import { describeEvidence } from './evidence.js';
import { createExplain } from './explain.js';

export type ReportDeps = Pick<AppDeps, 'pool' | 'rules' | 'config' | 'countries' | 'indicators'>;

const different = (values: readonly string[]) => [...new Set(values)];

/** What the alerts say, before anybody looks for their events. */
type Found = Omit<Detection, 'kept' | 'explained' | 'events'>;

/** The alerts of each rule as one thing: the most severe first, and then the first to happen. */
export function detectionsOf(alerts: readonly Alert[]): Found[] {
  const byRule = new Map<string, [Alert, ...Alert[]]>();
  for (const alert of alerts) {
    const others = byRule.get(alert.ruleId);
    if (others === undefined) byRule.set(alert.ruleId, [alert]);
    else others.push(alert);
  }
  const found = [...byRule.values()].map((own): Found => {
    // A rule that changed meanwhile is told as in its last alert.
    const last = own.reduce((a, b) => (b.createdAt > a.createdAt ? b : a));
    return {
      ruleId: last.ruleId,
      title: last.ruleTitle,
      level: LEVELS.findLast((level) => own.some((alert) => alert.level === level)) ?? last.level,
      alerts: own.length,
      matches: own.reduce((total, { count }) => total + count, 0),
      firstSeen: own.reduce((a, b) => (b.firstSeen < a.firstSeen ? b : a)).firstSeen,
      lastSeen: own.reduce((a, b) => (b.lastSeen > a.lastSeen ? b : a)).lastSeen,
      hosts: different(own.flatMap(({ host }) => host ?? [])),
      techniques: different(own.flatMap(({ techniques }) => techniques)),
      tactics: different(own.flatMap(({ tactics }) => tactics)),
      author: last.author,
      url: last.ruleUrl,
      license: last.license,
    };
  });
  const order = ({ level, firstSeen, ruleId }: Found) =>
    `${LEVELS.length - LEVELS.indexOf(level)} ${firstSeen} ${ruleId}`;
  return found.toSorted((a, b) => (order(a) < order(b) ? -1 : 1));
}

/** Whoever the alerts name, with how many of them do; those of more alerts first. */
export function namedBy(alerts: readonly Alert[]): (EntityName & { alerts: number })[] {
  const names = new Map<string, EntityName & { alerts: number }>();
  for (const alert of alerts) {
    // An alert names its host twice, and upper and lower case are the same name.
    const own = new Map(namesOf(alert).map((name) => [keyOf(name), name]));
    for (const [key, name] of own) {
      names.set(key, { ...(names.get(key) ?? name), alerts: (names.get(key)?.alerts ?? 0) + 1 });
    }
  }
  return [...names.values()].toSorted(
    (a, b) => b.alerts - a.alerts || (keyOf(a) < keyOf(b) ? -1 : 1),
  );
}
const keyOf = ({ kind, name }: EntityName) => `${kind} ${name.toLowerCase()}`;

/** The events of a rule that the report shows: how it began and how it ended. */
export function shownOf(kept: readonly KeptEvent[], ruleId: string): KeptEvent[] {
  const own = kept.filter(({ rules }) => rules.includes(ruleId));
  return own.filter(
    (_, i) => i < REPORT_FIRST_EVENTS || i >= Math.max(own.length - REPORT_LAST_EVENTS, 0),
  );
}

/** Whoever some alerts name, with what is known of them, and which are in a list of threats. */
export async function involvedIn(
  {
    pool,
    countries = NO_COUNTRIES,
    indicators,
  }: Pick<ReportDeps, 'pool' | 'countries' | 'indicators'>,
  alerts: readonly Alert[],
  now: Date,
  /** Of the events, to look for them in the lists too. */
  others: readonly EventValue[] = [],
): Promise<CaseReport['involved']> {
  const names = namedBy(alerts);
  const named = ENTITY_KINDS.flatMap((kind) =>
    names.filter((name) => name.kind === kind).slice(0, MAX_REPORT_NAMES),
  );
  const more = (kind: EntityKind) =>
    Math.max(names.filter((name) => name.kind === kind).length - MAX_REPORT_NAMES, 0);
  const about = await findEntities(pool, now, named, (address) => addressFacts(address, countries));
  const values = differentValues([
    ...named.flatMap(({ kind, name }): EventValue[] =>
      kind === 'address' ? [{ kind, value: name, field: 'source.ip' }] : [],
    ),
    ...others,
  ]);
  return {
    items: about.map(({ kind, name, importance, owner, address }, i) => ({
      kind,
      name,
      importance,
      owner,
      address,
      alerts: named[i]?.alerts ?? 1,
    })),
    more: { host: more('host'), user: more('user'), address: more('address') },
    countries: about.some(({ address }) => address?.country) ? countries.source() : null,
    threats: (await indicators?.known(values)) ?? [],
  };
}

export async function makeCaseReport(
  deps: ReportDeps,
  run: RunSearch,
  found: Case,
  lang: PlaybookLanguage,
  now: Date,
): Promise<CaseReport> {
  const { pool, rules, config } = deps;
  const alerts = await alertsOfCase(pool, found.id);
  const entries = await entriesOfCase(pool, found.id);
  const all = detectionsOf(alerts);
  const detections = all.slice(0, MAX_REPORT_RULES);

  const { kept, missing } = await run((db) =>
    eventsKeptBy(
      db,
      alerts.map(({ id }) => id),
    ),
  );
  const shown = detections.map(({ ruleId }) => shownOf(kept, ruleId));
  const wanted = new Set(shown.flat());
  const events = new Map(
    (
      await run((db) =>
        readKept(
          db,
          kept.filter((event) => wanted.has(event)),
        ),
      )
    ).map((event) => [
      event.id,
      // Without what only a file of the archive says.
      normalizedEventSchema.parse(event),
    ]),
  );

  const involved = await involvedIn(deps, alerts, now, [...events.values()].flatMap(valuesOf));
  await rules.ready();
  const explain = createExplain({ config, rules }, lang);
  return {
    at: now.toISOString(),
    case: found,
    alerts,
    entries,
    detections: detections.map((detection, i) => ({
      ...detection,
      ...explain(detection),
      kept: kept.filter((event) => event.rules.includes(detection.ruleId)).length,
      events: (shown[i] ?? []).flatMap(({ id }) => events.get(id) ?? []),
    })),
    moreRules: all.length - detections.length,
    involved,
    evidence: await describeEvidence(run, { kept, missing }),
  };
}
