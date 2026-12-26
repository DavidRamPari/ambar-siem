/**
 * What a message says (S34), before it is put in words. It is made once, from what waited, and
 * kept with the message: a second try says the same as the first one.
 *
 * It has the title of the rule, the level, the host and the time of an alert, and nothing of
 * the log: messages go through companies that are not part of the organization.
 */
import {
  DEFAULT_TENANT_ID,
  LEVELS,
  levelSchema,
  caseResolutionSchema,
  utcTimestampSchema,
  weekSchema,
  type Level,
} from '@centinela/shared';
import type { PoolClient } from 'pg';
import { z } from 'zod';
import { addressFacts } from '../context/addresses.js';
import { NO_COUNTRIES } from '../context/countries.js';
import { casesDuring } from '../db/cases.js';
import { listEntities } from '../db/entities.js';
import { hostStates } from '../db/hosts.js';
import { toCount } from '../db/sql.js';
import { alertsOfWeek, waitingNow } from '../db/week.js';
import { daysOfWeek } from '../reports/week-days.js';

/** How many alerts, or changes of cases, a message names one by one. */
export const MAX_NAMED = 10;
/** How many hosts a summary says to look at first. */
const MAX_HOSTS = 3;
const DAY_MS = 24 * 60 * 60_000;

const levelsSchema = z.partialRecord(levelSchema, z.int().positive());
export type LevelCounts = z.infer<typeof levelsSchema>;

const alertSchema = z.object({
  id: z.uuid(),
  ruleId: z.string(),
  title: z.string(),
  level: levelSchema,
  host: z.string().nullable(),
  at: utcTimestampSchema,
});
const caseChangeSchema = z.object({
  id: z.uuid(),
  number: z.int(),
  title: z.string(),
  /** The last two are of an action: it was approved and not done, or nobody approved it (S36). */
  what: z.enum(['opened', 'owner', 'closed', 'reopened', 'asked', 'failed', 'expired']),
  by: z.string(),
  /** Who has it now, for `owner`; null when nobody does. */
  to: z.string().nullable(),
  resolution: caseResolutionSchema.nullable(),
  /** The action that somebody asked for (S36). What it is for stays in Ámbar. */
  action: z.string().nullable().default(null),
});

export const contentSchema = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('alerts'),
    total: z.int().positive(),
    levels: levelsSchema,
    /** The highest ones. */
    alerts: z.array(alertSchema).min(1).max(MAX_NAMED),
  }),
  z.object({
    kind: z.literal('cases'),
    total: z.int().positive(),
    /** The last ones. */
    changes: z.array(caseChangeSchema).min(1).max(MAX_NAMED),
  }),
  z.object({
    kind: z.literal('summary'),
    from: utcTimestampSchema,
    to: utcTimestampSchema,
    total: z.int().nonnegative(),
    levels: levelsSchema,
    /** Of all the alerts there are, those that nobody has looked at. */
    unseen: z.int().nonnegative(),
    openCases: z.int().nonnegative(),
    casesWithoutOwner: z.int().nonnegative(),
    silentHosts: z.int().nonnegative(),
    /** Those with more points of risk. */
    hosts: z.array(z.object({ name: z.string(), points: z.number() })).max(MAX_HOSTS),
  }),
  z.object({
    kind: z.literal('week'),
    /** Its Monday. */
    week: weekSchema,
    total: z.int().nonnegative(),
    levels: levelsSchema,
    /** Alerts of the week before. */
    before: z.int().nonnegative(),
    /** Of level high or critical, and still open. */
    openSevere: z.int().nonnegative(),
    /** Closed as a true positive. */
    real: z.int().nonnegative(),
    casesOpened: z.int().nonnegative(),
    casesClosed: z.int().nonnegative(),
    unseen: z.int().nonnegative(),
    openCases: z.int().nonnegative(),
    casesWithoutOwner: z.int().nonnegative(),
    silentHosts: z.int().nonnegative(),
  }),
  z.object({ kind: z.literal('test') }),
]);
export type Content = z.infer<typeof contentSchema>;

/**
 * The same facts without a word that somebody else wrote, for a program that refused them as they
 * were: what it does not take may be in the name of a host (S56-04).
 */
export function withoutNames(content: Content): Record<string, unknown> {
  switch (content.kind) {
    case 'alerts': {
      const alerts = content.alerts.map(({ id, ruleId, level, at }) => ({ id, ruleId, level, at }));
      return { ...content, alerts };
    }
    case 'cases': {
      const changes = content.changes.map(({ id, number, what, resolution }) => {
        return { id, number, what, resolution };
      });
      return { ...content, changes };
    }
    case 'summary': {
      const { hosts: _hosts, ...rest } = content;
      return rest;
    }
    case 'week':
    case 'test':
      return content;
  }
}

const weight = (column: string) =>
  `CASE ${column} ${LEVELS.map((name, i) => `WHEN '${name}' THEN ${i}`).join(' ')} END`;

function countsOf(rows: readonly { level: Level; count: string }[]): LevelCounts {
  return Object.fromEntries(
    rows.filter(({ count }) => count !== '0').map(({ level, count }) => [level, toCount(count)]),
  );
}
const sum = (counts: LevelCounts) => Object.values(counts).reduce((total, n) => total + n, 0);

/** Of these alerts, those that nobody has looked at yet; null when none is left. */
export async function alertsContent(
  client: PoolClient,
  ids: readonly string[],
): Promise<Content | null> {
  const counted = await client.query<{ level: Level; count: string }>(
    `SELECT level, count(*) AS count FROM alerts
      WHERE id = ANY($1::uuid[]) AND status = 'new' GROUP BY level`,
    [ids],
  );
  const levels = countsOf(counted.rows);
  const total = sum(levels);
  if (total === 0) return null;
  const { rows } = await client.query<{
    id: string;
    rule_id: string;
    rule_title: string;
    level: Level;
    host: string | null;
    last_seen: Date;
  }>(
    `SELECT id, rule_id, rule_title, level, host, last_seen FROM alerts
      WHERE id = ANY($1::uuid[]) AND status = 'new'
      ORDER BY ${weight('level')} DESC, first_seen, id LIMIT $2`,
    [ids, MAX_NAMED],
  );
  return {
    kind: 'alerts',
    total,
    levels,
    alerts: rows.map((row) => ({
      id: row.id,
      ruleId: row.rule_id,
      title: row.rule_title,
      level: row.level,
      host: row.host,
      at: row.last_seen.toISOString(),
    })),
  };
}

/** What was done in cases, by the ids of their entries. */
export async function casesContent(
  client: PoolClient,
  entryIds: readonly string[],
): Promise<Content | null> {
  const { rows } = await client.query<{
    id: string;
    number: number;
    title: string;
    made_by: string;
    action: {
      kind: string;
      to?: string | null;
      resolution?: string;
      action?: string;
      state?: string;
    };
  }>(
    `SELECT c.id, c.number, c.title, e.made_by, e.action
       FROM case_entries e JOIN cases c ON c.tenant_id = e.tenant_id AND c.id = e.case_id
      WHERE e.tenant_id = $1 AND e.id = ANY($2::uuid[]) ORDER BY e.seq`,
    [DEFAULT_TENANT_ID, entryIds],
  );
  const changes = rows.flatMap(({ id, number, title, made_by: by, action }) => {
    const change = caseChangeSchema.safeParse({
      id,
      number,
      title,
      what: action.kind === 'ran' ? action.state : action.kind,
      by,
      to: action.kind === 'owner' ? (action.to ?? null) : null,
      resolution: action.resolution ?? null,
      action: action.action ?? null,
    });
    return change.success ? [change.data] : [];
  });
  if (changes.length === 0) return null;
  return { kind: 'cases', total: changes.length, changes: changes.slice(-MAX_NAMED) };
}

/** The week of a Monday, as its report has it (S35), and what is still open. */
export async function weekContent(
  client: PoolClient,
  { week, timeZone }: { week: string; timeZone: string },
  now: Date,
): Promise<Content> {
  const { before, days, to } = daysOfWeek(week, timeZone);
  const { byLevel, before: then, outcome } = await alertsOfWeek(client, before, days, to);
  const cases = await casesDuring(client, { from: days[0]?.from ?? before, to }, 0);
  const { unseen, openCases, casesWithoutOwner } = await waitingNow(client);
  const hosts = await hostStates(client, now);
  const levels = Object.fromEntries(Object.entries(byLevel).filter(([, count]) => count > 0));
  return {
    kind: 'week',
    week,
    total: sum(byLevel),
    levels,
    before: sum(then),
    openSevere: outcome.openSevere,
    real: outcome.truePositive,
    casesOpened: cases.opened,
    casesClosed: cases.closed,
    unseen: sum(unseen),
    openCases,
    casesWithoutOwner,
    silentHosts: hosts.filter(({ status }) => status === 'silent').length,
  };
}

/** The last 24 hours, and what is still open. */
export async function summaryContent(client: PoolClient, now: Date): Promise<Content> {
  const from = new Date(now.getTime() - DAY_MS);
  const counted = await client.query<{ level: Level; count: string }>(
    'SELECT level, count(*) AS count FROM alerts WHERE created_at > $1 GROUP BY level',
    [from],
  );
  const levels = countsOf(counted.rows);
  const open = await client.query<{ unseen: string; cases: string; without_owner: string }>(
    `SELECT (SELECT count(*) FROM alerts WHERE status = 'new') AS unseen,
            (SELECT count(*) FROM cases WHERE tenant_id = $1 AND closed_at IS NULL) AS cases,
            (SELECT count(*) FROM cases
              WHERE tenant_id = $1 AND closed_at IS NULL AND owner_id IS NULL) AS without_owner`,
    [DEFAULT_TENANT_ID],
  );
  const [row] = open.rows;
  const hosts = await hostStates(client, now);
  const atRisk = await listEntities(
    client,
    now,
    { kind: 'host', show: 'risk', offset: 0, limit: MAX_HOSTS },
    (address) => addressFacts(address, NO_COUNTRIES),
  );
  return {
    kind: 'summary',
    from: from.toISOString(),
    to: now.toISOString(),
    total: sum(levels),
    levels,
    unseen: toCount(row?.unseen),
    openCases: toCount(row?.cases),
    casesWithoutOwner: toCount(row?.without_owner),
    silentHosts: hosts.filter(({ status }) => status === 'silent').length,
    hosts: atRisk.items.map(({ name, points }) => ({ name, points })),
  };
}
