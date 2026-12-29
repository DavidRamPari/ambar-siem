/**
 * PostgreSQL `AlertSink` (ARCHITECTURE §2.3, §7) with the same deduplication and
 * suppression rules as the in-memory sink (S0-08):
 *
 * - a candidate folds into the open (`new` or `acknowledged`) alert with the same dedup key
 *   that is of the same run, no more than 15 minutes after or before it (`same-run.ts`), and
 *   into the one that was seen last when there are several: `count` + 1,
 *   `firstSeen`/`lastSeen` widened, entities merged (at most 100 of each kind,
 *   `alert-names.ts`), events linked (at most 100 per alert);
 * - otherwise it creates a new alert.
 *
 * One `upsert` call is one transaction. A transaction-level advisory lock serializes
 * sinks across processes (the server and `npm run ingest` or `npm run demo` writing to
 * the same database), and the lock on the open alerts makes a concurrent triage (closing an
 * alert) either wait for the fold or be seen by it. Both take them by id, so that neither has
 * one that the other waits for. Candidates are applied in memory, in order, then written with
 * one statement per kind of change.
 */
import { ALERT_SUPPRESSION_WINDOW_MS, MAX_ALERT_EVENTS, type Alert } from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { v7 as uuidv7 } from 'uuid';
import { queueAlerts } from '../notify/queue.js';
import { isSameRun, lastSeenOf } from '../pipeline/same-run.js';
import type { AlertCandidate, AlertSink } from '../pipeline/types.js';
import { addNames, namesOf, namesToKeep, type AlertNames } from './alert-names.js';
import { countLeftOut } from './exceptions.js';
import { ALERT_COLUMNS, alertFromRow, alertToRecord, type AlertRow } from './rows.js';
import { withTransaction } from './sql.js';

/** Key of the advisory lock every alert sink takes (any constant bigint works). */
export const ALERT_SINK_LOCK_KEY = 0x63656e74696e656cn; // "centinel" in ASCII

export interface PgAlertSinkOptions {
  /** Wall clock for `createdAt`, `updatedAt` and `matchedAt` (never detection). */
  now?: () => Date;
  newId?: () => string;
  /**
   * The events are of days in which Ámbar is told to have been there, as the ones of the demo:
   * their alerts are matched when their last event says.
   */
  asItHappened?: boolean;
}

/** An alert being changed by the current `upsert` call. */
interface Working {
  alert: Alert;
  /** Every name that it has had, until it is written with those that it holds. */
  names: AlertNames;
  /** Created in this call (inserted at the end) rather than loaded. */
  isNew: boolean;
  /** Nobody was told of it before this call. */
  untold: boolean;
  /** Somebody has to be told: any of its candidates of this call is of now (S80). */
  tells: boolean;
  /**
   * Event ids of the candidates of this call, in order. Of those that it has no more than
   * `MAX_ALERT_EVENTS` can be among them, so twice as many are enough to choose from.
   */
  offered: Set<string>;
}

const iso = (value: string) => new Date(value).toISOString();
const earliest = (a: string, b: string) => (Date.parse(a) <= Date.parse(b) ? a : b);
const latest = (a: string, b: string) => (Date.parse(a) >= Date.parse(b) ? a : b);

function offer({ offered }: Working, eventIds: readonly string[]): void {
  for (const id of eventIds) {
    if (offered.size >= 2 * MAX_ALERT_EVENTS) return;
    offered.add(id);
  }
}

/** The events that each alert is given now: none that it has, and not more than it can have. */
async function linksOf(
  client: PoolClient,
  touched: readonly Working[],
): Promise<{ alertIds: string[]; eventIds: string[] }> {
  const linked = new Map(touched.map(({ alert }) => [alert.id, new Set<string>()]));
  const known = touched.filter(({ isNew }) => !isNew).map(({ alert }) => alert.id);
  if (known.length > 0) {
    const { rows } = await client.query<{ alert_id: string; event_id: string }>(
      'SELECT alert_id, event_id FROM alert_events WHERE alert_id = ANY($1::uuid[])',
      [known],
    );
    for (const { alert_id, event_id } of rows) linked.get(alert_id)?.add(event_id);
  }
  const alertIds: string[] = [];
  const eventIds: string[] = [];
  for (const { alert, offered } of touched) {
    const has = linked.get(alert.id) ?? new Set();
    const more = [...offered].filter((id) => !has.has(id));
    for (const id of more.slice(0, Math.max(0, MAX_ALERT_EVENTS - has.size))) {
      alertIds.push(alert.id);
      eventIds.push(id);
    }
  }
  return { alertIds, eventIds };
}

/**
 * The open alerts that any of the candidates can fold into, by their dedup key and locked until
 * the transaction ends.
 */
async function loadOpenAlerts(
  client: PoolClient,
  candidates: readonly AlertCandidate[],
): Promise<Map<string, Working[]>> {
  const from = candidates.map(({ firstSeen }) => firstSeen).reduce(earliest);
  const to = candidates.some(({ lookedBack }) => lookedBack)
    ? null
    : candidates.map(({ lastSeen }) => lastSeen).reduce(latest);
  const near = (time: string, by: number) => new Date(Date.parse(time) + by).toISOString();
  const { rows } = await client.query<AlertRow & { untold: boolean }>(
    `SELECT ${ALERT_COLUMNS}, a.untold FROM alerts a
      WHERE a.dedup_key = ANY($1::text[]) AND a.status <> 'closed'
        AND a.last_seen >= $2 AND ($3::timestamptz IS NULL OR a.first_seen <= $3)
      ORDER BY a.id FOR NO KEY UPDATE`,
    [
      [...new Set(candidates.map(({ dedupKey }) => dedupKey))],
      near(from, -ALERT_SUPPRESSION_WINDOW_MS),
      to === null ? null : near(to, ALERT_SUPPRESSION_WINDOW_MS),
    ],
  );
  const open = new Map<string, Working[]>();
  for (const row of rows) {
    const alert = alertFromRow(row);
    const working = {
      alert,
      names: namesOf(alert.entities),
      isNew: false,
      untold: row.untold,
      tells: false,
      offered: new Set<string>(),
    };
    addTo(open, row.dedup_key, working);
  }
  return open;
}

function addTo(open: Map<string, Working[]>, dedupKey: string, working: Working): void {
  const same = open.get(dedupKey);
  if (same === undefined) open.set(dedupKey, [working]);
  else same.push(working);
}

const INSERT_ALERTS = `
INSERT INTO alerts (
  id, rule_id, rule_title, rule_type, level, status, resolution, note, dedup_key, group_key,
  host, techniques, tactics, entities, first_seen, last_seen, matched_at, count, author,
  rule_url, license, created_at, updated_at, untold
)
SELECT
  id, rule_id, rule_title, rule_type, level, status, resolution, note, dedup_key, group_key,
  host, techniques, tactics, entities, first_seen, last_seen, matched_at, count, author,
  rule_url, license, created_at, updated_at, untold
FROM jsonb_to_recordset($1::jsonb) AS r(
  id uuid, rule_id text, rule_title text, rule_type text, level text, status text,
  resolution text, note text, dedup_key text, group_key text, host text, techniques text[],
  tactics text[], entities jsonb, first_seen timestamptz, last_seen timestamptz,
  matched_at timestamptz, count integer, author text, rule_url text, license text,
  created_at timestamptz, updated_at timestamptz, untold boolean
)`;

const UPDATE_ALERTS = `
UPDATE alerts AS a
   SET count = r.count, first_seen = r.first_seen, last_seen = r.last_seen,
       matched_at = r.matched_at, entities = r.entities, updated_at = r.updated_at,
       untold = r.untold
  FROM jsonb_to_recordset($1::jsonb) AS r(
    id uuid, count integer, first_seen timestamptz, last_seen timestamptz,
    matched_at timestamptz, entities jsonb, updated_at timestamptz, untold boolean
  )
 WHERE a.id = r.id`;

const INSERT_LINKS = `
INSERT INTO alert_events (alert_id, event_id)
SELECT * FROM unnest($1::uuid[], $2::uuid[])
ON CONFLICT DO NOTHING`;

export function createPgAlertSink(pool: Pool, options: PgAlertSinkOptions = {}): AlertSink {
  const now = options.now ?? (() => new Date());
  const newId = options.newId ?? (() => uuidv7());
  const matchedAt = (lastSeen: string, clock: string) => (options.asItHappened ? lastSeen : clock);

  function create(candidate: AlertCandidate, timestamp: string): Working {
    const { rule } = candidate;
    const working: Working = {
      alert: {
        id: newId(),
        ruleId: rule.id,
        ruleTitle: rule.title,
        ruleType: rule.type,
        level: rule.level,
        status: 'new',
        resolution: null,
        note: null,
        dedupKey: candidate.dedupKey,
        groupKey: candidate.groupKey,
        host: candidate.host,
        techniques: [...rule.techniques],
        tactics: [...rule.tactics],
        entities: candidate.entities,
        firstSeen: iso(candidate.firstSeen),
        lastSeen: iso(candidate.lastSeen),
        matchedAt: matchedAt(iso(candidate.lastSeen), timestamp),
        count: 1,
        author: rule.author,
        ruleUrl: rule.url,
        license: rule.license,
        createdAt: timestamp,
        updatedAt: timestamp,
      },
      names: namesOf(candidate.entities),
      isNew: true,
      untold: true,
      tells: candidate.untold !== true,
      offered: new Set(),
    };
    offer(working, candidate.eventIds);
    return working;
  }

  function fold(working: Working, candidate: AlertCandidate, timestamp: string): void {
    const { alert } = working;
    const lastSeen = latest(alert.lastSeen, iso(candidate.lastSeen));
    working.alert = {
      ...alert,
      count: alert.count + 1,
      firstSeen: earliest(alert.firstSeen, iso(candidate.firstSeen)),
      lastSeen,
      matchedAt: matchedAt(lastSeen, timestamp),
      updatedAt: timestamp,
    };
    if (candidate.untold !== true) working.tells = true;
    addNames(working.names, candidate.entities);
    offer(working, candidate.eventIds);
  }

  async function write(client: PoolClient, touched: readonly Working[]): Promise<void> {
    const inserted = touched
      .filter((w) => w.isNew)
      .map((w) => ({ ...alertToRecord(w.alert), untold: !w.tells }));
    const updated = touched
      .filter((w) => !w.isNew)
      .map(({ alert, untold, tells }) => ({
        id: alert.id,
        count: alert.count,
        first_seen: alert.firstSeen,
        last_seen: alert.lastSeen,
        matched_at: alert.matchedAt,
        entities: alert.entities,
        updated_at: alert.updatedAt,
        untold: untold && !tells,
      }));
    if (inserted.length > 0) await client.query(INSERT_ALERTS, [JSON.stringify(inserted)]);
    if (updated.length > 0) await client.query(UPDATE_ALERTS, [JSON.stringify(updated)]);
    // In the same transaction: whoever has to know of an alert is never forgotten.
    const news = touched.filter((w) => w.untold && w.tells).map((w) => w.alert);
    await queueAlerts(client, news, now());
    const { alertIds, eventIds } = await linksOf(client, touched);
    if (alertIds.length > 0) await client.query(INSERT_LINKS, [alertIds, eventIds]);
  }

  return {
    async upsert(candidates, leftOut = []) {
      if (candidates.length === 0 && leftOut.length === 0) return { created: [], updated: [] };
      const timestamp = now().toISOString();
      return withTransaction(pool, async (client) => {
        await client.query('SELECT pg_advisory_xact_lock($1)', [ALERT_SINK_LOCK_KEY.toString()]);
        if (leftOut.length > 0) await countLeftOut(client, leftOut);
        if (candidates.length === 0) return { created: [], updated: [] };
        const current = await loadOpenAlerts(client, candidates);
        /** Every alert this call changes, in order of first change (Set keeps insertion order). */
        const touched = new Set<Working>();
        for (const candidate of candidates) {
          const open = current.get(candidate.dedupKey) ?? [];
          const near = open.filter(({ alert }) => isSameRun(alert, candidate));
          const working = lastSeenOf(near, ({ alert }) => alert);
          if (working !== undefined) {
            fold(working, candidate, timestamp);
            touched.add(working);
          } else {
            const created = create(candidate, timestamp);
            addTo(current, candidate.dedupKey, created);
            touched.add(created);
          }
        }
        const all = [...touched];
        const entities = await namesToKeep(
          client,
          all.map(({ names }) => names),
        );
        for (const [i, working] of all.entries()) {
          working.alert = { ...working.alert, entities: entities[i] ?? working.alert.entities };
        }
        await write(client, all);
        return {
          created: all.filter((w) => w.isNew).map((w) => w.alert),
          updated: all.filter((w) => !w.isNew).map((w) => w.alert),
        };
      });
    },
  };
}
