/**
 * Holds the server against the ledger of a run, once everything is quiet: no line lost and none
 * stored twice, an alert for each attack that is stored, each thing as the last answer left it,
 * the rule and its exceptions doing what the database says, and the audit log whole.
 */
import { setTimeout as sleep } from 'node:timers/promises';
import { deliver, idOf, isOk, itemsOf, type Json } from './client.js';
import type { Shipment } from './ledger.js';
import {
  BRUTE_RULE,
  SQLI_RULE,
  TRAVERSAL_RULE,
  WEB_SOURCE,
  addressesOf,
  type Line,
} from './lines.js';
import { auditCounts, type Played, type Stage } from './play.js';

/** Something that is not as the ledger says. */
export interface Finding {
  /** Which of the things that are held: `lost`, `twice`, `no-alert`... */
  kind: string;
  detail: string;
}

export interface Compared {
  findings: Finding[];
  /** What was counted, for the report. */
  lines: number;
  stored: number;
  /** Lines that are there more than once because nobody answered their first delivery. */
  resent: number;
  attacks: number;
  alerts: number;
}

const PROBED_EXCEPTIONS = 12;
const BACK_MS = 180_000;

/** Has the rules look at everything that waits, and sends the lines of `probes` with it. */
async function settle(stage: Stage, played: Played, probes: readonly Line[]): Promise<void> {
  const host = 'web-01';
  const token = played.tokens.get(host) ?? '';
  // Dated after everything else, so that the answer comes when nothing waits any more.
  const last = played.writer.web('plain', Date.now() + 2_000);
  const lines = [...probes, last].map(({ text }) => text);
  const until = Date.now() + BACK_MS;
  for (;;) {
    const answer = await deliver(
      stage.base,
      token,
      { source: WEB_SOURCE, host, lines },
      'evaluated',
    );
    if (isOk(answer)) return;
    if (Date.now() > until) throw new Error(`the server takes nothing: ${answer.status}`);
    await sleep(200);
  }
}

interface AlertRow {
  id: string;
  rule_id: string;
  dedup_key: string;
  status: string;
  count: number;
}

const linesOf = (shipments: readonly Shipment[]) =>
  shipments.flatMap((shipment) => shipment.lines.map((line) => ({ line, shipment })));

export async function compare(stage: Stage, played: Played): Promise<Compared> {
  const { ledger, writer, plan, person } = played;
  const findings: Finding[] = [];
  const found = (kind: string, detail: string) => void findings.push({ kind, detail });
  for (const odd of ledger.odd) found('odd-answer', odd);

  // ---- the rule that was turned off and on, and what was left out of it -------------------------
  await settle(stage, played, []);
  const rule = (await person.get(`/rules/${SQLI_RULE}`)).body.rule as Json | undefined;
  const enabled = rule?.enabled === true;
  if (!ledger.sqli.possible.includes(enabled)) {
    found(
      'rule-state',
      `the rule is ${enabled ? 'on' : 'off'}, and the last answer said otherwise`,
    );
  }
  const inForce = new Set(itemsOf(await person.get('/exceptions')).map(idOf));
  for (const { id, state } of ledger.exceptions) {
    const now = inForce.has(id) ? 'active' : 'ended';
    if (!state.possible.includes(now)) found('exception-state', `exception ${id} is ${now}`);
  }
  const probed = ledger.exceptions.slice(-PROBED_EXCEPTIONS);
  const free = writer.web('sqli', Date.now());
  const probes = [free, ...probed.map(({ ip }) => writer.web('sqli', Date.now(), ip))];
  await settle(stage, played, probes);

  // ---- what the database has --------------------------------------------------------------------
  const events = await stage.pool.query<{ name: string; ids: string[] }>(
    `SELECT substring(message from $1) AS name, array_agg(id::text) AS ids
       FROM events WHERE message ~ $1 GROUP BY 1`,
    [writer.names],
  );
  const stored = new Map(events.rows.map(({ name, ids }) => [name, ids]));
  const mine = `%${addressesOf(plan.run)}%`;
  const alerts = await stage.pool.query<AlertRow>(
    `SELECT id::text, rule_id, dedup_key, status, count FROM alerts WHERE dedup_key LIKE $1`,
    [mine],
  );
  const links = await stage.pool.query<{ alert_id: string; event_id: string }>(
    `SELECT e.alert_id::text, e.event_id::text FROM alert_events e
       JOIN alerts a ON a.id = e.alert_id WHERE a.dedup_key LIKE $1`,
    [mine],
  );
  const byKey = new Map<string, AlertRow[]>();
  for (const row of alerts.rows)
    byKey.set(row.dedup_key, [...(byKey.get(row.dedup_key) ?? []), row]);
  const linked = new Map<string, Set<string>>();
  for (const { alert_id, event_id } of links.rows) {
    linked.set(alert_id, (linked.get(alert_id) ?? new Set()).add(event_id));
  }

  // ---- no line lost, none twice -----------------------------------------------------------------
  let resent = 0;
  let attacks = 0;
  for (const { line, shipment } of linesOf(ledger.shipments)) {
    const ids = stored.get(line.token) ?? [];
    const { host } = shipment.delivery;
    if (shipment.acked && ids.length === 0) {
      found('lost', `${line.token} of ${host} was taken and is not stored`);
    }
    // An upload is compared with what is there, so it is once however many times it was sent.
    const most = shipment.upload ? 1 : 1 + shipment.unknown;
    if (ids.length > most) {
      found('twice', `${line.token} of ${host} is stored ${ids.length} times, sent ${most}`);
    }
    if (ids.length > 1) resent += ids.length - 1;

    if (line.kind !== 'traversal' || ids.length === 0) continue;
    attacks += 1;
    const key = `${TRAVERSAL_RULE}|${host}|${line.ip ?? ''}`;
    const raised = byKey.get(key) ?? [];
    if (raised.length === 0) {
      found('no-alert', `${line.token} of ${host} is stored and its attack has no alert`);
      continue;
    }
    const seen = ids.filter((id) => raised.some((alert) => linked.get(alert.id)?.has(id)));
    if (seen.length < ids.length) {
      found(
        'not-evaluated',
        `${line.token}: ${ids.length - seen.length} of its events are in no alert`,
      );
    }
    const counted = raised.reduce((sum, alert) => sum + alert.count, 0);
    if (counted < ids.length) found('count', `${key} counts ${counted} for ${ids.length} events`);
    // A server that was ended looks again at what it had looked at since it last saved its state
    // (ARCHITECTURE §6.3): a match is counted again, and raises a second alert when somebody had
    // closed the first one meanwhile. Without a cut neither can be.
    if (played.cuts.length > 0) continue;
    if (raised.length > 1) found('two-alerts', `${key} has ${raised.length} alerts, with no cut`);
    if (counted > ids.length) {
      found('counted-again', `${key} counts ${counted} for ${ids.length} events, with no cut`);
    }
  }
  for (const { ip, host, shipments } of ledger.brutes) {
    if (!shipments.every(({ acked }) => acked)) continue;
    attacks += 1;
    const key = `${BRUTE_RULE}|source.ip=${ip},host.name=${host}`;
    if (!byKey.has(key))
      found('no-alert', `the failed passwords from ${ip} on ${host} have no alert`);
  }

  // ---- the rule does what the database says -----------------------------------------------------
  const raisedBy = (line: Line) => byKey.has(`${SQLI_RULE}|web-01|${line.ip ?? ''}`);
  if (raisedBy(free) !== enabled) {
    found(
      'rule-acts',
      `the rule is ${enabled ? 'on' : 'off'} and ${raisedBy(free) ? 'raised' : 'raised no'} alert`,
    );
  }
  for (const [n, { id, ip }] of probed.entries()) {
    const line = probes[n + 1];
    if (line === undefined || ip !== line.ip) continue;
    const expected = enabled && !inForce.has(id);
    if (raisedBy(line) !== expected) {
      const state = `${inForce.has(id) ? 'in force' : 'ended'}, with the rule ${enabled ? 'on' : 'off'}`;
      found('exception-acts', `exception ${id} is ${state}: ${raisedBy(line) ? 'an' : 'no'} alert`);
    }
  }

  // ---- each thing as the last answer left it ----------------------------------------------------
  const statusOf = new Map(alerts.rows.map(({ id, status }) => [id, status]));
  for (const alert of ledger.alerts.values()) {
    const status = statusOf.get(alert.id);
    if (alert.inCase || status === undefined) continue;
    if (!alert.possible.includes(status)) {
      found('alert-state', `alert ${alert.id} is ${status}, not ${alert.possible.join(' or ')}`);
    }
  }
  for (const one of ledger.cases) {
    const { body } = await person.get(`/cases/${one.id}`);
    const state = String((body.case as Json | undefined)?.state);
    if (!(one.state.possible as string[]).includes(state)) {
      found('case-state', `case ${one.id} is ${state}, not ${one.state.possible.join(' or ')}`);
    }
    const entries = Array.isArray(body.entries) ? (body.entries as Json[]) : [];
    const texts = entries.map(({ action }) => String((action as Json | undefined)?.text));
    for (const { text, sure } of one.comments) {
      const times = texts.filter((written) => written === text).length;
      if (times > 1 || (sure && times === 0)) {
        found('comment', `a comment of case ${one.id} is there ${times} times`);
      }
    }
  }

  // ---- the audit log ----------------------------------------------------------------------------
  const check = await person.ask('POST', '/audit/check');
  const broken = Array.isArray(check.body.found) ? check.body.found.length : -1;
  if (!isOk(check) || broken !== 0) {
    found('audit-chain', `${check.status} ${JSON.stringify(check.body).slice(0, 400)}`);
  }
  const after = await auditCounts(stage.pool);
  for (const [action, { done, unknown }] of ledger.asked) {
    const written = (after.get(action) ?? 0) - (played.auditBefore.get(action) ?? 0);
    if (written < done || written > done + unknown) {
      found('audit-count', `${action}: ${written} entries for ${done} done and ${unknown} unknown`);
    }
  }
  return {
    findings,
    lines: writer.written,
    stored: stored.size,
    resent,
    attacks,
    alerts: alerts.rows.length,
  };
}
