/**
 * A run in which everything happens at once: machines deliver lines, somebody uploads a file, and
 * people close alerts, work on cases, turn a rule off and on and write exceptions, all from one
 * seed. Meanwhile the stage cuts what it can: it ends the server, restarts the database. What was
 * asked and answered is written in a ledger, and `compare.ts` holds the server against it.
 *
 * It counts things that were done and never the time that they took, so a slow machine plays the
 * same run.
 */
import { setTimeout as sleep } from 'node:timers/promises';
import type { Pool } from 'pg';
import { randomFrom } from '../parsers/deformed.js';
import {
  Person,
  deliver,
  idOf,
  isOk,
  isUnknown,
  itemsOf,
  type Answer,
  type Delivery,
} from './client.js';
import { changed, newLedger, note, type Ledger, type Shipment } from './ledger.js';
import {
  AUTH_SOURCE,
  BRUTE_DELIVERIES,
  SQLI_RULE,
  WEB_SOURCE,
  addressOf,
  addressesOf,
  createWriter,
  type Kind,
  type Line,
  type Writer,
} from './lines.js';

/** Something that the stage can cut. It returns when the server answers again. */
export interface Cut {
  name: string;
  make(): Promise<void>;
}

/** Where the run is played: a server, its database and what can be cut there. */
export interface Stage {
  /** Where its API is, such as `http://127.0.0.1:3000/api`. */
  base: string;
  /** Its database, to look at it from outside. */
  pool: Pool;
  admin: { username: string; password: string };
  cuts: Cut[];
  log(text: string): void;
}

export interface Plan {
  seed: number;
  /** What the names and the addresses of this run have; no other run in the database has it. */
  run: number;
  /** How many do things at once, and how many things each of them does. */
  workers: number;
  rounds: number;
  /** How many cuts there are meanwhile. */
  cuts: number;
}

export interface Played {
  plan: Plan;
  ledger: Ledger;
  writer: Writer;
  /** The tokens of the machines, by host. */
  tokens: ReadonlyMap<string, string>;
  /** Who looks at the end. */
  person: Person;
  /** The cuts that were made, in order. */
  cuts: string[];
  /** How many entries of each kind the audit log had before the run. */
  auditBefore: ReadonlyMap<string, number>;
}

const WEB_HOSTS = ['web-01', 'web-02', 'web-03'];
const AUTH_HOSTS = ['bastion-01', 'bastion-02'];
export const UPLOAD_HOST = 'files-01';
/** Between two tries of what the server did not take. */
const AGAIN_MS = 150;
/** A server that does not come back in this long is a finding of its own. */
const BACK_MS = 180_000;

type Random = () => number;
const below = (random: Random, end: number): number => Math.floor(random() * end);
const oneOf = <T>(random: Random, list: readonly T[]): T | undefined =>
  list[below(random, list.length)];

interface Scene {
  stage: Stage;
  plan: Plan;
  ledger: Ledger;
  writer: Writer;
  tokens: Map<string, string>;
  /** What was sent and has to be sent again. */
  again: Shipment[];
  /** How many cuts are being made now. */
  cutting: number;
  /** How many things the workers have done. */
  done: number;
  /** How many addresses were given to exceptions. */
  excepted: number;
  /** A cut left no server: nobody goes on. */
  failed: boolean;
}

// ---- machines ----------------------------------------------------------------------------------

function kindOf(random: Random): Exclude<Kind, 'brute'> {
  const roll = random();
  return roll < 0.06 ? 'traversal' : roll < 0.12 ? 'sqli' : 'plain';
}

/** Sends it once and writes down what was answered. Whether the server has it now. */
async function send(scene: Scene, shipment: Shipment, person?: Person): Promise<boolean> {
  const { ledger, stage } = scene;
  const { delivery, lines } = shipment;
  let answer: Answer;
  if (shipment.upload) {
    const path = `/ingest/upload?source=${delivery.source}&host=${delivery.host}`;
    answer = await (person as Person).ask('POST', path, lines.map(({ text }) => text).join('\n'));
  } else {
    const token = scene.tokens.get(delivery.host) ?? '';
    answer = await deliver(stage.base, token, delivery);
  }
  ledger.requests += 1;
  if (isOk(answer)) {
    shipment.acked = true;
    const taken = Number(answer.body.accepted) + Number(answer.body.repeated ?? 0);
    if (taken !== lines.length) {
      const said = JSON.stringify(answer.body).slice(0, 400);
      ledger.odd.push(`a delivery of ${lines.length} lines to ${delivery.host}: ${said}`);
    }
    return true;
  }
  if (isUnknown(answer)) {
    shipment.unknown += 1;
    if (answer.status === 0) ledger.unanswered += 1;
  } else if (answer.status !== 429) {
    const said = JSON.stringify(answer.body).slice(0, 300);
    ledger.odd.push(`a delivery to ${delivery.host}: ${answer.status} ${said}`);
    // Sending it again would be answered the same.
    shipment.acked = true;
    return true;
  }
  return false;
}

function shipmentOf(scene: Scene, delivery: Delivery, lines: Line[], upload = false): Shipment {
  const shipment = { delivery, lines, upload, acked: false, unknown: 0 };
  scene.ledger.shipments.push(shipment);
  return shipment;
}

async function ship(scene: Scene, random: Random): Promise<void> {
  const host = oneOf(random, WEB_HOSTS) ?? '';
  const at = Date.now();
  const lines = Array.from({ length: 1 + below(random, 30) }, () =>
    scene.writer.web(kindOf(random), at),
  );
  const delivery = { source: WEB_SOURCE, host, lines: lines.map(({ text }) => text) };
  const shipment = shipmentOf(scene, delivery, lines);
  if (!(await send(scene, shipment))) scene.again.push(shipment);
}

/** Sends one until the server has it, as a shipper does before it sends what comes next. */
async function sendUntilTaken(scene: Scene, shipment: Shipment, person?: Person): Promise<void> {
  const until = Date.now() + BACK_MS;
  while (!(await send(scene, shipment, person))) {
    if (Date.now() > until) {
      scene.again.push(shipment);
      return;
    }
    await sleep(AGAIN_MS);
  }
}

async function brute(scene: Scene, random: Random): Promise<void> {
  const host = oneOf(random, AUTH_HOSTS) ?? '';
  const lines = scene.writer.brute(host, Date.now());
  const each = lines.length / BRUTE_DELIVERIES;
  const shipments: Shipment[] = [];
  for (let from = 0; from < lines.length; from += each) {
    const some = lines.slice(from, from + each);
    const delivery = { source: AUTH_SOURCE, host, lines: some.map(({ text }) => text) };
    shipments.push(shipmentOf(scene, delivery, some));
  }
  scene.ledger.brutes.push({ ip: lines[0]?.ip ?? '', host, shipments });
  for (const shipment of shipments) await sendUntilTaken(scene, shipment);
}

async function upload(scene: Scene, random: Random, person: Person): Promise<void> {
  const at = Date.now();
  const lines = Array.from({ length: 5 + below(random, 40) }, () =>
    scene.writer.web(kindOf(random), at),
  );
  const delivery = { source: WEB_SOURCE, host: UPLOAD_HOST, lines: lines.map(({ text }) => text) };
  await sendUntilTaken(scene, shipmentOf(scene, delivery, lines, true), person);
}

async function sendAgain(scene: Scene, person: Person): Promise<void> {
  const shipment = scene.again.shift();
  if (shipment === undefined) return;
  if (!(await send(scene, shipment, person))) scene.again.push(shipment);
}

// ---- people ------------------------------------------------------------------------------------

/** Learns of the alerts of this run that it did not know. */
async function look(scene: Scene, person: Person): Promise<void> {
  const { ledger, plan } = scene;
  const answer = await person.get('/alerts?limit=100');
  ledger.requests += 1;
  const mine = addressesOf(plan.run);
  for (const alert of itemsOf(answer)) {
    const id = idOf(alert);
    if (ledger.alerts.has(id) || !String(alert.dedupKey).includes(mine)) continue;
    ledger.alerts.set(id, { id, possible: [String(alert.status)], busy: false, inCase: false });
  }
}

const freeAlerts = ({ alerts }: Ledger) =>
  [...alerts.values()].filter(({ busy, inCase }) => !busy && !inCase);

async function triage(scene: Scene, random: Random, person: Person): Promise<void> {
  const { ledger } = scene;
  const alert = oneOf(random, freeAlerts(ledger));
  if (alert === undefined) return look(scene, person);
  alert.busy = true;
  const status = oneOf(random, ['acknowledged', 'closed', 'new']) ?? 'new';
  const body = status === 'closed' ? { status, resolution: 'benign' } : { status };
  const answer = await person.ask('PATCH', `/alerts/${alert.id}`, body);
  note(ledger, 'alert.triage', answer, `PATCH /alerts ${status}`);
  changed(alert, status, answer);
  alert.busy = false;
}

async function workOnCase(scene: Scene, random: Random, person: Person): Promise<void> {
  const { ledger } = scene;
  const roll = random();
  const one = oneOf(random, ledger.cases);
  if (one === undefined || roll < 0.3) {
    const alerts = freeAlerts(ledger).slice(0, below(random, 3));
    for (const alert of alerts) alert.inCase = true;
    const title = `Case ${ledger.cases.length + 1} of run ${scene.plan.run}`;
    const alertIds = alerts.map(({ id }) => id);
    const answer = await person.ask('POST', '/cases', { title, alertIds });
    if (note(ledger, 'case.open', answer, 'POST /cases')) {
      const id = idOf(answer.body.case);
      ledger.cases.push({ id, comments: [], state: { possible: ['open'], busy: false } });
    }
    return;
  }
  if (roll < 0.75) {
    const text = `Comment ${one.comments.length + 1} of ${one.id}, ${below(random, 1e9)}`;
    const comment = { text, sure: false };
    one.comments.push(comment);
    const answer = await person.ask('POST', `/cases/${one.id}/comments`, { text });
    comment.sure = note(ledger, 'case.comment', answer, 'POST /cases/comments');
    // A comment that the server refused was never written.
    if (!comment.sure && !isUnknown(answer)) one.comments.splice(one.comments.indexOf(comment), 1);
    return;
  }
  if (one.state.busy) return;
  one.state.busy = true;
  const closes = random() < 0.5;
  const answer = closes
    ? await person.ask('POST', `/cases/${one.id}/close`, { resolution: 'benign', summary: 'Ours.' })
    : await person.ask('POST', `/cases/${one.id}/reopen`);
  note(ledger, closes ? 'case.close' : 'case.reopen', answer, 'POST /cases/close or reopen');
  changed(one.state, closes ? 'closed' : 'open', answer);
  one.state.busy = false;
}

async function toggle(scene: Scene, random: Random, person: Person): Promise<void> {
  const { sqli } = scene.ledger;
  if (sqli.busy) return;
  sqli.busy = true;
  const enabled = random() < 0.5;
  const answer = await person.ask('PATCH', `/rules/${SQLI_RULE}`, { enabled });
  note(scene.ledger, 'rule.update', answer, 'PATCH /rules');
  changed(sqli, enabled, answer);
  sqli.busy = false;
}

/** The address that exception number `n` of a run leaves out: none of its lines has it. */
export const exceptedAddress = (run: number, n: number): string => addressOf(run, 2 ** 35 + n);

async function except(scene: Scene, random: Random, person: Person): Promise<void> {
  const { ledger, plan } = scene;
  const active = ledger.exceptions.filter(
    ({ state }) => !state.busy && state.possible[0] === 'active',
  );
  const one = oneOf(random, active);
  if (one !== undefined && random() < 0.4) {
    one.state.busy = true;
    const answer = await person.ask('POST', `/exceptions/${one.id}/end`);
    note(ledger, 'exception.end', answer, 'POST /exceptions/end');
    changed(one.state, 'ended', answer);
    one.state.busy = false;
    return;
  }
  scene.excepted += 1;
  const ip = exceptedAddress(plan.run, scene.excepted);
  const conditions = [{ field: 'source.ip', kind: 'is', values: [ip] }];
  const body = { ruleId: SQLI_RULE, conditions, reason: `Run ${plan.run}`, days: 30 };
  const answer = await person.ask('POST', '/exceptions', body);
  if (note(ledger, 'exception.create', answer, 'POST /exceptions')) {
    const id = idOf(answer.body.exception);
    ledger.exceptions.push({ id, ip, state: { possible: ['active'], busy: false } });
  }
}

/** Things that somebody looks at meanwhile. None of them may fail. */
const PAGES = [
  '/alerts?limit=50&status=new',
  '/alerts?limit=20&level=high,critical',
  '/events?limit=50',
  '/events?limit=20&q=passwd',
  '/cases',
  '/exceptions',
  '/hosts',
  '/entities?kind=host',
  '/noise',
  '/cases/loose-alerts',
];

async function read(scene: Scene, random: Random, person: Person): Promise<void> {
  const path = oneOf(random, PAGES) ?? '';
  const answer = await person.get(path);
  scene.ledger.requests += 1;
  if (isOk(answer)) return;
  if (answer.status === 0) scene.ledger.unanswered += 1;
  // While something is cut the server may say that it cannot now, and nothing else.
  const expected = scene.cutting > 0 && (answer.status === 0 || answer.status === 503);
  if (!expected) {
    const said = JSON.stringify(answer.body).slice(0, 200);
    scene.ledger.odd.push(
      `GET ${path}: ${answer.status} ${said}${scene.cutting > 0 ? ' (during a cut)' : ''}`,
    );
  }
}

// ---- the run -----------------------------------------------------------------------------------

/** How many entries of each kind the audit log has. */
export async function auditCounts(pool: Pool): Promise<Map<string, number>> {
  const { rows } = await pool.query<{ action: string; n: number }>(
    `SELECT action, count(*)::int AS n FROM audit_log GROUP BY action`,
  );
  return new Map(rows.map(({ action, n }) => [action, n]));
}

/** Signs in, also when the server is not there yet. */
export async function signedIn(stage: Stage): Promise<Person> {
  const person = new Person(stage.base, stage.admin.username, stage.admin.password);
  const until = Date.now() + BACK_MS;
  for (;;) {
    const answer = await person.signIn();
    if (isOk(answer)) return person;
    if (Date.now() > until) {
      throw new Error(`nobody can sign in: ${answer.status} ${JSON.stringify(answer.body)}`);
    }
    await sleep(AGAIN_MS);
  }
}

async function worker(scene: Scene, index: number): Promise<void> {
  const random = randomFrom(scene.plan.seed * 1009 + index);
  const person = await signedIn(scene.stage);
  for (let round = 0; round < scene.plan.rounds && !scene.failed; round += 1) {
    const roll = random();
    if (scene.again.length > 0 && roll < 0.2) await sendAgain(scene, person);
    else if (roll < 0.4) await ship(scene, random);
    else if (roll < 0.45) await brute(scene, random);
    else if (roll < 0.5) await upload(scene, random, person);
    else if (roll < 0.68) await triage(scene, random, person);
    else if (roll < 0.8) await workOnCase(scene, random, person);
    else if (roll < 0.86) await toggle(scene, random, person);
    else if (roll < 0.92) await except(scene, random, person);
    else if (roll < 0.95) await look(scene, person);
    else await read(scene, random, person);
    // What is asked during a cut is asked, and is not of the share of the run that a cut waits
    // for: a server that takes long to come back does not use the run up.
    if (scene.cutting === 0) scene.done += 1;
    else {
      round -= 1;
      await sleep(AGAIN_MS);
    }
  }
}

/** Makes the cuts of the plan, each when the workers have done its share of the run. */
async function cutter(scene: Scene, working: Promise<unknown>, made: string[]): Promise<void> {
  const { plan, stage } = scene;
  const random = randomFrom(plan.seed * 7919 + 13);
  const total = plan.workers * plan.rounds;
  let ended = false;
  void working.finally(() => (ended = true));
  for (let n = 1; n <= plan.cuts && stage.cuts.length > 0; n += 1) {
    const at = Math.floor((total * n) / (plan.cuts + 1));
    while (scene.done < at && !ended) await sleep(20);
    if (ended) return;
    const cut = oneOf(random, stage.cuts);
    if (cut === undefined) return;
    scene.cutting += 1;
    stage.log(`cut ${n}: ${cut.name}, after ${scene.done} of ${total}`);
    try {
      await cut.make();
      made.push(cut.name);
    } catch (err) {
      scene.failed = true;
      throw err;
    } finally {
      scene.cutting -= 1;
    }
  }
}

export async function play(stage: Stage, plan: Plan): Promise<Played> {
  const ledger = newLedger();
  const writer = createWriter(plan.run);
  const person = await signedIn(stage);
  const tokens = new Map<string, string>();
  for (const [hosts, source] of [
    [WEB_HOSTS, WEB_SOURCE],
    [AUTH_HOSTS, AUTH_SOURCE],
  ] as const) {
    for (const host of hosts) {
      const label = `at once ${plan.run} ${host}`;
      const answer = await person.ask('POST', '/tokens', {
        label,
        sources: [source],
        hosts: [host],
      });
      if (!isOk(answer)) throw new Error(`no token for ${host}: ${JSON.stringify(answer.body)}`);
      tokens.set(host, String(answer.body.secret));
    }
  }
  // The rule that is turned off and on begins as the ledger says, whatever a run before left.
  await person.ask('PATCH', `/rules/${SQLI_RULE}`, { enabled: true });
  const auditBefore = await auditCounts(stage.pool);

  const scene: Scene = {
    stage,
    plan,
    ledger,
    writer,
    tokens,
    again: [],
    cutting: 0,
    done: 0,
    excepted: 0,
    failed: false,
  };
  const cuts: string[] = [];
  const working = Promise.all(Array.from({ length: plan.workers }, (_, n) => worker(scene, n)));
  await Promise.all([working, cutter(scene, working, cuts)]);

  // What was not taken is sent until it is, as the shippers do.
  const until = Date.now() + BACK_MS;
  while (scene.again.length > 0 && Date.now() < until) {
    await sendAgain(scene, person);
    if (scene.again.length > 0) await sleep(AGAIN_MS);
  }
  if (scene.again.length > 0) ledger.odd.push(`${scene.again.length} deliveries were never taken`);
  return { plan, ledger, writer, tokens, person, cuts, auditBefore };
}
