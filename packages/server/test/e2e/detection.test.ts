/**
 * End-to-end detection (PLAN S4, ARCHITECTURE §13): loggen's `--small` sample → the real
 * pipeline (parsers, PostgreSQL event store, detector with persisted rule flags, PostgreSQL
 * alert sink) → alerts in a throwaway schema, compared with the ground truth. Every
 * scenario must raise each of its expected alerts; background traffic alone may raise at
 * most two `high` or `critical` alerts. At the end, one scenario becomes a case (S33), with
 * something to do and an address that another program blocks (S36).
 */
import { join } from 'node:path';
import {
  DEFAULT_SEED,
  DEFAULT_START,
  generate,
  type GeneratedLine,
  type GenerationResult,
} from '@centinela/loggen';
import {
  actionBodySchema,
  actionCreatedSchema,
  caseDetailSchema,
  caseGuidesSchema,
  caseNearSchema,
  type CaseDetail,
} from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { findEntities, listEntities, riskReasons } from '../../src/db/entities.js';
import { checkScenarios, type ScenarioResult } from '../../src/db/ground-truth.js';
import { createDetector } from '../../src/detection/index.js';
import { repoRoot } from '../../src/paths.js';
import { createPipeline } from '../../src/pipeline/index.js';
import { replayFiles, type ReplayResult } from '../../src/pipeline/replay.js';
import { createRuleCatalog } from '../../src/pipeline/rule-catalog.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

/** At most this many high/critical alerts may come from background traffic (PLAN S4). */
const MAX_BACKGROUND_HIGH = 2;

/**
 * What names a stored event's line: the line itself, which parsers store as `message`; for
 * a journal entry, whose `message` is its MESSAGE, the entry's cursor (S15).
 */
function evidenceOf(line: GeneratedLine): string {
  if (line.file !== 'journal') return line.text;
  const { __CURSOR: cursor } = JSON.parse(line.text) as { __CURSOR?: unknown };
  return typeof cursor === 'string' ? cursor : line.text;
}

/**
 * Vitest hides `console.log` output of passing tests by default; the detection summary is
 * part of the acceptance criteria, so it is written straight to stdout.
 */
function report(line: string): void {
  process.stdout.write(`${line}\n`);
}

describe('end-to-end detection: loggen --small through the pipeline and PostgreSQL', () => {
  let db: TestDatabase;
  let sample: GenerationResult;
  let replay: ReplayResult;
  let results: ScenarioResult[];

  beforeAll(async () => {
    db = await createTestDatabase();
    sample = generate({
      seed: DEFAULT_SEED,
      days: 3,
      startMs: Date.parse(DEFAULT_START),
      small: true,
    });
    const engine = createDetector({ rulesDir: join(repoRoot, 'rules') });
    const rules = createRuleCatalog({ engine, pool: db.pool });
    const pipeline = createPipeline({ pool: db.pool, detector: engine, rules });
    replay = await replayFiles(
      pipeline,
      sample.files.map((file) => ({
        path: file.path,
        source: file.source,
        host: file.host,
        lines: file.content.split('\n'),
      })),
    );
    results = await checkScenarios(db.pool, sample.groundTruth.scenarios, rules.list());
  }, 120_000);
  afterAll(() => db.cleanup());

  it('stores every generated line as an event', async () => {
    expect(replay.rejected).toBe(0);
    expect(replay.accepted).toBe(sample.lines.length);
    const { rows } = await db.pool.query<{ count: string }>('SELECT count(*) FROM events');
    expect(Number(rows[0]?.count)).toBe(sample.lines.length);
  });

  it('covers the Linux, web and Windows hosts', async () => {
    const hosts = new Set(sample.groundTruth.scenarios.map((s) => s.host));
    expect([...hosts].sort()).toEqual([
      'app-01',
      'bastion-01',
      'db-01',
      'web-01',
      'web-02',
      'ws-0142',
      'ws-0187',
    ]);
    const { rows } = await db.pool.query<{ source: string; count: string }>(
      'SELECT source, count(*) AS count FROM events GROUP BY source ORDER BY source',
    );
    expect(rows.map((row) => row.source)).toEqual([
      'journald',
      'linux_auth',
      'nginx_access',
      'sysmon',
      'windows_event',
    ]);
  });

  it('detects every ground-truth scenario with each expected rule', () => {
    const detected = results.filter((r) => r.detected).length;
    report(`detected ${detected}/${results.length} scenarios`);
    const missing = results.flatMap((r) =>
      r.rules.filter((rule) => rule.alerts === 0).map((rule) => `${r.id} → ${rule.expected}`),
    );
    expect(missing).toEqual([]);
    expect(detected).toBe(sample.groundTruth.scenarios.length);
  });

  it(`raises at most ${MAX_BACKGROUND_HIGH} high or critical alerts from background traffic`, async () => {
    // Map each stored event back to its line, and so to its scenario.
    const scenarioOf = new Map<string, string | null>();
    for (const line of sample.lines) scenarioOf.set(evidenceOf(line), line.scenario);
    expect(scenarioOf.size).toBe(sample.lines.length);

    const { rows } = await db.pool.query<{ id: string; rule_title: string; messages: string[] }>(
      `SELECT a.id, a.rule_title,
              array_agg(COALESCE(named_fields(e.fields, e.fields_version)->>'journald.cursor',
                                 e.message)) AS messages
         FROM alerts a
         JOIN alert_events ae ON ae.alert_id = a.id
         JOIN events e ON e.id = ae.event_id
        WHERE a.level IN ('high', 'critical')
        GROUP BY a.id, a.rule_title`,
    );
    expect(rows.length).toBeGreaterThan(0);
    const background = rows.filter((row) =>
      row.messages.every((message) => (scenarioOf.get(message) ?? null) === null),
    );
    report(`${background.length} high/critical alerts from background traffic`);
    const titles = background.map((row) => row.rule_title).join(', ');
    expect(background.length, titles).toBeLessThanOrEqual(MAX_BACKGROUND_HIGH);
  });

  describe('the alerts under who they are about (S28)', () => {
    const now = new Date(Date.parse(DEFAULT_START) + 3 * 24 * 60 * 60 * 1000);
    const nowhere = () => ({ network: 'documentation' as const, country: null });
    const everyone = { show: 'all' as const, offset: 0, limit: 200 };

    it('has each scenario together under its host, with its users and addresses', async () => {
      const ruleIds = new Map(
        results.map(({ id, rules }) => [id, rules.map(({ ruleId }) => ruleId)]),
      );
      expect(sample.groundTruth.scenarios).toHaveLength(24);
      for (const { id, host } of sample.groundTruth.scenarios) {
        const reasons = await riskReasons(db.pool, now, { kind: 'host', name: host });
        const missing = ruleIds
          .get(id)
          ?.filter((ruleId) => !reasons.some((reason) => reason.ruleId === ruleId));
        expect(missing, id).toEqual([]);
        const [entity] = await findEntities(db.pool, now, [{ kind: 'host', name: host }], nowhere);
        expect(entity?.points, id).toBe(reasons.reduce((sum, { points }) => sum + points, 0));
      }
    });

    it('lists the people who were there, and none of the names that were only tried', async () => {
      const users = await listEntities(db.pool, now, { kind: 'user', ...everyone }, nowhere);
      const names = users.items.map(({ name }) => name);
      expect(names).toEqual(
        expect.arrayContaining(['deploy', 'intern', 'inventario', 'j.mamani', 'm.condori']),
      );
      const { rows } = await db.pool.query<{ name: string }>(
        `SELECT DISTINCT user_name AS name FROM events WHERE user_name IS NOT NULL`,
      );
      // The sprays of the demo try names such as oracle, postgres and administrador.
      expect(rows.length).toBeGreaterThan(names.length + 10);
      for (const tried of ['oracle', 'postgres', 'administrador', 'root', 'SYSTEM']) {
        expect(names).not.toContain(tried);
      }
    });
  });

  it('links each alert to stored events', async () => {
    const { rows } = await db.pool.query<{ orphans: string }>(
      `SELECT count(*) AS orphans FROM alert_events ae
        WHERE NOT EXISTS (SELECT 1 FROM events e WHERE e.id = ae.event_id)`,
    );
    expect(Number(rows[0]?.orphans)).toBe(0);
  });

  // The last one: it closes the alerts of a scenario.
  it('ends a scenario as a case with its whole timeline (S33, S36)', async () => {
    const ID = 'java-app-rce';
    const scenario = sample.groundTruth.scenarios.find(({ id }) => id === ID);
    const rules = results.find(({ id }) => id === ID)?.rules.map(({ ruleId }) => ruleId) ?? [];
    expect(rules.length).toBeGreaterThan(5);
    const told: string[] = [];
    const { app, deps } = createTestApp({
      pool: db.pool,
      responder: {
        fetch: (_url, { body = '' }) => {
          told.push(body);
          return Promise.resolve(new Response(null, { status: 204 }));
        },
      },
    });
    const post = async (path: string, body: object, status = 200): Promise<CaseDetail> =>
      caseDetailSchema.parse((await request(app).post(path).send(body).expect(status)).body);

    // Somebody opens one of its alerts, and what goes with it is offered.
    const { rows } = await db.pool.query<{ id: string }>(
      `SELECT id FROM alerts WHERE host = $1 AND rule_id = $2`,
      [scenario?.host, rules[0]],
    );
    const first = rows[0]?.id ?? '';
    const near = caseNearSchema.parse(
      (await request(app).get(`/api/cases/near?alert=${first}`).expect(200)).body,
    );
    const { case: found } = await post(
      '/api/cases',
      { title: 'Somebody runs programs as the inventory', alertIds: [first] },
      201,
    );
    const act = (what: string, body: object) => post(`/api/cases/${found.id}/${what}`, body);
    await act('alerts', { alertIds: near.alerts.map(({ id }) => id) });
    await act('comments', { text: 'app-01 is off the network.' });

    // What the guides of its rules say to do, one step of which is done.
    const { items: guides } = caseGuidesSchema.parse(
      (await request(app).get(`/api/cases/${found.id}/guides?lang=en`).expect(200)).body,
    );
    expect(guides.length).toBeGreaterThan(0);
    const { ruleId = '', steps = [] } = guides[0] ?? {};
    const chosen = steps
      .filter(({ part }) => part === 'response')
      .map(({ part, index }) => ({ ruleId, part, index }));
    const { tasks } = await act('tasks', { steps: chosen, lang: 'en' });
    expect(tasks).toHaveLength(chosen.length);
    await request(app)
      .patch(`/api/cases/${found.id}/tasks/${tasks[0]?.id}`)
      .send({ state: 'done' })
      .expect(200);

    // The address that it all came from: a program of the organization is asked to block it.
    const { action } = actionCreatedSchema.parse(
      (
        await request(app)
          .post('/api/actions')
          .send({
            name: 'Block an address',
            description: '',
            target: 'address',
            approvers: 'anyone',
            credentials: { url: 'https://example.org/block' },
          })
          .expect(201)
      ).body,
    );
    const [address = ''] = near.alerts.flatMap(({ entities }) => entities.ips);
    const { runs } = await act('runs', {
      actionId: action.id,
      target: address,
      reason: 'It runs programs as the inventory.',
    });
    expect(runs).toMatchObject([{ state: 'waiting', named: true, target: { name: address } }]);
    await deps.responder.runOnce();
    expect(told).toEqual([]);
    await act(`runs/${runs[0]?.id}/approve`, {});
    await deps.responder.runOnce();
    expect(told.map((body) => actionBodySchema.parse(JSON.parse(body)))).toMatchObject([
      { type: 'action.run', data: { target: { kind: 'address', name: address } } },
    ]);

    const {
      case: closed,
      alerts,
      entries,
      near: after,
    } = await act('close', {
      resolution: 'true_positive',
      summary: 'A hole in the application. It was closed, and the server was made again.',
    });

    // Every rule that the scenario raises is there, in the order in which it happened.
    expect(rules.filter((rule) => !alerts.some(({ ruleId }) => ruleId === rule))).toEqual([]);
    const moments = alerts.map(({ firstSeen }) => Date.parse(firstSeen));
    expect(moments).toEqual(moments.toSorted((a, b) => a - b));
    expect(new Set(alerts.map(({ status }) => status))).toEqual(new Set(['closed']));
    expect(entries.map(({ action }) => action?.kind)).toEqual([
      'opened',
      'added',
      'comment',
      'tasks',
      'task',
      'asked',
      'approved',
      'ran',
      'closed',
    ]);
    expect(closed).toMatchObject({
      state: 'closed',
      openAlerts: 0,
      alerts: near.alerts.length + 1,
      resolution: 'true_positive',
    });
    expect(after).toEqual([]);
  });
});
