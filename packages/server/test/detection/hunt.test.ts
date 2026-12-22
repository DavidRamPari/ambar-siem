/**
 * A rule gives the same matches live and over history (S21). Three days of the demo and an
 * event of every kind of log in the repository, with SigmaHQ's own samples among them, go
 * through the engine with all the rules, as if they arrived. The same events are stored, and
 * then rules run over them one by one. `HUNTS=all` runs every rule there is.
 */
import { join } from 'node:path';
import { SOURCE_TYPES, type NormalizedEvent, type SourceType } from '@centinela/shared';
import { v7 as uuidv7 } from 'uuid';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { FILE_SOURCES, generate } from '../../../loggen/src/index.js';
import { createEventDays } from '../../src/db/event-days.js';
import { createEventStore } from '../../src/db/events-write.js';
import { readWanted } from '../../src/db/hunt-events.js';
import { sourcesFor } from '../../src/db/logsources.js';
import { createEngine } from '../../src/detection/engine.js';
import { planHunt } from '../../src/detection/hunt.js';
import { loadRuleSet } from '../../src/detection/index.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { compareOrderKeys } from '../../src/pipeline/reorder.js';
import { repoRoot } from '../../src/paths.js';
import { corpus } from '../db/event-corpus.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const START_MS = Date.parse('2026-12-17T00:00:00Z');
const NOW_MS = START_MS + 5 * DAY_MS;
const ruleSet = loadRuleSet(join(repoRoot, 'rules'));

/** Three days of attacks and of what is normal, at their own times. */
function demo(): NormalizedEvent[] {
  const parsers = createParserRegistry();
  const receivedAt = new Date(NOW_MS);
  return generate({ seed: 42, days: 3, startMs: START_MS, small: true }).lines.flatMap((line) => {
    const source: SourceType = FILE_SOURCES[line.file];
    const context = { source, host: line.host, receivedAt, timezone: 'UTC' };
    const parsed = parsers.get(source)?.parse(line.text, context);
    return parsed?.ok
      ? [{ ...parsed.event, id: uuidv7(), ingestedAt: receivedAt.toISOString() }]
      : [];
  });
}

/** Every kind of log, an event each second of the fourth day: a rule does not mind when. */
const everyKind = (): NormalizedEvent[] =>
  [...corpus().values()].flat().map((event, n) => ({
    ...event,
    ts: new Date(START_MS + 3 * DAY_MS + n * 1000).toISOString(),
  }));

/** The order in which the pipeline hands them to the detector. */
const inOrder = (a: NormalizedEvent, b: NormalizedEvent) =>
  compareOrderKeys({ ...a, time: Date.parse(a.ts) }, { ...b, time: Date.parse(b.ts) });

describe('a rule over the stored events', () => {
  let db: TestDatabase;
  let events: NormalizedEvent[] = [];
  /** The events of each match, by rule, as they were found live. */
  const live = new Map<string, string[][]>();
  beforeAll(async () => {
    db = await createTestDatabase();
    events = [...demo(), ...everyKind()].sort(inOrder);
    const days = createEventDays(db.pool, { now: () => NOW_MS });
    expect(await createEventStore(db.pool, days).insertMany(events)).toBeUndefined();
    await db.pool.query('ANALYZE events');
    const engine = createEngine(ruleSet);
    for (const event of events) {
      for (const { rule, eventIds } of engine.process(event)) {
        live.set(rule.id, [...(live.get(rule.id) ?? []), eventIds]);
      }
    }
  }, 120_000);
  afterAll(() => db.cleanup());

  /** The matches of a rule over what is stored, and how many events it was given. */
  async function hunt(ruleId: string, fromMs = START_MS, toMs = NOW_MS) {
    const plan = planHunt(ruleSet, ruleId);
    if (!plan) throw new Error(`no plan for ${ruleId}`);
    const matches: string[][] = [];
    let given = 0;
    await readWanted(
      db.pool,
      plan.wanted,
      { fromMs: fromMs - plan.warmUpMs, toMs },
      new AbortController().signal,
      (page) => {
        given += page.length;
        for (const event of page) {
          for (const { rule, eventIds } of plan.engine.process(event)) {
            if (rule.id === ruleId && Date.parse(event.ts) >= fromMs) matches.push(eventIds);
          }
        }
      },
      () => undefined,
    );
    return { matches, given };
  }

  it('gives what it gave live, whatever the rule', { timeout: 600_000 }, async () => {
    // A rule that only feeds others raises nothing live, so there is nothing to compare with.
    const rules = ruleSet.rules.filter(({ meta }) => meta.supported && !meta.buildingBlock);
    const every = process.env.HUNTS === 'all' ? 1 : 12;
    const chosen = rules.filter(({ meta }, n) => live.has(meta.id) || n % every === 0);
    let given = 0;
    for (const { meta } of chosen) {
      const found = await hunt(meta.id);
      expect({ rule: meta.path, matches: found.matches }).toEqual({
        rule: meta.path,
        matches: live.get(meta.id) ?? [],
      });
      given += found.given;
    }
    // The samples make hundreds of rules match, and the correlations of the demo do too.
    expect(live.size).toBeGreaterThan(400);
    expect(
      [...live.keys()].filter((id) => ruleSet.rule(id)?.meta.type === 'correlation'),
    ).not.toHaveLength(0);
    // PostgreSQL leaves most of the events out before they are read.
    expect(given / chosen.length / events.length).toBeLessThan(0.1);
  });

  it('begins to count before the period, so a match at its start is there', async () => {
    const file = 'rules/correlation/ssh_bruteforce.yml';
    const id = ruleSet.rules.find(({ meta }) => meta.path === file)?.meta.id ?? '';
    const [match] = live.get(id) ?? [];
    if (match === undefined) throw new Error('no brute force in the demo');
    const last = events.find((event) => event.id === match[match.length - 1]);
    const found = await hunt(id, Date.parse(last?.ts ?? ''));
    expect(found.matches[0]).toEqual(match);
  });

  it('never leaves out a source that has events for the rule', () => {
    // Events of one source and the same logsources reach the same rules: one of each is enough.
    const kinds = new Map(
      events.map((event) => [JSON.stringify([event.source, event.logsources]), event]),
    );
    expect(new Set([...kinds.values()].map(({ source }) => source))).toEqual(new Set(SOURCE_TYPES));
    const leftOut = [...kinds.values()].flatMap(({ source, logsources }) =>
      ruleSet.router
        .route(logsources)
        .filter(({ logsource }) => !sourcesFor(logsource).includes(source))
        .map(({ meta }) => `${meta.path}: ${source}`),
    );
    expect(leftOut).toEqual([]);
  });
});
